use core::ffi::c_void;
use std::io::{self, Write};
use std::os::windows::io::AsRawHandle;
use std::process::{ChildStdin, ChildStdout};
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use localnet_core::{
    decode_control_response, encode_control_request, ControlRequest, ControlResponse,
    MAX_CONTROL_MESSAGE_SIZE,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING,
    ERROR_PIPE_BUSY, ERROR_SERVICE_DOES_NOT_EXIST, INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW, GetSecurityInfo, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, EqualSid, GetAce, GetAclInformation, GetSecurityDescriptorControl,
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation, TokenUser,
    ACCESS_ALLOWED_ACE, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ALL_ACCESS, OPEN_EXISTING,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Pipes::{PeekNamedPipe, WaitNamedPipeW};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcess, OpenProcessToken, WaitForSingleObject,
    PROCESS_SET_QUOTA, PROCESS_TERMINATE,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

const CONTROL_PIPE_NAME: &str = r"\\.\pipe\LocalNet.Control.v1";
const CLIENT_ACCESS_MASK: u32 = 0x0012_019B;
const PIPE_OPEN_FLAGS: u32 = 0x4012_0080; // FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION | FILE_ATTRIBUTE_NORMAL.
const SYSTEM_SID: &str = "S-1-5-18";
const LOCALNET_SERVICE_NAME: &str = "LocalNet";
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(8);
// Every control operation is small (invitations are bounded to a few hundred
// bytes). Keep request frames bounded independently of the larger response cap.
const MAX_CONTROL_REQUEST_FRAME_SIZE: usize = 64 * 1024;

fn classify_pipe_open_error(error_code: u32) -> super::IpcError {
    let service_missing = matches!(error_code, 2 | 3) && localnet_service_is_absent();
    classify_pipe_open_error_with_presence(error_code, service_missing)
}

fn classify_pipe_open_error_with_presence(
    error_code: u32,
    service_missing: bool,
) -> super::IpcError {
    if matches!(error_code, 2 | 3) {
        if service_missing {
            return super::IpcError::ServiceNotInstalled;
        }
        return super::IpcError::ServiceUnavailable;
    }
    super::IpcError::Windows(io::Error::from_raw_os_error(error_code as i32))
}

pub(super) fn localnet_service_is_absent() -> bool {
    // SAFETY: null machine/database names select the local active SCM database.
    let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return false;
    }
    let service_name: Vec<u16> = LOCALNET_SERVICE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: service_name is NUL-terminated and the requested right is query-only.
    let service = unsafe { OpenServiceW(manager, service_name.as_ptr(), SERVICE_QUERY_STATUS) };
    if service.is_null() {
        // SAFETY: GetLastError reads the OpenServiceW failure from this thread.
        let error = unsafe { GetLastError() };
        // SAFETY: manager is a valid handle returned by OpenSCManagerW.
        unsafe { CloseServiceHandle(manager) };
        return error == ERROR_SERVICE_DOES_NOT_EXIST;
    }
    // SAFETY: both handles are valid SCM handles returned above.
    unsafe {
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
    }
    false
}

struct OwnedHandle(windows_sys::Win32::Foundation::HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: this wrapper uniquely owns a valid kernel handle.
            unsafe { CloseHandle(self.0) };
        }
    }
}

pub(super) struct ChildJob {
    _handle: OwnedHandle,
}

pub(super) fn create_child_kill_on_close_job(process_id: u32) -> io::Result<ChildJob> {
    // The unnamed, non-inheritable job handle is owned by the UI process. The
    // kernel terminates its assigned child if the UI exits unexpectedly.
    // SAFETY: null attributes/name request a private unnamed job object.
    let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let job = OwnedHandle(handle);
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: limits is a correctly sized, initialized extended-limit structure.
    if unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            core::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: process_id is the PID returned by Command::spawn; requested
    // rights are limited to job assignment and process termination.
    let process_handle =
        unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, process_id) };
    if process_handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let process = OwnedHandle(process_handle);
    // SAFETY: both handles are live and owned for the duration of assignment.
    if unsafe { AssignProcessToJobObject(job.0, process.0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ChildJob { _handle: job })
}

pub(super) fn request_once(request: &ControlRequest) -> Result<ControlResponse, super::IpcError> {
    let request_frame = encode_control_request(request)?;
    validate_request_frame_size(&request_frame)?;
    let deadline = Instant::now() + CONTROL_IO_TIMEOUT;
    let pipe = open_verified_pipe(deadline)?;
    write_all_until(pipe.0, &request_frame, deadline).map_err(super::IpcError::Windows)?;

    let mut header = [0_u8; 4];
    read_exact_until(pipe.0, &mut header, deadline)?;
    let payload_length = u32::from_le_bytes(header) as usize;
    if payload_length == 0 {
        return Err(super::IpcError::Protocol(
            localnet_core::ControlCodecError::InvalidLength,
        ));
    }
    if payload_length > MAX_CONTROL_MESSAGE_SIZE {
        return Err(super::IpcError::Protocol(
            localnet_core::ControlCodecError::FrameTooLarge,
        ));
    }
    let mut response_frame = Vec::with_capacity(payload_length + 4);
    response_frame.extend_from_slice(&header);
    response_frame.resize(payload_length + 4, 0);
    read_exact_until(pipe.0, &mut response_frame[4..], deadline)?;
    let response = decode_control_response(&response_frame)?;
    if response.request_id != request.request_id {
        return Err(super::IpcError::ResponseMismatch);
    }
    Ok(response)
}

pub(super) fn request_user_session_stream(
    stdin: &mut ChildStdin,
    stdout: &mut ChildStdout,
    request: &ControlRequest,
) -> Result<ControlResponse, super::IpcError> {
    let request_frame = encode_control_request(request)?;
    validate_request_frame_size(&request_frame)?;
    stdin
        .write_all(&request_frame)
        .and_then(|()| stdin.flush())
        .map_err(super::IpcError::Process)?;

    let handle = stdout.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    let deadline = Instant::now() + CONTROL_IO_TIMEOUT;
    let mut header = [0_u8; 4];
    read_exact_user_session_until(handle, &mut header, deadline)?;
    let payload_length = u32::from_le_bytes(header) as usize;
    if payload_length == 0 {
        return Err(super::IpcError::Protocol(
            localnet_core::ControlCodecError::InvalidLength,
        ));
    }
    if payload_length > MAX_CONTROL_MESSAGE_SIZE {
        return Err(super::IpcError::Protocol(
            localnet_core::ControlCodecError::FrameTooLarge,
        ));
    }
    let mut response_frame = Vec::with_capacity(payload_length + 4);
    response_frame.extend_from_slice(&header);
    response_frame.resize(payload_length + 4, 0);
    read_exact_user_session_until(handle, &mut response_frame[4..], deadline)?;
    let response = decode_control_response(&response_frame)?;
    if response.request_id != request.request_id {
        return Err(super::IpcError::ResponseMismatch);
    }
    Ok(response)
}

fn validate_request_frame_size(frame: &[u8]) -> Result<(), super::IpcError> {
    if frame.is_empty() {
        return Err(super::IpcError::Protocol(
            localnet_core::ControlCodecError::InvalidLength,
        ));
    }
    if frame.len() > MAX_CONTROL_REQUEST_FRAME_SIZE {
        return Err(super::IpcError::Protocol(
            localnet_core::ControlCodecError::FrameTooLarge,
        ));
    }
    Ok(())
}

fn open_verified_pipe(deadline: Instant) -> Result<OwnedHandle, super::IpcError> {
    let name: Vec<u16> = CONTROL_PIPE_NAME.encode_utf16().chain(Some(0)).collect();
    let mut handle = open_pipe(name.as_ptr());
    if handle == INVALID_HANDLE_VALUE {
        // SAFETY: GetLastError has no preconditions.
        let error = unsafe { GetLastError() };
        if error == ERROR_PIPE_BUSY {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait_millis = remaining.as_millis().min(3_000) as u32;
            if wait_millis == 0 {
                return Err(super::IpcError::Windows(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "LocalNet control pipe was busy past the request deadline",
                )));
            }
            // SAFETY: name is a valid NUL-terminated UTF-16 pipe path.
            if unsafe { WaitNamedPipeW(name.as_ptr(), wait_millis) } == 0 {
                // SAFETY: GetLastError reports the WaitNamedPipeW failure.
                return Err(classify_pipe_open_error(unsafe { GetLastError() }));
            }
            handle = open_pipe(name.as_ptr());
        } else {
            return Err(classify_pipe_open_error(error));
        }
    }
    if handle == INVALID_HANDLE_VALUE {
        // SAFETY: GetLastError reports the second CreateFileW failure.
        return Err(classify_pipe_open_error(unsafe { GetLastError() }));
    }
    let owned = OwnedHandle(handle);
    verify_server_security(owned.0)?;
    Ok(owned)
}

fn open_pipe(name: *const u16) -> windows_sys::Win32::Foundation::HANDLE {
    // SAFETY: name is NUL-terminated; all other parameters are scalar flags or null handles.
    unsafe {
        CreateFileW(
            name,
            CLIENT_ACCESS_MASK,
            0,
            ptr::null(),
            OPEN_EXISTING,
            PIPE_OPEN_FLAGS,
            ptr::null_mut(),
        )
    }
}

fn verify_server_security(
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> Result<(), super::IpcError> {
    // SAFETY: the handle is an open named-pipe handle and all output pointers are valid.
    unsafe {
        let mut descriptor = ptr::null_mut();
        let status = GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        );
        if status != 0 {
            return Err(super::IpcError::Windows(io::Error::from_raw_os_error(
                status as i32,
            )));
        }
        if descriptor.is_null() {
            return Err(super::IpcError::InvalidServerSecurity);
        }
        let _descriptor_guard = LocalAllocation(descriptor);
        let user_sid = current_user_sid()?;
        let system_sid = string_sid(SYSTEM_SID)?;
        let _system_sid_guard = LocalAllocation(system_sid);
        validate_server_security_descriptor(descriptor, user_sid.sid, system_sid)?;
    }
    Ok(())
}

fn validate_server_security_descriptor(
    descriptor: *mut c_void,
    user_sid: *mut c_void,
    system_sid: *mut c_void,
) -> Result<(), super::IpcError> {
    // SAFETY: descriptor and both SID pointers remain valid for the duration of this call.
    unsafe {
        let mut owner = ptr::null_mut();
        let mut owner_defaulted = 0;
        if GetSecurityDescriptorOwner(descriptor, &mut owner, &mut owner_defaulted) == 0
            || owner.is_null()
            || owner_defaulted != 0
            || EqualSid(owner, system_sid) == 0
        {
            return Err(super::IpcError::InvalidServerSecurity);
        }

        let mut control = 0_u16;
        let mut revision = 0_u32;
        if GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) == 0
            || control & SE_DACL_PROTECTED == 0
        {
            return Err(super::IpcError::InvalidServerSecurity);
        }

        let mut dacl_present = 0;
        let mut dacl_defaulted = 0;
        let mut dacl = ptr::null_mut();
        if GetSecurityDescriptorDacl(
            descriptor,
            &mut dacl_present,
            &mut dacl,
            &mut dacl_defaulted,
        ) == 0
            || dacl_present == 0
            || dacl_defaulted != 0
            || dacl.is_null()
        {
            return Err(super::IpcError::InvalidServerSecurity);
        }

        let mut acl_info = ACL_SIZE_INFORMATION::default();
        if GetAclInformation(
            dacl,
            (&mut acl_info as *mut ACL_SIZE_INFORMATION).cast::<c_void>(),
            core::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        ) == 0
            || acl_info.AceCount != 2
        {
            return Err(super::IpcError::InvalidServerSecurity);
        }

        let mut saw_user = false;
        let mut saw_system = false;
        for index in 0..acl_info.AceCount {
            let mut ace_pointer = ptr::null_mut();
            if GetAce(dacl, index, &mut ace_pointer) == 0 || ace_pointer.is_null() {
                return Err(super::IpcError::InvalidServerSecurity);
            }
            let ace = ace_pointer.cast::<ACCESS_ALLOWED_ACE>();
            if (*ace).Header.AceType != 0 || (*ace).Header.AceFlags != 0 {
                return Err(super::IpcError::InvalidServerSecurity);
            }
            let ace_sid = ptr::addr_of!((*ace).SidStart).cast::<c_void>().cast_mut();
            match (*ace).Mask {
                CLIENT_ACCESS_MASK if EqualSid(ace_sid, user_sid) != 0 => saw_user = true,
                // The kernel maps the SDDL GENERIC_ALL (GA) ACE to
                // FILE_ALL_ACCESS when the descriptor is attached to a pipe.
                FILE_ALL_ACCESS if EqualSid(ace_sid, system_sid) != 0 => saw_system = true,
                _ => return Err(super::IpcError::InvalidServerSecurity),
            }
        }
        if !saw_user || !saw_system {
            return Err(super::IpcError::InvalidServerSecurity);
        }
    }
    Ok(())
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this pointer was returned by a Windows LocalAlloc-family API.
            unsafe { LocalFree(self.0) };
        }
    }
}

fn string_sid(value: &str) -> Result<*mut c_void, super::IpcError> {
    let wide: Vec<u16> = value.encode_utf16().chain(Some(0)).collect();
    let mut sid = ptr::null_mut();
    // SAFETY: wide is NUL-terminated and sid is a valid output pointer.
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) } == 0 || sid.is_null() {
        return Err(last_windows_error());
    }
    Ok(sid)
}

struct TokenUserSid {
    _storage: Vec<usize>,
    sid: *mut c_void,
}

fn current_user_sid() -> Result<TokenUserSid, super::IpcError> {
    // SAFETY: GetCurrentProcess returns a pseudo-handle; token is a valid output pointer.
    let mut token = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_windows_error());
    }
    let token_guard = OwnedHandle(token);

    let mut required = 0_u32;
    // SAFETY: this first call intentionally requests the required buffer size.
    let _ =
        unsafe { GetTokenInformation(token_guard.0, TokenUser, ptr::null_mut(), 0, &mut required) };
    // SAFETY: GetLastError has no preconditions.
    let error = unsafe { GetLastError() };
    if required == 0 || error != ERROR_INSUFFICIENT_BUFFER {
        return Err(last_windows_error());
    }

    let word_count = (required as usize).div_ceil(core::mem::size_of::<usize>());
    let mut storage = vec![0_usize; word_count];
    let mut returned = 0_u32;
    // SAFETY: storage is suitably aligned and large enough for the reported token buffer.
    if unsafe {
        GetTokenInformation(
            token_guard.0,
            TokenUser,
            storage.as_mut_ptr().cast::<c_void>(),
            required,
            &mut returned,
        )
    } == 0
        || returned < core::mem::size_of::<TOKEN_USER>() as u32
    {
        return Err(last_windows_error());
    }
    // SAFETY: GetTokenInformation filled storage with a TOKEN_USER structure.
    let token_user = unsafe { &*storage.as_ptr().cast::<TOKEN_USER>() };
    if token_user.User.Sid.is_null() {
        return Err(super::IpcError::InvalidServerSecurity);
    }
    Ok(TokenUserSid {
        _storage: storage,
        sid: token_user.User.Sid,
    })
}

fn write_all_until(
    handle: windows_sys::Win32::Foundation::HANDLE,
    mut bytes: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    while !bytes.is_empty() {
        let mut written = 0_u32;
        let event = new_overlapped_event()?;
        let mut overlapped = OVERLAPPED {
            hEvent: event.0,
            ..OVERLAPPED::default()
        };
        // SAFETY: the pipe handle was opened with FILE_FLAG_OVERLAPPED; bytes,
        // event and OVERLAPPED remain alive until completion/cancellation.
        if unsafe {
            WriteFile(
                handle,
                bytes.as_ptr(),
                bytes.len().min(u32::MAX as usize) as u32,
                &mut written,
                &mut overlapped,
            )
        } == 0
        {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(error);
            }
            written = wait_overlapped(handle, &mut overlapped, deadline)?;
        }
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "named pipe accepted zero bytes",
            ));
        }
        bytes = &bytes[written as usize..];
    }
    Ok(())
}

fn read_exact_until(
    handle: windows_sys::Win32::Foundation::HANDLE,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> Result<(), super::IpcError> {
    while !bytes.is_empty() {
        let mut read = 0_u32;
        let event = new_overlapped_event().map_err(super::IpcError::Windows)?;
        let mut overlapped = OVERLAPPED {
            hEvent: event.0,
            ..OVERLAPPED::default()
        };
        // SAFETY: the pipe handle was opened with FILE_FLAG_OVERLAPPED; bytes,
        // event and OVERLAPPED remain alive until completion/cancellation.
        if unsafe {
            ReadFile(
                handle,
                bytes.as_mut_ptr(),
                bytes.len().min(u32::MAX as usize) as u32,
                &mut read,
                &mut overlapped,
            )
        } == 0
        {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(super::IpcError::Windows(error));
            }
            read = wait_overlapped(handle, &mut overlapped, deadline)
                .map_err(super::IpcError::Windows)?;
        }
        if read == 0 {
            return Err(super::IpcError::Windows(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "named pipe closed before the frame was complete",
            )));
        }
        let remaining = bytes;
        bytes = &mut remaining[read as usize..];
    }
    Ok(())
}

fn read_exact_user_session_until(
    handle: windows_sys::Win32::Foundation::HANDLE,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> Result<(), super::IpcError> {
    while !bytes.is_empty() {
        wait_for_pipe_data(handle, deadline).map_err(super::IpcError::Windows)?;
        let mut read = 0_u32;
        // SAFETY: this is a synchronous anonymous child stdout pipe and bytes
        // is a valid writable slice. The child watchdog bounds a blocked read.
        if unsafe {
            ReadFile(
                handle,
                bytes.as_mut_ptr(),
                bytes.len().min(u32::MAX as usize) as u32,
                &mut read,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(super::IpcError::Windows(io::Error::last_os_error()));
        }
        if read == 0 {
            return Err(super::IpcError::Windows(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "user-session host closed stdout before the frame was complete",
            )));
        }
        let remaining = bytes;
        bytes = &mut remaining[read as usize..];
    }
    Ok(())
}

fn new_overlapped_event() -> io::Result<OwnedHandle> {
    // SAFETY: null security attributes/name are valid; this creates a private,
    // initially nonsignaled event for exactly one overlapped operation.
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedHandle(event))
}

fn wait_overlapped(
    handle: windows_sys::Win32::Foundation::HANDLE,
    overlapped: &mut OVERLAPPED,
    deadline: Instant,
) -> io::Result<u32> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    let timeout = remaining.as_millis().min(u32::MAX as u128) as u32;
    // SAFETY: hEvent belongs to the live OVERLAPPED operation.
    let wait = unsafe { WaitForSingleObject(overlapped.hEvent, timeout) };
    if wait == WAIT_TIMEOUT {
        // SAFETY: cancel exactly this operation, then wait for its completion
        // so the stack-owned OVERLAPPED/event remain alive until the kernel is done.
        unsafe {
            CancelIoEx(handle, overlapped);
        }
        let mut ignored = 0_u32;
        // SAFETY: bWait=true drains either the cancellation or a completion
        // that raced with CancelIoEx; the result is intentionally ignored.
        unsafe { GetOverlappedResult(handle, overlapped, &mut ignored, 1) };
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "LocalNet control pipe I/O exceeded the request deadline",
        ));
    }
    if wait != 0 {
        let error = io::Error::last_os_error();
        // SAFETY: an unexpected wait result must not let an outstanding I/O
        // outlive its OVERLAPPED/event storage.
        unsafe { CancelIoEx(handle, overlapped) };
        let mut ignored = 0_u32;
        // SAFETY: bWait=true drains the operation before returning the error.
        unsafe { GetOverlappedResult(handle, overlapped, &mut ignored, 1) };
        return Err(error);
    }
    let mut transferred = 0_u32;
    // SAFETY: the event is signaled, so the overlapped operation is complete.
    if unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(transferred)
}

fn wait_for_pipe_data(
    handle: windows_sys::Win32::Foundation::HANDLE,
    deadline: Instant,
) -> io::Result<()> {
    loop {
        let mut available = 0_u32;
        // SAFETY: the handle is an open pipe; PeekNamedPipe receives no data
        // buffer and writes only the available-byte count to a valid pointer.
        if unsafe {
            PeekNamedPipe(
                handle,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &mut available,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if available > 0 {
            return Ok(());
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "LocalNet control response exceeded the I/O deadline",
            ));
        }
        thread::sleep((deadline - now).min(Duration::from_millis(5)));
    }
}

fn last_windows_error() -> super::IpcError {
    // SAFETY: GetLastError has no preconditions.
    let error = unsafe { GetLastError() };
    super::IpcError::Windows(io::Error::from_raw_os_error(error as i32))
}

#[cfg(test)]
mod tests {
    use super::{
        classify_pipe_open_error_with_presence, create_child_kill_on_close_job, read_exact_until,
        string_sid, validate_request_frame_size, validate_server_security_descriptor,
        verify_server_security, write_all_until, LocalAllocation, OwnedHandle, CLIENT_ACCESS_MASK,
        CONTROL_PIPE_NAME, MAX_CONTROL_REQUEST_FRAME_SIZE, PIPE_OPEN_FLAGS, SYSTEM_SID,
    };
    use std::process::Command;
    use std::ptr;
    use std::thread;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    #[test]
    fn pipe_path_and_access_flags_match_service_contract() {
        assert_eq!(CONTROL_PIPE_NAME, "\\\\.\\pipe\\LocalNet.Control.v1");
        assert_eq!(CLIENT_ACCESS_MASK, 0x0012_019B);
        assert_eq!(PIPE_OPEN_FLAGS, 0x4012_0080);
    }

    #[test]
    fn client_request_frame_is_bounded_below_the_server_pipe_buffer() {
        assert!(validate_request_frame_size(&[1, 2, 3]).is_ok());
        let oversized = vec![0_u8; MAX_CONTROL_REQUEST_FRAME_SIZE + 1];
        assert!(matches!(
            validate_request_frame_size(&oversized),
            Err(super::super::IpcError::Protocol(
                localnet_core::ControlCodecError::FrameTooLarge
            ))
        ));
    }

    #[test]
    fn missing_pipe_requires_the_scm_service_to_be_absent_for_fallback() {
        assert!(matches!(
            classify_pipe_open_error_with_presence(2, true),
            super::super::IpcError::ServiceNotInstalled
        ));
        assert!(matches!(
            classify_pipe_open_error_with_presence(3, true),
            super::super::IpcError::ServiceNotInstalled
        ));
        assert!(matches!(
            classify_pipe_open_error_with_presence(2, false),
            super::super::IpcError::ServiceUnavailable
        ));
        assert!(matches!(
            classify_pipe_open_error_with_presence(3, false),
            super::super::IpcError::ServiceUnavailable
        ));
        assert!(matches!(
            classify_pipe_open_error_with_presence(5, true),
            super::super::IpcError::Windows(error) if error.raw_os_error() == Some(5)
        ));
    }

    #[test]
    fn named_pipe_response_wait_obeys_deadline() {
        let name = format!(r"\\.\pipe\LocalNet.TimeoutProbe.{}", std::process::id());
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        // SAFETY: wide is NUL-terminated and the remaining parameters are valid pipe flags.
        let server_handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                0x0000_0003 | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                1024,
                1024,
                0,
                ptr::null(),
            )
        };
        assert_ne!(server_handle, INVALID_HANDLE_VALUE);
        let _server = OwnedHandle(server_handle);
        let server_path = wide.clone();
        let server_handle_value = server_handle as usize;
        let connect_thread = thread::spawn(move || {
            // SAFETY: the server handle remains alive until this thread joins.
            unsafe {
                ConnectNamedPipe(
                    server_handle_value as windows_sys::Win32::Foundation::HANDLE,
                    ptr::null_mut(),
                )
            }
        });
        // SAFETY: server_path is NUL-terminated and the remaining parameters are valid.
        let client_handle = unsafe {
            CreateFileW(
                server_path.as_ptr(),
                CLIENT_ACCESS_MASK,
                0,
                ptr::null(),
                OPEN_EXISTING,
                PIPE_OPEN_FLAGS,
                ptr::null_mut(),
            )
        };
        assert_ne!(client_handle, INVALID_HANDLE_VALUE);
        let client = OwnedHandle(client_handle);
        let _connect_result = connect_thread.join().expect("pipe connect thread panicked");

        let deadline = Instant::now() + Duration::from_millis(30);
        let mut response_byte = [0_u8; 1];
        let error = read_exact_until(client.0, &mut response_byte, deadline)
            .expect_err("empty pipe must time out");
        let super::super::IpcError::Windows(error) = error else {
            panic!("expected a Windows I/O timeout");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn named_pipe_request_write_obeys_deadline_when_server_does_not_read() {
        let name = format!(
            r"\\.\pipe\LocalNet.WriteTimeoutProbe.{}",
            std::process::id()
        );
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        // SAFETY: wide is NUL-terminated and the remaining parameters are valid pipe flags.
        let server_handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                0x0000_0003 | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                1,
                1,
                0,
                ptr::null(),
            )
        };
        assert_ne!(server_handle, INVALID_HANDLE_VALUE);
        let _server = OwnedHandle(server_handle);
        let server_path = wide.clone();
        let server_handle_value = server_handle as usize;
        let connect_thread = thread::spawn(move || {
            // SAFETY: the server handle remains alive until this thread joins.
            unsafe {
                ConnectNamedPipe(
                    server_handle_value as windows_sys::Win32::Foundation::HANDLE,
                    ptr::null_mut(),
                )
            }
        });
        // SAFETY: server_path is NUL-terminated and the remaining parameters are valid.
        let client_handle = unsafe {
            CreateFileW(
                server_path.as_ptr(),
                CLIENT_ACCESS_MASK,
                0,
                ptr::null(),
                OPEN_EXISTING,
                PIPE_OPEN_FLAGS,
                ptr::null_mut(),
            )
        };
        assert_ne!(client_handle, INVALID_HANDLE_VALUE);
        let client = OwnedHandle(client_handle);
        let _connect_result = connect_thread.join().expect("pipe connect thread panicked");

        let error = write_all_until(
            client.0,
            &vec![0_u8; MAX_CONTROL_REQUEST_FRAME_SIZE],
            Instant::now() + Duration::from_millis(30),
        )
        .expect_err("non-reading server must not block request writes indefinitely");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn portable_child_is_terminated_when_its_parent_job_handle_closes() {
        let mut child = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 30",
            ])
            .spawn()
            .expect("Windows PowerShell should be available for the child-lifetime test");
        let job = create_child_kill_on_close_job(child.id())
            .expect("child should be assigned to a kill-on-close job");
        drop(job);

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Ok(None) => panic!("child survived closing its kill-on-close job"),
                Err(error) => panic!("failed to observe child termination: {error}"),
            }
        }
    }

    #[test]
    fn current_user_sid_is_read_from_the_process_token() {
        let sid = super::current_user_sid().expect("current process token should be readable");
        assert!(!sid.sid.is_null());
        assert!(!sid._storage.is_empty());
    }

    fn descriptor_from_sddl(sddl: &str) -> LocalAllocation {
        let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut descriptor = ptr::null_mut();
        let mut descriptor_size = 0_u32;
        // SAFETY: wide is NUL-terminated and the output pointers are valid.
        let result = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                &mut descriptor_size,
            )
        };
        assert_ne!(result, 0, "invalid test SDDL: {sddl}");
        assert!(!descriptor.is_null());
        LocalAllocation(descriptor)
    }

    #[test]
    fn validates_the_exact_system_and_active_user_pipe_dacl() {
        const TEST_USER_SID: &str = "S-1-5-21-111-222-333-1001";
        let user_sid = string_sid(TEST_USER_SID).expect("test user SID should parse");
        let _user_sid_guard = LocalAllocation(user_sid);
        let system_sid = string_sid(SYSTEM_SID).expect("SYSTEM SID should parse");
        let _system_sid_guard = LocalAllocation(system_sid);

        let valid = descriptor_from_sddl(&format!(
            "O:SYD:P(A;;0x0012019B;;;{TEST_USER_SID})(A;;FA;;;SY)"
        ));
        assert!(validate_server_security_descriptor(valid.0, user_sid, system_sid).is_ok());

        let extra_ace = descriptor_from_sddl(&format!(
            "O:SYD:P(A;;0x0012019B;;;{TEST_USER_SID})(A;;FA;;;SY)(A;;GR;;;WD)"
        ));
        assert!(validate_server_security_descriptor(extra_ace.0, user_sid, system_sid).is_err());

        let unprotected = descriptor_from_sddl(&format!(
            "O:SYD:(A;;0x0012019B;;;{TEST_USER_SID})(A;;FA;;;SY)"
        ));
        assert!(validate_server_security_descriptor(unprotected.0, user_sid, system_sid).is_err());
    }

    #[test]
    fn rejects_a_pipe_not_owned_by_the_localnet_service() {
        let name = format!(r"\\.\pipe\LocalNet.SecurityProbe.{}", std::process::id());
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        // SAFETY: wide is NUL-terminated and the remaining parameters are valid pipe flags.
        let server_handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                0x0000_0003 | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                1024,
                1024,
                0,
                ptr::null(),
            )
        };
        assert_ne!(server_handle, INVALID_HANDLE_VALUE);
        let _server = OwnedHandle(server_handle);
        let server_path = wide.clone();
        let server_handle_value = server_handle as usize;
        let connect_thread = thread::spawn(move || {
            // SAFETY: the server handle remains alive until this thread joins.
            unsafe {
                ConnectNamedPipe(
                    server_handle_value as windows_sys::Win32::Foundation::HANDLE,
                    ptr::null_mut(),
                )
            }
        });
        // SAFETY: server_path is NUL-terminated and the remaining parameters are valid.
        let client_handle = unsafe {
            CreateFileW(
                server_path.as_ptr(),
                CLIENT_ACCESS_MASK,
                0,
                ptr::null(),
                OPEN_EXISTING,
                PIPE_OPEN_FLAGS,
                ptr::null_mut(),
            )
        };
        assert_ne!(client_handle, INVALID_HANDLE_VALUE);
        let client = OwnedHandle(client_handle);
        let _connect_result = connect_thread.join().expect("pipe connect thread panicked");
        let result = verify_server_security(client.0);
        assert!(
            matches!(result, Err(super::super::IpcError::InvalidServerSecurity)),
            "unexpected server-security result: {result:?}"
        );
    }
}
