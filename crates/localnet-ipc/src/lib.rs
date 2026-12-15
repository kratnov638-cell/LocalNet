#![deny(unsafe_code)]

use core::fmt;
#[cfg(any(not(windows), test))]
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};

#[cfg(any(not(windows), test))]
use localnet_core::{decode_control_response, encode_control_request, MAX_CONTROL_MESSAGE_SIZE};
use localnet_core::{ControlCodecError, ControlRequest, ControlResponse};

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows_pipe;

#[derive(Debug)]
pub enum IpcError {
    UnsupportedPlatform,
    Windows(std::io::Error),
    ServiceNotInstalled,
    ServiceUnavailable,
    Process(std::io::Error),
    InvalidServerSecurity,
    Protocol(ControlCodecError),
    ResponseMismatch,
}

impl fmt::Display for IpcError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform => {
                formatter.write_str("LocalNet IPC is supported only on Windows")
            }
            Self::Windows(error) => {
                write!(formatter, "Windows named-pipe operation failed: {error}")
            }
            Self::ServiceNotInstalled => {
                formatter.write_str("LocalNet Windows service is not installed")
            }
            Self::ServiceUnavailable => formatter.write_str(
                "LocalNet Windows service is installed but its control pipe is unavailable; start or restart the service",
            ),
            Self::Process(error) => {
                write!(formatter, "LocalNet user-session process failed: {error}")
            }
            Self::InvalidServerSecurity => formatter
                .write_str("LocalNet service pipe owner or DACL did not match the trusted policy"),
            Self::Protocol(error) => write!(formatter, "LocalNet control protocol error: {error}"),
            Self::ResponseMismatch => {
                formatter.write_str("LocalNet service response ID does not match the request")
            }
        }
    }
}

impl std::error::Error for IpcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Windows(error) => Some(error),
            Self::Process(error) => Some(error),
            Self::Protocol(error) => Some(error),
            _ => None,
        }
    }
}

impl IpcError {
    /// True only when portable mode is appropriate: SCM service absent or
    /// platform unsupported. A stopped service or transient pipe outage must
    /// not trigger a second identity/process.
    #[must_use]
    pub fn service_unavailable(&self) -> bool {
        match self {
            Self::ServiceNotInstalled => {
                #[cfg(windows)]
                {
                    // Recheck immediately before the caller starts the portable
                    // child to narrow the SCM-install race after pipe open.
                    windows_pipe::localnet_service_is_absent()
                }
                #[cfg(not(windows))]
                {
                    true
                }
            }
            Self::Windows(_) => false,
            Self::ServiceUnavailable => false,
            Self::UnsupportedPlatform => true,
            _ => false,
        }
    }
}

/// A LocalNet service process owned by the desktop UI. It communicates only
/// through inherited stdin/stdout pipes and stores its state in the current
/// user's profile; it does not install a Windows service or change networking.
pub struct UserSessionProcess {
    child: Arc<Mutex<Child>>,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    #[cfg(windows)]
    _job: windows_pipe::ChildJob,
}

impl UserSessionProcess {
    pub fn spawn(executable: &Path) -> Result<Self, IpcError> {
        Self::spawn_inner(executable, None)
    }

    /// Launches a user-session process with an isolated LOCALAPPDATA path.
    /// This is useful for temporary-profile integration tests and diagnostics.
    pub fn spawn_with_local_app_data(
        executable: &Path,
        local_app_data: &Path,
    ) -> Result<Self, IpcError> {
        Self::spawn_inner(executable, Some(local_app_data))
    }

    fn spawn_inner(executable: &Path, local_app_data: Option<&Path>) -> Result<Self, IpcError> {
        let mut command = Command::new(executable);
        command
            .arg("--user-session")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(path) = local_app_data {
            command.env("LOCALAPPDATA", path);
        }
        let mut child = command.spawn().map_err(IpcError::Process)?;
        #[cfg(windows)]
        let job = match windows_pipe::create_child_kill_on_close_job(child.id()) {
            Ok(job) => job,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(IpcError::Windows(error));
            }
        };
        let Some(stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(IpcError::Process(std::io::Error::other(
                "child stdin pipe was not created",
            )));
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(IpcError::Process(std::io::Error::other(
                "child stdout pipe was not created",
            )));
        };
        Ok(Self {
            child: Arc::new(Mutex::new(child)),
            stdin: Some(stdin),
            stdout,
            #[cfg(windows)]
            _job: job,
        })
    }

    pub fn request(&mut self, request: &ControlRequest) -> Result<ControlResponse, IpcError> {
        if let Some(status) = self
            .child
            .lock()
            .map_err(|_| {
                IpcError::Process(std::io::Error::other("child process lock is poisoned"))
            })?
            .try_wait()
            .map_err(IpcError::Process)?
        {
            return Err(IpcError::Process(std::io::Error::other(format!(
                "child process exited with {status}"
            ))));
        }
        let stdin = self.stdin.as_mut().ok_or_else(|| {
            IpcError::Process(std::io::Error::other("child stdin pipe is already closed"))
        })?;
        let child = Arc::clone(&self.child);
        let (cancel_watchdog, watchdog_cancelled) = mpsc::channel();
        let watchdog = std::thread::Builder::new()
            .name("localnet-user-session-watchdog".to_owned())
            .spawn(move || {
                if watchdog_cancelled
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .is_err()
                {
                    if let Ok(mut child) = child.lock() {
                        let _ = child.kill();
                    }
                }
            })
            .map_err(IpcError::Process)?;
        #[cfg(windows)]
        let result = windows_pipe::request_user_session_stream(stdin, &mut self.stdout, request);
        #[cfg(not(windows))]
        let result = request_stream(stdin, &mut self.stdout, request);
        let _ = cancel_watchdog.send(());
        let _ = watchdog.join();
        result
    }
}

impl Drop for UserSessionProcess {
    fn drop(&mut self) {
        // Closing stdin sends EOF to the Go host, allowing its deferred key
        // zeroization to run on a normal exit. Force termination only if it
        // does not stop promptly.
        self.stdin.take();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let status = self
                .child
                .lock()
                .map_err(|_| std::io::Error::other("child process lock is poisoned"))
                .and_then(|mut child| child.try_wait());
            match status {
                Ok(Some(_)) => break,
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                _ => {
                    if let Ok(mut child) = self.child.lock() {
                        let _ = child.kill();
                        let _ = child.wait();
                    }
                    break;
                }
            }
        }
    }
}

#[cfg(any(not(windows), test))]
fn request_stream<W: Write, R: Read>(
    writer: &mut W,
    reader: &mut R,
    request: &ControlRequest,
) -> Result<ControlResponse, IpcError> {
    let frame = encode_control_request(request)?;
    writer.write_all(&frame).map_err(IpcError::Process)?;
    writer.flush().map_err(IpcError::Process)?;

    let mut header = [0_u8; 4];
    reader.read_exact(&mut header).map_err(IpcError::Process)?;
    let payload_length = u32::from_le_bytes(header) as usize;
    if payload_length == 0 {
        return Err(IpcError::Protocol(ControlCodecError::InvalidLength));
    }
    if payload_length > MAX_CONTROL_MESSAGE_SIZE {
        return Err(IpcError::Protocol(ControlCodecError::FrameTooLarge));
    }
    let mut response_frame = Vec::with_capacity(payload_length + 4);
    response_frame.extend_from_slice(&header);
    response_frame.resize(payload_length + 4, 0);
    reader
        .read_exact(&mut response_frame[4..])
        .map_err(IpcError::Process)?;
    let response = decode_control_response(&response_frame)?;
    if response.request_id != request.request_id {
        return Err(IpcError::ResponseMismatch);
    }
    Ok(response)
}

impl From<ControlCodecError> for IpcError {
    fn from(error: ControlCodecError) -> Self {
        Self::Protocol(error)
    }
}

/// Sends one request over one verified local named-pipe connection.
///
/// The Windows implementation verifies the server owner and exact DACL before
/// sending data. The client requests SECURITY_IMPERSONATION so the service can
/// authenticate the caller's user SID and logon session.
pub fn request_once(request: &ControlRequest) -> Result<ControlResponse, IpcError> {
    #[cfg(windows)]
    {
        windows_pipe::request_once(request)
    }
    #[cfg(not(windows))]
    {
        let _ = request;
        Err(IpcError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    #[cfg(not(windows))]
    use super::request_once;
    #[cfg(windows)]
    use super::UserSessionProcess;
    use super::{request_stream, IpcError};
    use localnet_core::{
        encode_control_response, AdapterState, ControlCommand, ControlData, ControlRequest,
        ControlResponse, ControlResult, PeerSummaryState, ServiceState, ServiceStatus,
    };

    #[cfg(not(windows))]
    #[test]
    fn non_windows_transport_fails_closed() {
        assert!(matches!(
            request_once(&ControlRequest::new(1, ControlCommand::GetStatus)),
            Err(IpcError::UnsupportedPlatform)
        ));
    }

    #[test]
    fn only_uninstalled_service_or_unsupported_platform_allows_portable_fallback() {
        assert!(!IpcError::Windows(std::io::Error::from_raw_os_error(5)).service_unavailable());
        assert!(!IpcError::InvalidServerSecurity.service_unavailable());
        assert!(!IpcError::ResponseMismatch.service_unavailable());
        assert!(!IpcError::ServiceUnavailable.service_unavailable());
        assert!(IpcError::UnsupportedPlatform.service_unavailable());
    }

    #[test]
    fn user_session_stream_round_trips_one_framed_control_request() {
        let request = ControlRequest::new(41, ControlCommand::GetStatus);
        let response = ControlResponse::new(
            41,
            ControlResult::Ok {
                data: ControlData::Status {
                    status: ServiceStatus {
                        state: ServiceState::Ready,
                        adapter: AdapterState::NotCreated,
                        connected_peers: 0,
                        pending_approvals: 0,
                    },
                },
            },
        );
        let response_frame = encode_control_response(&response).unwrap();
        let mut reader = Cursor::new(response_frame);
        let mut writer = Vec::new();

        let actual = request_stream(&mut writer, &mut reader, &request).unwrap();
        assert_eq!(actual, response);
        assert_eq!(
            localnet_core::decode_control_request(&writer).unwrap(),
            request
        );
    }

    #[test]
    fn user_session_stream_rejects_a_mismatched_response_id() {
        let request = ControlRequest::new(41, ControlCommand::GetStatus);
        let response = ControlResponse::new(
            42,
            ControlResult::Error {
                code: localnet_core::ControlErrorCode::NotReady,
                retryable: false,
                message: "not ready".to_owned(),
            },
        );
        let response_frame = encode_control_response(&response).unwrap();
        let mut reader = Cursor::new(response_frame);
        let mut writer = Vec::new();
        assert!(matches!(
            request_stream(&mut writer, &mut reader, &request),
            Err(IpcError::ResponseMismatch)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn user_session_process_integration_uses_temporary_profile_and_persists_state() {
        use std::path::PathBuf;

        use localnet_core::{ControlData, ControlResult};

        let Some(executable) = std::env::var_os("LOCALNET_TEST_SERVICE") else {
            eprintln!("skipped: set LOCALNET_TEST_SERVICE to the Go service executable");
            return;
        };
        let executable = PathBuf::from(executable);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock is after UNIX epoch")
            .as_nanos();
        let local_app_data = std::env::temp_dir().join(format!(
            "LocalNet-Ipc-Integration-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&local_app_data).unwrap();

        let result = (|| {
            let mut first =
                UserSessionProcess::spawn_with_local_app_data(&executable, &local_app_data)?;
            let status = first.request(&ControlRequest::new(1, ControlCommand::GetStatus))?;
            assert!(matches!(
                status.result,
                ControlResult::Ok {
                    data: ControlData::Status { .. }
                }
            ));
            let start = first.request(&ControlRequest::new(90, ControlCommand::StartTunnel))?;
            assert!(matches!(
                start.result,
                ControlResult::Error {
                    code: localnet_core::ControlErrorCode::NotReady,
                    ..
                }
            ));
            let stopped = first.request(&ControlRequest::new(91, ControlCommand::StopTunnel))?;
            assert!(matches!(
                stopped.result,
                ControlResult::Ok {
                    data: ControlData::OperationAccepted { .. }
                }
            ));
            let diagnostics = first.request(&ControlRequest::new(
                92,
                ControlCommand::GetNetworkDiagnostics,
            ))?;
            match diagnostics.result {
                ControlResult::Ok {
                    data:
                        ControlData::NetworkDiagnostics {
                            captured_at_unix,
                            adapters,
                            routes,
                            ..
                        },
                } => {
                    assert!(captured_at_unix > 0);
                    assert!(!adapters.is_empty(), "Windows adapter inventory was empty");
                    assert!(!routes.is_empty(), "Windows IPv4 route snapshot was empty");
                }
                other => panic!("unexpected network diagnostics response: {other:?}"),
            }
            let identity = first.request(&ControlRequest::new(2, ControlCommand::GetIdentity))?;
            let device_id = match identity.result {
                ControlResult::Ok {
                    data: ControlData::Identity { device_id, .. },
                } => device_id,
                other => panic!("unexpected identity response: {other:?}"),
            };
            let created = first.request(&ControlRequest::new(3, ControlCommand::CreateNetwork))?;
            let network_id = match created.result {
                ControlResult::Ok {
                    data: ControlData::Network { network_id, .. },
                } => network_id,
                other => panic!("unexpected create-network response: {other:?}"),
            };
            drop(first);

            let mut second =
                UserSessionProcess::spawn_with_local_app_data(&executable, &local_app_data)?;
            let identity = second.request(&ControlRequest::new(4, ControlCommand::GetIdentity))?;
            let reloaded_device_id = match identity.result {
                ControlResult::Ok {
                    data: ControlData::Identity { device_id, .. },
                } => device_id,
                other => panic!("unexpected reloaded identity response: {other:?}"),
            };
            assert_eq!(reloaded_device_id, device_id);
            let network = second.request(&ControlRequest::new(5, ControlCommand::GetNetwork))?;
            match network.result {
                ControlResult::Ok {
                    data:
                        ControlData::Network {
                            network_id: actual, ..
                        },
                } => assert_eq!(actual, network_id),
                other => panic!("unexpected reloaded network response: {other:?}"),
            }
            Ok::<(), IpcError>(())
        })();

        let cleanup = std::fs::remove_dir_all(&local_app_data);
        result.unwrap();
        cleanup.unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn two_user_session_processes_complete_local_pairing_management_flow() {
        use std::path::PathBuf;

        use localnet_core::{ControlCommand, ControlData, ControlErrorCode, ControlResult};

        let Some(executable) = std::env::var_os("LOCALNET_TEST_SERVICE") else {
            eprintln!("skipped: set LOCALNET_TEST_SERVICE to the Go service executable");
            return;
        };
        let executable = PathBuf::from(executable);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock is after UNIX epoch")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "LocalNet-Pairing-Integration-{}-{nonce}",
            std::process::id()
        ));
        let profile_a = root.join("device-a");
        let profile_b = root.join("device-b");
        std::fs::create_dir_all(&profile_a).unwrap();
        std::fs::create_dir_all(&profile_b).unwrap();

        let result = (|| {
            let mut device_a =
                UserSessionProcess::spawn_with_local_app_data(&executable, &profile_a)?;
            let identity_a =
                device_a.request(&ControlRequest::new(1, ControlCommand::GetIdentity))?;
            let (device_id_a, fingerprint_a) = match identity_a.result {
                ControlResult::Ok {
                    data:
                        ControlData::Identity {
                            device_id,
                            fingerprint,
                            ..
                        },
                } => (device_id, fingerprint),
                other => panic!("unexpected device A identity response: {other:?}"),
            };
            let created =
                device_a.request(&ControlRequest::new(2, ControlCommand::CreateNetwork))?;
            assert!(matches!(
                created.result,
                ControlResult::Ok {
                    data: ControlData::Network { .. }
                }
            ));
            let invitation_a = device_a.request(&ControlRequest::new(
                3,
                ControlCommand::CreateInvitation {
                    lifetime_seconds: 600,
                    stun_server: None,
                },
            ))?;
            let share_code_a = match invitation_a.result {
                ControlResult::Ok {
                    data: ControlData::PairingInvitation { share_code, .. },
                } => share_code,
                other => panic!("unexpected device A invitation response: {other:?}"),
            };

            let mut device_b =
                UserSessionProcess::spawn_with_local_app_data(&executable, &profile_b)?;
            let identity_b =
                device_b.request(&ControlRequest::new(1, ControlCommand::GetIdentity))?;
            let (device_id_b, fingerprint_b) = match identity_b.result {
                ControlResult::Ok {
                    data:
                        ControlData::Identity {
                            device_id,
                            fingerprint,
                            ..
                        },
                } => (device_id, fingerprint),
                other => panic!("unexpected device B identity response: {other:?}"),
            };
            let joined = device_b.request(&ControlRequest::new(
                2,
                ControlCommand::JoinNetwork {
                    share_code: share_code_a.clone(),
                },
            ))?;
            match joined.result {
                ControlResult::Ok {
                    data: ControlData::Peers { peers },
                } => {
                    assert_eq!(peers.len(), 1);
                    assert_eq!(peers[0].device_id, device_id_a);
                    assert_eq!(peers[0].state, PeerSummaryState::PendingApproval);
                }
                other => panic!("unexpected device B join response: {other:?}"),
            }

            let invitation_b = device_b.request(&ControlRequest::new(
                3,
                ControlCommand::CreateInvitation {
                    lifetime_seconds: 600,
                    stun_server: None,
                },
            ))?;
            let share_code_b = match invitation_b.result {
                ControlResult::Ok {
                    data: ControlData::PairingInvitation { share_code, .. },
                } => share_code,
                other => panic!("unexpected device B invitation response: {other:?}"),
            };
            let imported = device_a.request(&ControlRequest::new(
                4,
                ControlCommand::ImportPairingInvitation {
                    share_code: share_code_b,
                },
            ))?;
            assert!(matches!(
                imported.result,
                ControlResult::Ok {
                    data: ControlData::Peers { .. }
                }
            ));

            let approved_b = device_a.request(&ControlRequest::new(
                5,
                ControlCommand::ApprovePeer {
                    device_id: device_id_b.clone(),
                    fingerprint: fingerprint_b,
                },
            ))?;
            match approved_b.result {
                ControlResult::Ok {
                    data: ControlData::Peers { peers },
                } => assert_eq!(peers[0].state, PeerSummaryState::Offline),
                other => panic!("unexpected device A approval response: {other:?}"),
            }
            let approved_a = device_b.request(&ControlRequest::new(
                4,
                ControlCommand::ApprovePeer {
                    device_id: device_id_a.clone(),
                    fingerprint: fingerprint_a,
                },
            ))?;
            match approved_a.result {
                ControlResult::Ok {
                    data: ControlData::Peers { peers },
                } => assert_eq!(peers[0].state, PeerSummaryState::Offline),
                other => panic!("unexpected device B approval response: {other:?}"),
            }

            let replay = device_b.request(&ControlRequest::new(
                5,
                ControlCommand::ImportPairingInvitation {
                    share_code: share_code_a,
                },
            ))?;
            assert!(matches!(
                replay.result,
                ControlResult::Error {
                    code: ControlErrorCode::Conflict,
                    ..
                }
            ));

            let revoked = device_a.request(&ControlRequest::new(
                6,
                ControlCommand::RejectPeer {
                    device_id: device_id_b.clone(),
                },
            ))?;
            match revoked.result {
                ControlResult::Ok {
                    data: ControlData::Peers { peers },
                } => assert_eq!(peers[0].state, PeerSummaryState::Revoked),
                other => panic!("unexpected device A revoke response: {other:?}"),
            }
            drop(device_a);
            let mut restarted_a =
                UserSessionProcess::spawn_with_local_app_data(&executable, &profile_a)?;
            let persisted =
                restarted_a.request(&ControlRequest::new(7, ControlCommand::ListPeers))?;
            match persisted.result {
                ControlResult::Ok {
                    data: ControlData::Peers { peers },
                } => {
                    assert_eq!(peers.len(), 1);
                    assert_eq!(peers[0].device_id, device_id_b);
                    assert_eq!(peers[0].state, PeerSummaryState::Revoked);
                }
                other => panic!("unexpected persisted peer response: {other:?}"),
            }
            Ok::<(), IpcError>(())
        })();

        let cleanup = std::fs::remove_dir_all(&root);
        result.unwrap();
        cleanup.unwrap();
    }
}
