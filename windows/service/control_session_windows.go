//go:build windows

package main

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const ownerSubKey = "Parameters\\LocalNetSessionOwner"
const ownerValue = "OwnerSid"
const ownerRegistrySDDL = "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)"

var (
	regCreateOwnerKey = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyExW")
	querySessionInfo  = windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSQuerySessionInformationW")
)

func ownerServiceRegistryPath() string { return `SYSTEM\CurrentControlSet\Services\` + serviceName }

func loadEnrolledOwner() (string, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, ownerServiceRegistryPath()+`\`+ownerSubKey, registry.QUERY_VALUE|windows.READ_CONTROL)
	if errors.Is(err, registry.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer key.Close()
	return readOwnerSID(key)
}

func readOwnerSID(key registry.Key) (string, error) {
	descriptor, err := windows.GetSecurityInfo(windows.Handle(key), windows.SE_REGISTRY_KEY, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	if err := validateOwnerRegistryDescriptor(descriptor); err != nil {
		return "", err
	}
	value, typ, err := key.GetStringValue(ownerValue)
	if err != nil {
		return "", fmt.Errorf("read enrolled owner: %w", err)
	}
	sid, err := windows.StringToSid(value)
	if err != nil || typ != registry.SZ || sid.String() != value || !eligibleOwnerSID(sid) {
		return "", errors.New("invalid enrolled session owner")
	}
	return value, nil
}

// Treat an existing key with broad, inherited or unexpected access as corrupt.
func validateOwnerRegistryDescriptor(desc *windows.SECURITY_DESCRIPTOR) error {
	owner, _, ownerErr := desc.Owner()
	flags, _, flagErr := desc.Control()
	acl, _, aclErr := desc.DACL()
	invalid := errors.New("unsafe LocalNet session-owner registry permissions")
	if ownerErr != nil || flagErr != nil || aclErr != nil || owner == nil ||
		!owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
		flags&windows.SE_DACL_PROTECTED == 0 || acl == nil || acl.AceCount != 2 {
		return invalid
	}
	var system, admins bool
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil || ace == nil ||
			ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags != 0 ||
			ace.Mask != registry.ALL_ACCESS {
			return invalid
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() {
			return invalid
		}
		system = system || sid.IsWellKnown(windows.WinLocalSystemSid)
		admins = admins || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
	}
	if !system || !admins {
		return invalid
	}
	return nil
}

func eligibleOwnerSID(sid *windows.SID) bool {
	return sid != nil && sid.IsValid() && !sid.IsWellKnown(windows.WinLocalSystemSid) &&
		!sid.IsWellKnown(windows.WinLocalServiceSid) && !sid.IsWellKnown(windows.WinNetworkServiceSid) &&
		!sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

func enrollSessionOwner() error {
	if err := elevated(); err != nil {
		return err
	}
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	sessionID, err := tokenSessionID(token)
	if err != nil || sessionID == 0 || !eligibleOwnerSID(user.User.Sid) {
		return errors.New("session owner must be enrolled from an elevated interactive Windows session")
	}

	parent, err := registry.OpenKey(registry.LOCAL_MACHINE, ownerServiceRegistryPath(), registry.CREATE_SUB_KEY)
	if err != nil {
		return err
	}
	defer parent.Close()
	desc, err := windows.SecurityDescriptorFromString(ownerRegistrySDDL)
	if err != nil {
		return err
	}
	attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: desc}
	name, err := windows.UTF16PtrFromString(ownerSubKey)
	if err != nil {
		return err
	}
	var raw windows.Handle
	var disposition uint32
	result, _, _ := regCreateOwnerKey.Call(uintptr(parent), uintptr(unsafe.Pointer(name)), 0, 0, 0,
		registry.QUERY_VALUE|registry.SET_VALUE|windows.READ_CONTROL, uintptr(unsafe.Pointer(&attrs)), uintptr(unsafe.Pointer(&raw)), uintptr(unsafe.Pointer(&disposition)))
	if result != 0 {
		return syscall.Errno(result)
	}
	key := registry.Key(raw)
	defer key.Close()
	const registryCreatedNewKey = 1
	if disposition != registryCreatedNewKey {
		// An existing owner remains valid when another administrator upgrades the
		// service. Never replace or silently repair an existing ownership value.
		_, err := readOwnerSID(key)
		return err
	}
	return key.SetStringValue(ownerValue, user.User.Sid.String())
}

func sessionPipeIdentity(sessionID uint32) (pipeIdentity, error) {
	if sessionID == 0 || sessionID == 0xffffffff {
		return pipeIdentity{}, errors.New("no interactive session")
	}
	var token windows.Token
	if err := windows.WTSQueryUserToken(sessionID, &token); err != nil {
		return pipeIdentity{}, err
	}
	defer token.Close()
	identity, err := identityFromToken(token)
	if err != nil || identity.SessionID != sessionID {
		return pipeIdentity{}, errors.New("could not validate session token identity")
	}
	return identity, nil
}

func controlSessionIdentity() (pipeIdentity, error) {
	owner, err := loadEnrolledOwner()
	if err != nil {
		return pipeIdentity{}, fmt.Errorf("read LocalNet session owner: %w", err)
	}
	if owner == "" {
		return activeConsolePipeIdentity()
	}
	console := windows.WTSGetActiveConsoleSessionId()
	var entries *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &entries, &count); err != nil {
		return pipeIdentity{}, err
	}
	if entries == nil || count == 0 {
		return pipeIdentity{}, errors.New("no interactive session for LocalNet owner")
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(entries)))

	sessions := unsafe.Slice(entries, count)
	for _, session := range sessions {
		if session.SessionID != 0 && session.SessionID == console && session.State == windows.WTSActive {
			identity, err := sessionPipeIdentity(console)
			if err == nil && identity.SID == owner {
				return identity, nil
			}
			if err != nil && !errors.Is(err, windows.ERROR_NO_TOKEN) {
				return pipeIdentity{}, err
			}
			break
		}
	}

	return selectOwnerRemoteSession(owner, console, sessions)
}

func selectOwnerRemoteSession(owner string, console uint32, sessions []windows.WTS_SESSION_INFO) (pipeIdentity, error) {
	var selected pipeIdentity
	for _, session := range sessions {
		if session.SessionID == 0 || session.SessionID == console || session.State != windows.WTSActive {
			continue
		}
		protocol, err := sessionProtocol(session.SessionID)
		if err != nil {
			return pipeIdentity{}, err
		}
		if protocol != 2 {
			continue
		}
		identity, err := sessionPipeIdentity(session.SessionID)
		if errors.Is(err, windows.ERROR_NO_TOKEN) {
			continue
		}
		if err != nil {
			return pipeIdentity{}, err
		}
		if err := addOwnerSession(owner, identity, &selected); err != nil {
			return pipeIdentity{}, err
		}
	}
	if selected.SID == "" {
		return pipeIdentity{}, errors.New("no active console or RDP session for the enrolled LocalNet owner")
	}
	return selected, nil
}

func sessionProtocol(sessionID uint32) (uint16, error) {
	const wtsClientProtocolType = 16
	var buffer *uint16
	var returned uint32
	status, _, err := querySessionInfo.Call(0, uintptr(sessionID), wtsClientProtocolType, uintptr(unsafe.Pointer(&buffer)), uintptr(unsafe.Pointer(&returned)))
	if status == 0 {
		return 0, fmt.Errorf("query session transport: %w", err)
	}
	if buffer == nil {
		return 0, errors.New("missing WTS session transport")
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buffer)))
	if returned != 2 {
		return 0, errors.New("unexpected WTS session transport size")
	}
	return *buffer, nil
}
