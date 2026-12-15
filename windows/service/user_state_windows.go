//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

func loadOrCreateUserIdentity() (localIdentity, error) {
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		return localIdentity{}, errors.New("LOCALAPPDATA environment variable is unavailable")
	}
	directory := filepath.Join(localAppData, "LocalNet")
	if err := ensureUserStateDirectory(directory); err != nil {
		return localIdentity{}, err
	}
	return loadOrCreateIdentityIn(directory, readUserStateFile, writeNewUserStateFile)
}

func loadUserNetworkManager() (*networkManager, error) {
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		return nil, errors.New("LOCALAPPDATA environment variable is unavailable")
	}
	directory := filepath.Join(localAppData, "LocalNet")
	if err := ensureUserStateDirectory(directory); err != nil {
		return nil, err
	}
	return loadNetworkManagerAt(directory, readUserStateFile, writeNewUserStateFile)
}

func currentUserSID() (string, error) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return "", fmt.Errorf("open current process token: %w", err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("read current user SID: %w", err)
	}
	if user.User.Sid == nil {
		return "", errors.New("current process token has no user SID")
	}
	return user.User.Sid.String(), nil
}

func userDirectoryDACL(userSID string) string {
	return fmt.Sprintf("D:P(A;OICI;FA;;;%s)(A;OICI;FA;;;SY)", userSID)
}

func userFileDACL(userSID string) string {
	return fmt.Sprintf("D:P(A;;FA;;;%s)(A;;FA;;;SY)", userSID)
}

func ensureUserStateDirectory(path string) error {
	userSID, err := currentUserSID()
	if err != nil {
		return err
	}
	expectedDACL := userDirectoryDACL(userSID)
	attributes, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(path))
	if err == nil {
		if attributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.New("LocalNet user-state path is not a regular directory")
		}
		return verifyUserAndSystemPath(path, userSID, expectedDACL)
	}
	if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return fmt.Errorf("inspect LocalNet user-state directory: %w", err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create LocalNet user-state directory: %w", err)
		}
		return verifyUserAndSystemPath(path, userSID, expectedDACL)
	}
	if err := setUserAndSystemDACL(path, expectedDACL); err != nil {
		return fmt.Errorf("secure LocalNet user-state directory: %w", err)
	}
	return verifyUserAndSystemPath(path, userSID, expectedDACL)
}

func readUserStateFile(path string) ([]byte, error) {
	return readUserStateFileLimit(path, maxIdentityFileSize)
}

func readUserStateFileLimit(path string, maximumSize int64) ([]byte, error) {
	attributes, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(path))
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("inspect LocalNet user-state file: %w", err)
	}
	if attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, errors.New("LocalNet user-state path is not a regular file")
	}
	userSID, err := currentUserSID()
	if err != nil {
		return nil, err
	}
	if err := verifyUserAndSystemPath(path, userSID, userFileDACL(userSID)); err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat LocalNet user-state file: %w", err)
	}
	if info.Size() < identityEnvelopeSize || info.Size() > maximumSize {
		return nil, errors.New("LocalNet user-state file size is outside the accepted bounds")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read LocalNet user-state file: %w", err)
	}
	return data, nil
}

func writeNewUserStateFile(path string, data []byte) error {
	userSID, err := currentUserSID()
	if err != nil {
		return err
	}
	expectedDACL := userFileDACL(userSID)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("create LocalNet user-state file: %w", err)
	}
	defer file.Close()
	if err := setUserAndSystemDACL(path, expectedDACL); err != nil {
		return fmt.Errorf("secure LocalNet user-state file: %w", err)
	}
	if err := verifyUserAndSystemPath(path, userSID, expectedDACL); err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("write LocalNet user-state file: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("flush LocalNet user-state file: %w", err)
	}
	return verifyUserAndSystemPath(path, userSID, expectedDACL)
}

func setUserAndSystemDACL(path, sddl string) error {
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return errors.New("could not construct LocalNet user-state DACL")
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

func verifyUserAndSystemPath(path, userSID, expectedDACL string) error {
	descriptor, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("read LocalNet user-state security: %w", err)
	}
	owner, ownerDefaulted, err := descriptor.Owner()
	if err != nil || ownerDefaulted || owner == nil || owner.String() != userSID {
		return errors.New("LocalNet user-state path is not owned by the current user")
	}
	control, _, err := descriptor.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("LocalNet user-state path DACL is not protected")
	}
	if _, defaulted, err := descriptor.DACL(); err != nil || defaulted {
		return errors.New("LocalNet user-state path DACL is missing or defaulted")
	}
	sddl := descriptor.String()
	index := strings.Index(sddl, "D:")
	actualDACL := ""
	if index >= 0 {
		actualDACL = sddl[index:]
		// Windows may report the AUTO_INHERITED control bit as `AI` even
		// when the DACL is protected. The ACE list must still match exactly.
		actualDACL = strings.Replace(actualDACL, "D:PAI(", "D:P(", 1)
	}
	if actualDACL != expectedDACL {
		return fmt.Errorf("LocalNet user-state DACL does not match the user/SYSTEM policy: %s", sddl)
	}
	return nil
}
