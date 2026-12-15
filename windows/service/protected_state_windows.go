//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func replaceUserStateFile(path string, data []byte) error {
	userSID, err := currentUserSID()
	if err != nil {
		return err
	}
	sddl := userFileDACL(userSID)
	return atomicReplaceProtectedFile(path, data, sddl,
		func(target, descriptor string) error { return setUserAndSystemDACL(target, descriptor) },
		func(target, descriptor string) error { return verifyUserAndSystemPath(target, userSID, descriptor) },
	)
}

func replaceIdentityFile(path string, data []byte) error {
	return atomicReplaceProtectedFile(path, data, identityFileDACL,
		func(target, descriptor string) error { return setSystemOnlyDACL(target, descriptor) },
		func(target, descriptor string) error { return verifySystemOnlyPath(target, descriptor) },
	)
}

func atomicReplaceProtectedFile(
	path string,
	data []byte,
	sddl string,
	setDACL func(string, string) error,
	verify func(string, string) error,
) error {
	if len(data) == 0 {
		return errors.New("refusing to persist an empty protected LocalNet state")
	}
	attributes, attributeErr := windows.GetFileAttributes(windows.StringToUTF16Ptr(path))
	if attributeErr == nil {
		if attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.New("existing protected state path is not a regular file")
		}
		if err := verify(path, sddl); err != nil {
			return fmt.Errorf("existing protected state failed its security check: %w", err)
		}
	} else if !errors.Is(attributeErr, windows.ERROR_FILE_NOT_FOUND) {
		return fmt.Errorf("inspect existing protected state: %w", attributeErr)
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".localnet-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary protected state: %w", err)
	}
	temporaryPath := file.Name()
	committed := false
	defer func() {
		_ = file.Close()
		if !committed {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := setDACL(temporaryPath, sddl); err != nil {
		return fmt.Errorf("secure temporary protected state: %w", err)
	}
	if err := verify(temporaryPath, sddl); err != nil {
		return err
	}
	written, err := file.Write(data)
	if err != nil {
		return fmt.Errorf("write temporary protected state: %w", err)
	}
	if written != len(data) {
		return errors.New("short write while persisting protected LocalNet state")
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("flush temporary protected state: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close temporary protected state: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("atomically replace protected LocalNet state: %w", err)
	}
	committed = true
	return verify(path, sddl)
}
