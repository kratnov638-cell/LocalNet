//go:build !windows

package main

import "errors"

var errWintunRuntimeUnavailable = errors.New("required side-by-side Wintun runtime is unavailable")

func isWindowsService() (bool, error) {
	return false, nil
}

func runWindowsService() error {
	return errors.New("LocalNet Windows service is supported only on Windows")
}

func runUserSession() error {
	return errors.New("LocalNet user-session host is supported only on Windows")
}

func handleServiceManagementCommand(_ []string) (bool, error) {
	return false, nil
}
