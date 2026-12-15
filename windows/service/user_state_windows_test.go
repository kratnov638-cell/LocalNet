//go:build windows

package main

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestUserStateSecurityDescriptorTemplates(t *testing.T) {
	userSID, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{userDirectoryDACL(userSID), userFileDACL(userSID)} {
		descriptor, err := windows.SecurityDescriptorFromString(expected)
		if err != nil {
			t.Fatalf("invalid user-state security descriptor %q: %v", expected, err)
		}
		sddl := descriptor.String()
		index := strings.Index(sddl, "D:")
		if index < 0 || sddl[index:] != expected {
			t.Fatalf("user-state DACL did not round-trip: got %q, want %q", sddl, expected)
		}
	}
}

func TestUserStateStorageCreatesAndReloadsProtectedIdentity(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "LocalNet")
	if err := ensureUserStateDirectory(directory); err != nil {
		t.Fatal(err)
	}
	first, err := loadOrCreateIdentityIn(directory, readUserStateFile, writeNewUserStateFile)
	if err != nil {
		t.Fatal(err)
	}
	defer first.zeroPrivateKey()
	second, err := loadOrCreateIdentityIn(directory, readUserStateFile, writeNewUserStateFile)
	if err != nil {
		t.Fatal(err)
	}
	defer second.zeroPrivateKey()
	if first.DeviceID != second.DeviceID || first.PrivateKey != second.PrivateKey || first.PublicKey != second.PublicKey {
		t.Fatal("user-scoped identity changed after protected persistence and reload")
	}
	if err := verifyUserAndSystemPath(
		filepath.Join(directory, "identity.dpapi"),
		mustCurrentUserSID(t),
		userFileDACL(mustCurrentUserSID(t)),
	); err != nil {
		t.Fatal(err)
	}
}

func TestUserStateNetworkManagerPersistsAndReloadsNetwork(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "LocalNet")
	if err := ensureUserStateDirectory(directory); err != nil {
		t.Fatal(err)
	}
	manager, err := loadNetworkManagerAt(directory, readUserStateFile, writeNewUserStateFile)
	if err != nil {
		t.Fatal(err)
	}
	manager.routeSnapshot = func() ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("10.77.0.0/16")}, nil
	}
	created, err := manager.Create()
	if err != nil {
		t.Fatal(err)
	}
	if created.OverlayPrefix != "10.78.0.0/24" || created.LocalOverlayIPv4 != "10.78.0.1" {
		t.Fatalf("unexpected network selected around route conflict: %#v", created)
	}
	if _, err := manager.Create(); err != errNetworkAlreadyExists {
		t.Fatalf("second network creation should conflict, got %v", err)
	}

	reloaded, err := loadNetworkManagerAt(directory, readUserStateFile, writeNewUserStateFile)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reloaded.Get()
	if !ok || got != created {
		t.Fatalf("persisted network did not survive reload: got %#v, present=%t, want %#v", got, ok, created)
	}
}

func mustCurrentUserSID(t *testing.T) string {
	t.Helper()
	sid, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	return sid
}
