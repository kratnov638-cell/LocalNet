//go:build windows

package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func testLocalNetwork() localNetwork {
	return localNetwork{
		NetworkID:        [16]byte{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
		OverlayPrefix:    netip.MustParsePrefix("10.77.0.0/24"),
		LocalOverlayIPv4: netip.MustParseAddr("10.77.0.1"),
		CreatedAt:        1_800_000_000,
	}
}

func TestLocalNetworkRecordRoundTrip(t *testing.T) {
	want := testLocalNetwork()
	if err := validateLocalNetwork(want); err != nil {
		t.Fatal(err)
	}
	record := encodeNetworkRecord(want)
	got, err := decodeNetworkRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("network record round trip changed state: got %#v, want %#v", got, want)
	}
}

func TestLocalNetworkRecordRejectsInvalidState(t *testing.T) {
	invalid := []localNetwork{
		{},
		{NetworkID: testLocalNetwork().NetworkID, OverlayPrefix: netip.MustParsePrefix("8.8.8.0/24"), LocalOverlayIPv4: netip.MustParseAddr("8.8.8.1"), CreatedAt: 1},
		{NetworkID: testLocalNetwork().NetworkID, OverlayPrefix: netip.MustParsePrefix("10.77.0.0/24"), LocalOverlayIPv4: netip.MustParseAddr("10.77.0.0"), CreatedAt: 1},
		{NetworkID: testLocalNetwork().NetworkID, OverlayPrefix: netip.MustParsePrefix("10.77.0.0/24"), LocalOverlayIPv4: netip.MustParseAddr("10.77.0.255"), CreatedAt: 1},
	}
	for index, network := range invalid {
		if err := validateLocalNetwork(network); err == nil {
			t.Errorf("invalid network state %d was accepted", index)
		}
	}

	record := encodeNetworkRecord(testLocalNetwork())
	record[0] = 'X'
	if _, err := decodeNetworkRecord(record); err == nil {
		t.Fatal("invalid network record magic was accepted")
	}
}

func TestProtectedNetworkEnvelopeRoundTrip(t *testing.T) {
	want := testLocalNetwork()
	plaintext := encodeNetworkRecord(want)
	defer clear(plaintext)
	envelope, err := protectNetworkRecord(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(envelope)
	got, err := decodeProtectedNetwork(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("protected network round trip changed state: got %#v, want %#v", got, want)
	}
}

func testInvitationForNetworkJoin() pairingInvitation {
	return pairingInvitation{
		NetworkID:     testLocalNetwork().NetworkID,
		DeviceID:      [16]byte{2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2},
		PublicKey:     [32]byte{3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3},
		OverlayPrefix: netip.MustParsePrefix("10.77.0.0/24"),
		OverlayIPv4:   netip.MustParseAddr("10.77.0.1"),
		ExpiresAt:     1_900_000_000,
		InvitationID:  [16]byte{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9},
		Candidates:    []pairingInvitationCandidate{},
	}
}

func testUserNetworkManager(t *testing.T) (*networkManager, string) {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "LocalNet")
	if err := ensureUserStateDirectory(directory); err != nil {
		t.Fatal(err)
	}
	manager, err := loadNetworkManagerAt(directory, readUserStateFile, writeNewUserStateFile)
	if err != nil {
		t.Fatal(err)
	}
	manager.routeSnapshot = func() ([]netip.Prefix, error) { return nil, nil }
	return manager, directory
}

func TestNetworkManagerJoinsInvitationAndPersistsDifferentLocalAddress(t *testing.T) {
	manager, directory := testUserNetworkManager(t)
	joined, err := manager.Join(testInvitationForNetworkJoin())
	if err != nil {
		t.Fatal(err)
	}
	if joined.NetworkID != testLocalNetwork().controlView().NetworkID || joined.OverlayPrefix != "10.77.0.0/24" || joined.LocalOverlayIPv4 != "10.77.0.2" {
		t.Fatalf("joined network has unexpected identity or address: %#v", joined)
	}
	reloaded, err := loadNetworkManagerAt(directory, readUserStateFile, writeNewUserStateFile)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := reloaded.Get(); !ok || got != joined {
		t.Fatalf("joined network did not survive reload: %#v, %v", got, ok)
	}
	if err := manager.RemoveIfMatches(testLocalNetwork().NetworkID); err != nil {
		t.Fatal(err)
	}
	if _, ok := manager.Get(); ok {
		t.Fatal("rollback did not clear the just-joined network")
	}
	if _, err := os.Stat(filepath.Join(directory, "network.dpapi")); !os.IsNotExist(err) {
		t.Fatalf("rollback did not remove the joined state file: %v", err)
	}
}

func TestNetworkManagerJoinRejectsRouteOverlapWithoutPersisting(t *testing.T) {
	manager, directory := testUserNetworkManager(t)
	manager.routeSnapshot = func() ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("10.77.0.0/16")}, nil
	}
	if _, err := manager.Join(testInvitationForNetworkJoin()); err == nil {
		t.Fatal("join accepted an overlay prefix that overlaps an existing route")
	}
	if _, ok := manager.Get(); ok {
		t.Fatal("failed join left an in-memory network")
	}
	if _, err := os.Stat(filepath.Join(directory, "network.dpapi")); !os.IsNotExist(err) {
		t.Fatalf("failed join persisted network state: %v", err)
	}
}
