package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func pairingInvitationGoldenShareCode(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("..\\..\\protocol\\pairing-invitation-v2.golden.hex")
	if err != nil {
		t.Fatal(err)
	}
	return pairingInvitationPrefix + strings.TrimSpace(string(data))
}

func TestPairingControlRequestsDecodeRustGoldenFixtures(t *testing.T) {
	for _, path := range []string{
		"..\\..\\protocol\\control-v1-create-invitation.request.json",
		"..\\..\\protocol\\control-v1-import-pairing-invitation.request.json",
		"..\\..\\protocol\\control-v1-list-peers.request.json",
		"..\\..\\protocol\\control-v1-approve-peer.request.json",
		"..\\..\\protocol\\control-v1-join-network.request.json",
	} {
		if _, err := decodeControlRequest(framedJSON(t, path)); err != nil {
			t.Errorf("could not decode Rust pairing fixture %s: %v", path, err)
		}
	}
}

func TestPairingControlResponsesMatchRustGoldenFixtures(t *testing.T) {
	shareCode := pairingInvitationGoldenShareCode(t)
	invitationFrame, err := encodePairingInvitationResponse(11, shareCode, 0x0102030405060708)
	if err != nil {
		t.Fatal(err)
	}
	expectedInvitation := framedJSON(t, "..\\..\\protocol\\control-v1-pairing-invitation.response.json")
	if !bytes.Equal(invitationFrame, expectedInvitation) {
		t.Fatalf("pairing invitation response differs from Rust fixture\nactual: %s\nexpected: %s", invitationFrame[4:], expectedInvitation[4:])
	}
	peersFrame, err := encodePeersResponse(13, []controlPeerSummary{{
		DeviceID:    strings.Repeat("02", 16),
		Fingerprint: "648aa5c579fb30f38af744d97d6ec840",
		OverlayIPv4: "10.203.0.2",
		State:       peerStatePending,
	}})
	if err != nil {
		t.Fatal(err)
	}
	expectedPeers := framedJSON(t, "..\\..\\protocol\\control-v1-peers.response.json")
	if !bytes.Equal(peersFrame, expectedPeers) {
		t.Fatalf("peer list response differs from Rust fixture\nactual: %s\nexpected: %s", peersFrame[4:], expectedPeers[4:])
	}
}
