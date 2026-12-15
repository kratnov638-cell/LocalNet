//go:build windows

package main

import (
	"net/netip"
	"testing"
)

func TestAppendServerReflexiveCandidateKeepsLocalPriorityAndCaps(t *testing.T) {
	candidates := make([]pairingInvitationCandidate, maxPairingCandidates)
	for index := range candidates {
		candidates[index] = pairingInvitationCandidate{
			Kind:     pairingCandidateLocalIPv4,
			Endpoint: netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 77, 0, byte(index + 2)}), 51820),
		}
	}
	mapped := netip.MustParseAddrPort("8.8.8.8:62000")
	updated, err := appendServerReflexiveCandidate(candidates, mapped)
	if err != nil {
		t.Fatal(err)
	}
	if len(updated) != maxPairingCandidates || updated[maxPairingCandidates-1] != (pairingInvitationCandidate{Kind: pairingCandidateServerReflexiveIPv4, Endpoint: mapped}) {
		t.Fatalf("server-reflexive candidate was not appended within the cap: %#v", updated)
	}
	for index := 0; index < maxPairingCandidates-1; index++ {
		if updated[index] != candidates[index] {
			t.Fatalf("local candidate priority/order changed at %d: %#v", index, updated[index])
		}
	}
	unchanged, err := appendServerReflexiveCandidate(updated, mapped)
	if err != nil || len(unchanged) != len(updated) || unchanged[maxPairingCandidates-1] != updated[maxPairingCandidates-1] {
		t.Fatalf("duplicate mapped candidate was not deduplicated: %#v err=%v", unchanged, err)
	}
	if _, err := appendServerReflexiveCandidate(candidates, netip.MustParseAddrPort("203.0.113.1:62000")); err == nil {
		t.Fatal("documentation-range mapped endpoint was accepted")
	}
}

func TestControlCreateInvitationAcceptsOnlyExplicitUsableIPv4STUNServer(t *testing.T) {
	lifetime := uint16(600)
	valid := "8.8.8.8:3478"
	request := controlRequest{
		Version:   controlProtocolVersion,
		RequestID: 1,
		Command: controlCommand{
			Op: "create_invitation", LifetimeSeconds: &lifetime, STUNServer: &valid,
		},
	}
	if err := validateControlRequest(request); err != nil {
		t.Fatalf("valid explicit STUN server rejected: %v", err)
	}
	for _, value := range []string{"stun.example.net:3478", "8.8.8.8:0", "127.0.0.1:3478", "203.0.113.1:3478", "8.8.8.8"} {
		invalid := value
		request.Command.STUNServer = &invalid
		if err := validateControlRequest(request); err == nil {
			t.Errorf("invalid STUN server %q was accepted", value)
		}
	}
	request.Command.STUNServer = nil
	if err := validateControlRequest(request); err != nil {
		t.Fatalf("invitation without STUN remains valid: %v", err)
	}
}
