package main

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestPairingInvitationV2MatchesRustGoldenFixture(t *testing.T) {
	fixture, err := os.ReadFile("..\\..\\protocol\\pairing-invitation-v2.golden.hex")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := hex.DecodeString(strings.TrimSpace(string(fixture)))
	if err != nil {
		t.Fatal(err)
	}
	invitation, err := decodePairingInvitation(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if invitation.OverlayPrefix != netip.MustParsePrefix("10.203.0.0/24") || invitation.OverlayIPv4 != netip.MustParseAddr("10.203.0.2") {
		t.Fatalf("unexpected overlay fields: %#v", invitation)
	}
	wantCandidates := []pairingInvitationCandidate{
		{Kind: pairingCandidateLocalIPv4, Endpoint: netip.MustParseAddrPort("192.168.10.25:51820")},
		{Kind: pairingCandidateServerReflexiveIPv4, Endpoint: netip.MustParseAddrPort("8.8.8.8:3478")},
	}
	if invitation.ExpiresAt != 0x0102030405060708 || !reflect.DeepEqual(invitation.Candidates, wantCandidates) {
		t.Fatalf("unexpected expiry or candidate fields: %#v; want candidates %#v", invitation, wantCandidates)
	}
	reencoded, err := invitation.encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reencoded, encoded) {
		t.Fatalf("Go encoding differs from Rust golden fixture\nactual: %x\nexpected: %x", reencoded, encoded)
	}
	shareCode, err := invitation.toShareCode()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(shareCode, pairingInvitationPrefix) || !validPairingShareCode(shareCode) {
		t.Fatal("Go-generated v2 invitation share code was rejected")
	}
	decoded, err := decodePairingInvitationShareCode(shareCode)
	if err != nil || !reflect.DeepEqual(decoded, invitation) {
		t.Fatalf("share-code round trip failed: %#v, %v", decoded, err)
	}
}

func TestPairingInvitationCandidateLimitIsEight(t *testing.T) {
	identity := &controlIdentityData{DeviceID: strings.Repeat("1", 32), PublicKey: strings.Repeat("2", 64)}
	network := controlNetworkData{NetworkID: strings.Repeat("3", 32), OverlayPrefix: "10.77.0.0/24", LocalOverlayIPv4: "10.77.0.1"}
	candidates := make([]pairingInvitationCandidate, maxPairingCandidates)
	for i := range candidates {
		candidates[i] = pairingInvitationCandidate{
			Kind:     pairingCandidateLocalIPv4,
			Endpoint: netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 168, 10, byte(25 + i)}), uint16(51820+i)),
		}
	}
	if _, _, err := createPairingInvitation(identity, network, 300, 1_800_000_000, candidates...); err != nil {
		t.Fatalf("eight candidates should be accepted: %v", err)
	}
	tooMany := append(candidates, pairingInvitationCandidate{Kind: pairingCandidateServerReflexiveIPv4, Endpoint: netip.MustParseAddrPort("8.8.8.8:3478")})
	if _, _, err := createPairingInvitation(identity, network, 300, 1_800_000_000, tooMany...); err == nil {
		t.Fatal("nine candidates should be rejected")
	}
}

func TestPairingInvitationRejectsInvalidNoncePrefixAndOverlay(t *testing.T) {
	base := validPairingCodeBytes()
	zeroNonce := append([]byte(nil), base...)
	clear(zeroNonce[86:102])
	if validPairingShareCode(pairingCode(zeroNonce)) {
		t.Fatal("accepted an all-zero one-time invitation ID")
	}

	invalidPrefix := append([]byte(nil), base...)
	invalidPrefix[73] = 31
	if validPairingShareCode(pairingCode(invalidPrefix)) {
		t.Fatal("accepted an overlay prefix longer than /30")
	}

	networkAddress := append([]byte(nil), base...)
	copy(networkAddress[74:78], []byte{10, 203, 0, 0})
	if validPairingShareCode(pairingCode(networkAddress)) {
		t.Fatal("accepted the subnet network address as a peer address")
	}
}

func TestCreatePairingInvitationIncludesBoundEndpointCandidates(t *testing.T) {
	identity := &controlIdentityData{
		DeviceID:  strings.Repeat("1", 32),
		PublicKey: strings.Repeat("2", 64),
	}
	network := controlNetworkData{
		NetworkID:        strings.Repeat("3", 32),
		OverlayPrefix:    "10.77.0.0/24",
		LocalOverlayIPv4: "10.77.0.1",
	}
	candidate := pairingInvitationCandidate{
		Kind:     pairingCandidateLocalIPv4,
		Endpoint: netip.MustParseAddrPort("192.168.10.25:51820"),
	}
	shareCode, _, err := createPairingInvitation(identity, network, 300, 1_800_000_000, candidate)
	if err != nil {
		t.Fatalf("create invitation with endpoint candidate: %v", err)
	}
	invitation, err := decodePairingInvitationShareCode(shareCode)
	if err != nil {
		t.Fatalf("decode invitation: %v", err)
	}
	if len(invitation.Candidates) != 1 || invitation.Candidates[0] != candidate {
		t.Fatalf("invitation candidates = %#v, want %#v", invitation.Candidates, []pairingInvitationCandidate{candidate})
	}
}

func TestPairingInvitationRoundTripsPeerReflexiveCandidateKind(t *testing.T) {
	identity := &controlIdentityData{DeviceID: strings.Repeat("1", 32), PublicKey: strings.Repeat("2", 64)}
	network := controlNetworkData{NetworkID: strings.Repeat("3", 32), OverlayPrefix: "10.77.0.0/24", LocalOverlayIPv4: "10.77.0.1"}
	candidate := pairingInvitationCandidate{
		Kind: pairingCandidatePeerReflexiveIPv4, Endpoint: netip.MustParseAddrPort("100.64.10.2:51820"),
	}
	shareCode, _, err := createPairingInvitation(identity, network, 300, 1_800_000_000, candidate)
	if err != nil {
		t.Fatalf("create invitation with authenticated peer-reflexive candidate: %v", err)
	}
	decoded, err := decodePairingInvitationShareCode(shareCode)
	if err != nil {
		t.Fatalf("decode invitation: %v", err)
	}
	if len(decoded.Candidates) != 1 || decoded.Candidates[0] != candidate {
		t.Fatalf("peer-reflexive candidate did not round-trip: %#v", decoded.Candidates)
	}
}
