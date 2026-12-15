package main

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func testQREnrollmentOffer() qrEnrollmentOffer {
	var offer qrEnrollmentOffer
	for index := range offer.NetworkID {
		offer.NetworkID[index] = byte(index + 1)
		offer.HostDeviceID[index] = byte(index + 17)
		offer.OfferID[index] = byte(index + 33)
	}
	for index := range offer.HostPublicKey {
		offer.HostPublicKey[index] = byte(index + 1)
		offer.Secret[index] = byte(index + 65)
	}
	offer.OverlayNetwork = netip.MustParsePrefix("10.77.0.0/24")
	offer.HostOverlayIPv4 = netip.MustParseAddr("10.77.0.1")
	offer.ClientOverlay = netip.MustParseAddr("10.77.0.2")
	offer.ExpiresAt = 1_800_000_000
	offer.Candidates = []qrEnrollmentCandidate{{
		Kind: 0, Endpoint: netip.MustParseAddrPort("192.168.1.139:54815"),
	}}
	return offer
}

func TestQREnrollmentOfferShareCodeRoundTrips(t *testing.T) {
	original := testQREnrollmentOffer()
	code, err := original.ShareCode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := parseQREnrollmentShareCode(code)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.NetworkID != original.NetworkID || decoded.HostDeviceID != original.HostDeviceID ||
		decoded.HostPublicKey != original.HostPublicKey || decoded.OverlayNetwork != original.OverlayNetwork ||
		decoded.HostOverlayIPv4 != original.HostOverlayIPv4 || decoded.ClientOverlay != original.ClientOverlay ||
		decoded.ExpiresAt != original.ExpiresAt || decoded.OfferID != original.OfferID || decoded.Secret != original.Secret ||
		len(decoded.Candidates) != 1 || decoded.Candidates[0] != original.Candidates[0] {
		t.Fatalf("decoded offer differs from original: %#v", decoded)
	}
}

func TestQREnrollmentVectorsMatchSharedGoKotlinFixture(t *testing.T) {
	contents, err := os.ReadFile("../../protocol/qr-enrollment-v1.golden.txt")
	if err != nil {
		t.Fatal(err)
	}
	fixture := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(contents)), "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), "=", 2)
		if len(parts) != 2 {
			t.Fatalf("malformed QR enrollment fixture line %q", line)
		}
		fixture[parts[0]] = parts[1]
	}
	offer := testQREnrollmentOffer()
	code, err := offer.ShareCode()
	if err != nil {
		t.Fatal(err)
	}
	if code != fixture["qr"] {
		t.Fatalf("QR fixture mismatch: got %s", code)
	}
	request := qrEnrollmentRegistration{OfferID: offer.OfferID, Nonce: 1}
	for index := range request.DeviceID {
		request.DeviceID[index] = byte(index + 90)
	}
	for index := range request.PublicKey {
		request.PublicKey[index] = byte(index + 120)
	}
	register, err := encodeQREnrollmentRegistration(request, offer.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(register) != fixture["register"] {
		t.Fatalf("register fixture mismatch: %s", hex.EncodeToString(register))
	}
	status, err := encodeQREnrollmentStatusRequest(qrEnrollmentStatusRequest{OfferID: offer.OfferID, DeviceID: request.DeviceID, Nonce: 2}, offer.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(status) != fixture["status"] {
		t.Fatalf("status fixture mismatch: %s", hex.EncodeToString(status))
	}
	response, err := encodeQREnrollmentResponse(qrEnrollmentResponse{
		State: qrEnrollmentApproved, OfferID: offer.OfferID, DeviceID: request.DeviceID,
		OverlayIPv4: netip.MustParseAddr("10.77.0.2"), HostKey: offer.HostPublicKey, RequestNonce: 1,
	}, offer.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(response) != fixture["response"] {
		t.Fatalf("response fixture mismatch: %s", hex.EncodeToString(response))
	}
}

func TestQREnrollmentOfferRejectsMalformedAndTamperedPayloads(t *testing.T) {
	code, err := testQREnrollmentOffer().ShareCode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseQREnrollmentShareCode("wrong-prefix" + code); err == nil {
		t.Fatal("accepted an invalid QR prefix")
	}
	encoded, err := testQREnrollmentOffer().encode()
	if err != nil {
		t.Fatal(err)
	}
	encoded[73] = 31 // Prefix no longer matches the canonical 10.77.0.0/24 offer.
	if _, err := decodeQREnrollmentOffer(encoded); err == nil {
		t.Fatal("accepted a tampered overlay prefix")
	}
	encoded, err = testQREnrollmentOffer().encode()
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded, 0)
	if _, err := decodeQREnrollmentOffer(encoded); err == nil {
		t.Fatal("accepted trailing QR payload bytes")
	}
}

func TestQREnrollmentRegistrationUsesDomainSeparatedHMAC(t *testing.T) {
	offer := testQREnrollmentOffer()
	request := qrEnrollmentRegistration{OfferID: offer.OfferID, Nonce: 1}
	for index := range request.DeviceID {
		request.DeviceID[index] = byte(index + 90)
	}
	for index := range request.PublicKey {
		request.PublicKey[index] = byte(index + 120)
	}
	packet, err := encodeQREnrollmentRegistration(request, offer.Secret)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeQREnrollmentRegistration(packet, offer.Secret)
	if err != nil || decoded != request {
		t.Fatalf("decoded registration=%#v err=%v", decoded, err)
	}
	if _, err := decodeQREnrollmentRegistration(packet, [32]byte{1}); err != errQREnrollmentAuth {
		t.Fatalf("wrong secret error=%v", err)
	}
	tampered := append([]byte(nil), packet...)
	tampered[38] ^= 0x80
	if _, err := decodeQREnrollmentRegistration(tampered, offer.Secret); err != errQREnrollmentAuth {
		t.Fatalf("tampered registration error=%v", err)
	}
	statusPacket, err := encodeQREnrollmentStatusRequest(qrEnrollmentStatusRequest{
		OfferID: request.OfferID, DeviceID: request.DeviceID, Nonce: 1,
	}, offer.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(packet[70:], statusPacket[38:]) {
		t.Fatal("registration and status HMACs unexpectedly match across domains and payloads")
	}
}

func TestQREnrollmentStatusAndResponseAreAuthenticated(t *testing.T) {
	offer := testQREnrollmentOffer()
	request := qrEnrollmentStatusRequest{OfferID: offer.OfferID, Nonce: 1}
	for index := range request.DeviceID {
		request.DeviceID[index] = byte(index + 1)
	}
	packet, err := encodeQREnrollmentStatusRequest(request, offer.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := decodeQREnrollmentStatusRequest(packet, offer.Secret); err != nil || decoded != request {
		t.Fatalf("decoded status=%#v err=%v", decoded, err)
	}
	response := qrEnrollmentResponse{
		State: qrEnrollmentApproved, OfferID: offer.OfferID, DeviceID: request.DeviceID,
		OverlayIPv4: offer.ClientOverlay, HostKey: offer.HostPublicKey, RequestNonce: 1,
	}
	responsePacket, err := encodeQREnrollmentResponse(response, offer.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := decodeQREnrollmentResponse(responsePacket, offer.Secret); err != nil || decoded != response {
		t.Fatalf("decoded response=%#v err=%v", decoded, err)
	}
	responsePacket[42] ^= 1
	if _, err := decodeQREnrollmentResponse(responsePacket, offer.Secret); err != errQREnrollmentAuth {
		t.Fatalf("tampered response error=%v", err)
	}
}
