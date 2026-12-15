//go:build windows

package main

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func peerTestBytes16(value byte) [16]byte {
	var result [16]byte
	for index := range result {
		result[index] = value
	}
	return result
}

func peerTestBytes32(value byte) [32]byte {
	var result [32]byte
	for index := range result {
		result[index] = value
	}
	return result
}

func testPeerStoreNetwork() controlNetworkData {
	networkID := peerTestBytes16(1)
	return controlNetworkData{
		NetworkID:        hex.EncodeToString(networkID[:]),
		OverlayPrefix:    "10.77.0.0/24",
		LocalOverlayIPv4: "10.77.0.1",
	}
}

func testPeerStoreIdentity() *controlIdentityData {
	publicKey := peerTestBytes32(8)
	deviceID := peerTestBytes16(9)
	return &controlIdentityData{
		DeviceID:    hex.EncodeToString(deviceID[:]),
		PublicKey:   hex.EncodeToString(publicKey[:]),
		Fingerprint: fingerprintPublicKey(publicKey[:]),
	}
}

func testPeerInvitation(now uint64) pairingInvitation {
	return pairingInvitation{
		NetworkID:     peerTestBytes16(1),
		DeviceID:      peerTestBytes16(2),
		PublicKey:     peerTestBytes32(3),
		OverlayPrefix: netip.MustParsePrefix("10.77.0.0/24"),
		OverlayIPv4:   netip.MustParseAddr("10.77.0.2"),
		ExpiresAt:     now + 600,
		InvitationID:  peerTestBytes16(5),
		Candidates:    []pairingInvitationCandidate{},
	}
}

func testUserPeerManager(t *testing.T) (*peerManager, string) {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "LocalNet")
	if err := ensureUserStateDirectory(directory); err != nil {
		t.Fatal(err)
	}
	manager, err := loadPeerManagerAt(directory, readUserPeerStore, replaceUserStateFile)
	if err != nil {
		t.Fatal(err)
	}
	return manager, directory
}

type fixedAuthenticatedHandshake struct {
	publicKey string
	when      time.Time
}

type retryablePeerRemoval struct {
	fail    bool
	removed []string
}

func (source *retryablePeerRemoval) LatestAuthenticatedHandshake(string) (time.Time, bool, error) {
	return time.Time{}, false, nil
}

func (source *retryablePeerRemoval) RemovePeer(publicKey string) error {
	if source.fail {
		return errors.New("simulated WireGuard UAPI removal failure")
	}
	source.removed = append(source.removed, publicKey)
	return nil
}

func (source fixedAuthenticatedHandshake) LatestAuthenticatedHandshake(publicKey string) (time.Time, bool, error) {
	if publicKey != source.publicKey {
		return time.Time{}, false, nil
	}
	return source.when, true, nil
}

func TestPeerManagerPersistsApprovalAndPreventsInvitationReplay(t *testing.T) {
	now := uint64(time.Now().Unix())
	manager, directory := testUserPeerManager(t)
	invitation := testPeerInvitation(now)
	shareCode, err := invitation.toShareCode()
	if err != nil {
		t.Fatal(err)
	}
	network := testPeerStoreNetwork()
	identity := testPeerStoreIdentity()

	pending, err := manager.Import(shareCode, network, identity, now)
	if err != nil {
		t.Fatal(err)
	}
	if pending.State != peerStatePending || pending.Fingerprint != fingerprintPublicKey(invitation.PublicKey[:]) {
		t.Fatalf("unexpected pending peer summary: %#v", pending)
	}
	if manager.PendingCount() != 1 {
		t.Fatalf("pending count = %d, want 1", manager.PendingCount())
	}
	if _, err := manager.Import(shareCode, network, identity, now); err != errPeerInvitationReplay {
		t.Fatalf("replayed invitation should be rejected, got %v", err)
	}
	if err := manager.Approve(pending.DeviceID, "0000000000000000", now); err != errPeerFingerprint {
		t.Fatalf("wrong fingerprint should be rejected, got %v", err)
	}
	if err := manager.Approve(pending.DeviceID, pending.Fingerprint, now); err != nil {
		t.Fatal(err)
	}
	if manager.PendingCount() != 0 || manager.List()[0].State != peerStateOffline {
		t.Fatalf("peer was not moved to approved/offline state: %#v", manager.List())
	}

	reloaded, err := loadPeerManagerAt(directory, readUserPeerStore, replaceUserStateFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.List(); len(got) != 1 || got[0].State != peerStateOffline || got[0].Fingerprint != pending.Fingerprint {
		t.Fatalf("peer approval did not survive DPAPI persistence: %#v", got)
	}
	if err := verifyUserAndSystemPath(filepath.Join(directory, "peers.dpapi"), mustCurrentUserSID(t), userFileDACL(mustCurrentUserSID(t))); err != nil {
		t.Fatal(err)
	}
	if err := reloaded.Reject(pending.DeviceID); err != nil {
		t.Fatal(err)
	}
	if reloaded.List()[0].State != peerStateRevoked {
		t.Fatal("rejected peer was not marked revoked")
	}
}

func TestQREnrollmentOfferClaimsExactlyOneDeviceAndSurvivesRestart(t *testing.T) {
	now := uint64(time.Now().Unix())
	manager, directory := testUserPeerManager(t)
	network := testPeerStoreNetwork()
	identity := testPeerStoreIdentity()
	candidates := []pairingInvitationCandidate{{Kind: 0, Endpoint: netip.MustParseAddrPort("192.168.1.139:54815")}}
	code, expiresAt, err := manager.CreateQREnrollmentOffer(network, identity, candidates, now)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := parseQREnrollmentShareCode(code)
	if err != nil || expiresAt != offer.ExpiresAt || offer.ClientOverlay != netip.MustParseAddr("10.77.0.2") {
		t.Fatalf("offer=%#v expires=%d err=%v", offer, expiresAt, err)
	}

	request := qrEnrollmentRegistration{OfferID: offer.OfferID, DeviceID: peerTestBytes16(21), PublicKey: peerTestBytes32(22), Nonce: 1}
	packet, err := encodeQREnrollmentRegistration(request, offer.Secret)
	if err != nil {
		t.Fatal(err)
	}
	wrongHostKey := func() [32]byte {
		var key [32]byte
		copy(key[:], mustHexBytes(t, identity.PublicKey))
		key[0] ^= 0x80
		return key
	}()
	if _, consumed, err := manager.HandleQREnrollmentDatagram(packet, now, wrongHostKey); err == nil || !consumed {
		t.Fatalf("offer accepted a different host identity: consumed=%t err=%v", consumed, err)
	}
	responsePacket, consumed, err := manager.HandleQREnrollmentDatagram(packet, now, func() [32]byte {
		var key [32]byte
		copy(key[:], mustHexBytes(t, identity.PublicKey))
		return key
	}())
	if err != nil || !consumed {
		t.Fatalf("registration consumed=%t err=%v", consumed, err)
	}
	response, err := decodeQREnrollmentResponse(responsePacket, offer.Secret)
	if err != nil || response.State != qrEnrollmentPending || response.OverlayIPv4 != offer.ClientOverlay {
		t.Fatalf("registration response=%#v err=%v", response, err)
	}
	if peers := manager.List(); len(peers) != 1 || peers[0].State != peerStatePending || peers[0].OverlayIPv4 != offer.ClientOverlay.String() {
		t.Fatalf("registered peer state=%#v", peers)
	}

	// An exact retry is idempotent and cannot allocate a second peer.
	if _, consumed, err := manager.HandleQREnrollmentDatagram(packet, now, response.HostKey); err != nil || !consumed || len(manager.List()) != 1 {
		t.Fatalf("idempotent registration consumed=%t err=%v peers=%#v", consumed, err, manager.List())
	}

	// A second device cannot claim the same QR even if it knows the secret.
	conflict := request
	conflict.DeviceID = peerTestBytes16(23)
	conflict.PublicKey = peerTestBytes32(24)
	conflictPacket, err := encodeQREnrollmentRegistration(conflict, offer.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, consumed, err := manager.HandleQREnrollmentDatagram(conflictPacket, now, response.HostKey); err != errQREnrollmentClaimed || !consumed {
		t.Fatalf("conflicting claim consumed=%t err=%v; want claimed conflict", consumed, err)
	}

	reloaded, err := loadPeerManagerAt(directory, readUserPeerStore, replaceUserStateFile)
	if err != nil {
		t.Fatal(err)
	}
	statusPacket, err := encodeQREnrollmentStatusRequest(qrEnrollmentStatusRequest{OfferID: offer.OfferID, DeviceID: request.DeviceID, Nonce: 1}, offer.Secret)
	if err != nil {
		t.Fatal(err)
	}
	statusResponsePacket, consumed, err := reloaded.HandleQREnrollmentDatagram(statusPacket, now, response.HostKey)
	if err != nil || !consumed {
		t.Fatalf("status consumed=%t err=%v", consumed, err)
	}
	statusResponse, err := decodeQREnrollmentResponse(statusResponsePacket, offer.Secret)
	if err != nil || statusResponse.State != qrEnrollmentPending {
		t.Fatalf("reloaded status=%#v err=%v", statusResponse, err)
	}
	if err := reloaded.Approve(hex.EncodeToString(request.DeviceID[:]), fingerprintPublicKey(request.PublicKey[:]), now); err != nil {
		t.Fatal(err)
	}
	statusResponsePacket, consumed, err = reloaded.HandleQREnrollmentDatagram(statusPacket, now, response.HostKey)
	if err != nil || !consumed {
		t.Fatalf("approved status consumed=%t err=%v", consumed, err)
	}
	statusResponse, err = decodeQREnrollmentResponse(statusResponsePacket, offer.Secret)
	if err != nil || statusResponse.State != qrEnrollmentApproved {
		t.Fatalf("approved status=%#v err=%v", statusResponse, err)
	}
	if err := reloaded.PruneExpiredQREnrollmentOffers(offer.ExpiresAt + qrEnrollmentClaimRetention + 1); err != nil {
		t.Fatal(err)
	}
	if len(reloaded.store.QREnrollmentOffers) != 0 {
		t.Fatalf("expired QR share code was retained: %#v", reloaded.store.QREnrollmentOffers)
	}
	statusPacket, err = encodeQREnrollmentStatusRequest(qrEnrollmentStatusRequest{OfferID: offer.OfferID, DeviceID: request.DeviceID, Nonce: 2}, offer.Secret)
	if err != nil {
		t.Fatal(err)
	}
	statusResponsePacket, consumed, err = reloaded.HandleQREnrollmentDatagram(statusPacket, offer.ExpiresAt+qrEnrollmentClaimRetention+1, response.HostKey)
	if err != nil || !consumed {
		t.Fatalf("status after offer cleanup consumed=%t err=%v", consumed, err)
	}
	statusResponse, err = decodeQREnrollmentResponse(statusResponsePacket, offer.Secret)
	if err != nil || statusResponse.State != qrEnrollmentApproved || statusResponse.RequestNonce != 2 {
		t.Fatalf("status after offer cleanup=%#v err=%v", statusResponse, err)
	}
	if err := reloaded.Reject(hex.EncodeToString(request.DeviceID[:])); err != nil {
		t.Fatal(err)
	}
	statusPacket, err = encodeQREnrollmentStatusRequest(qrEnrollmentStatusRequest{OfferID: offer.OfferID, DeviceID: request.DeviceID, Nonce: 3}, offer.Secret)
	if err != nil {
		t.Fatal(err)
	}
	statusResponsePacket, consumed, err = reloaded.HandleQREnrollmentDatagram(statusPacket, offer.ExpiresAt+qrEnrollmentClaimRetention+2, response.HostKey)
	if err != nil || !consumed {
		t.Fatalf("revoked status consumed=%t err=%v", consumed, err)
	}
	statusResponse, err = decodeQREnrollmentResponse(statusResponsePacket, offer.Secret)
	if err != nil || statusResponse.State != qrEnrollmentRejected || statusResponse.RequestNonce != 3 {
		t.Fatalf("revoked status=%#v err=%v", statusResponse, err)
	}
}

func TestCreatingNewQREnrollmentOfferInvalidatesPreviousUnclaimedQR(t *testing.T) {
	now := uint64(time.Now().Unix())
	manager, _ := testUserPeerManager(t)
	network := testPeerStoreNetwork()
	identity := testPeerStoreIdentity()
	candidates := []pairingInvitationCandidate{{Kind: 0, Endpoint: netip.MustParseAddrPort("192.168.1.139:54815")}}
	firstCode, _, err := manager.CreateQREnrollmentOffer(network, identity, candidates, now)
	if err != nil {
		t.Fatal(err)
	}
	firstOffer, err := parseQREnrollmentShareCode(firstCode)
	if err != nil {
		t.Fatal(err)
	}
	secondCode, _, err := manager.CreateQREnrollmentOffer(network, identity, candidates, now+1)
	if err != nil {
		t.Fatal(err)
	}
	secondOffer, err := parseQREnrollmentShareCode(secondCode)
	if err != nil {
		t.Fatal(err)
	}
	if len(manager.store.QREnrollmentOffers) != 1 || manager.store.QREnrollmentOffers[0].ShareCode != secondCode {
		t.Fatalf("creating a new QR did not invalidate the previous unclaimed offer: %#v", manager.store.QREnrollmentOffers)
	}
	if firstOffer.ClientOverlay != secondOffer.ClientOverlay {
		t.Fatalf("invalidated QR address was not released: first=%s second=%s", firstOffer.ClientOverlay, secondOffer.ClientOverlay)
	}
	request := qrEnrollmentRegistration{OfferID: firstOffer.OfferID, DeviceID: peerTestBytes16(41), PublicKey: peerTestBytes32(42), Nonce: 1}
	packet, err := encodeQREnrollmentRegistration(request, firstOffer.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, consumed, err := manager.HandleQREnrollmentDatagram(packet, now+1, func() [32]byte {
		var key [32]byte
		copy(key[:], mustHexBytes(t, identity.PublicKey))
		return key
	}()); err != errPeerNotFound || !consumed {
		t.Fatalf("invalidated QR remained claimable: consumed=%t err=%v", consumed, err)
	}
}

func mustHexBytes(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestPeerManagerRequiresFreshExactAuthenticatedHandshakeForConnectedState(t *testing.T) {
	// Start before invitation expiry so reconciliation can observe a fresh
	// authenticated handshake after expiry without revoking owner approval.
	now := time.Now().Add(-11 * time.Minute)
	manager, _ := testUserPeerManager(t)
	invitation := testPeerInvitation(uint64(now.Unix()))
	shareCode, err := invitation.toShareCode()
	if err != nil {
		t.Fatal(err)
	}
	pending, err := manager.Import(shareCode, testPeerStoreNetwork(), testPeerStoreIdentity(), uint64(now.Unix()))
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Approve(pending.DeviceID, pending.Fingerprint, uint64(now.Unix())); err != nil {
		t.Fatal(err)
	}

	manager.SetHandshakeSource(fixedAuthenticatedHandshake{
		publicKey: hex.EncodeToString(invitation.PublicKey[:]),
		when:      now.Add(-4 * time.Minute),
	})
	if promoted, err := manager.ReconcileAuthenticatedHandshakes(now); err != nil || promoted != 0 {
		t.Fatalf("stale handshake promoted %d peers, error = %v; want 0, nil", promoted, err)
	}
	if got := manager.List()[0].State; got != peerStateOffline {
		t.Fatalf("stale handshake state = %q, want offline", got)
	}

	wrongKey := peerTestBytes32(99)
	manager.SetHandshakeSource(fixedAuthenticatedHandshake{
		publicKey: hex.EncodeToString(wrongKey[:]),
		when:      now,
	})
	if promoted, err := manager.ReconcileAuthenticatedHandshakes(now); err != nil || promoted != 0 {
		t.Fatalf("wrong-key handshake promoted %d peers, error = %v; want 0, nil", promoted, err)
	}
	if got := manager.List()[0].State; got != peerStateOffline {
		t.Fatalf("handshake for a different key state = %q, want offline", got)
	}

	manager.SetHandshakeSource(fixedAuthenticatedHandshake{
		publicKey: hex.EncodeToString(invitation.PublicKey[:]),
		when:      now.Add(time.Second),
	})
	if promoted, err := manager.ReconcileAuthenticatedHandshakes(now); err != nil || promoted != 0 {
		t.Fatalf("future handshake timestamp promoted %d peers, error = %v; want 0, nil", promoted, err)
	}

	expiry := time.Unix(int64(invitation.ExpiresAt), 0)
	manager.SetHandshakeSource(fixedAuthenticatedHandshake{
		publicKey: hex.EncodeToString(invitation.PublicKey[:]),
		when:      expiry,
	})
	if promoted, err := manager.ReconcileAuthenticatedHandshakes(expiry.Add(time.Minute)); err != nil || promoted != 1 {
		t.Fatalf("fresh authenticated handshake after invitation expiry promoted %d peers, error = %v; want 1, nil", promoted, err)
	}
	if got := manager.List()[0].State; got != peerStateConnected {
		t.Fatalf("approved peer after invitation expiry state = %q, want connected", got)
	}
}

func TestPeerManagerPersistsEnrollmentAndCanRevokeEnrolledPeer(t *testing.T) {
	now := time.Now()
	manager, directory := testUserPeerManager(t)
	invitation := testPeerInvitation(uint64(now.Unix()))
	shareCode, err := invitation.toShareCode()
	if err != nil {
		t.Fatal(err)
	}
	pending, err := manager.Import(shareCode, testPeerStoreNetwork(), testPeerStoreIdentity(), uint64(now.Unix()))
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Approve(pending.DeviceID, pending.Fingerprint, uint64(now.Unix())); err != nil {
		t.Fatal(err)
	}
	manager.SetHandshakeSource(fixedAuthenticatedHandshake{
		publicKey: hex.EncodeToString(invitation.PublicKey[:]),
		when:      now,
	})
	if promoted, err := manager.ReconcileAuthenticatedHandshakes(now); err != nil || promoted != 1 {
		t.Fatalf("authenticated handshake promoted %d peers, error = %v; want 1, nil", promoted, err)
	}

	reloaded, err := loadPeerManagerAt(directory, readUserPeerStore, replaceUserStateFile)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := readUserPeerStore(filepath.Join(directory, "peers.dpapi"))
	if err != nil {
		t.Fatal(err)
	}
	stored, err := decodeProtectedPeerStore(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored.Peers) != 1 || stored.Peers[0].State != peerStateEnrolled {
		t.Fatalf("durable peer state = %#v, want enrolled", stored.Peers)
	}
	reloadedPeers := reloaded.List()
	if len(reloadedPeers) != 1 || reloadedPeers[0].State != peerStateOffline {
		t.Fatalf("enrolled peer did not persist as enrolled/offline without a live engine: %#v", reloadedPeers)
	}
	if err := reloaded.Reject(pending.DeviceID); err != nil {
		t.Fatalf("revoke enrolled peer: %v", err)
	}
	if got := reloaded.List()[0].State; got != peerStateRevoked {
		t.Fatalf("revoked enrolled peer state = %q, want revoked", got)
	}
}

func TestPeerManagerPersistsRevocationAndRetriesFailedEngineRemoval(t *testing.T) {
	now := time.Now()
	manager, directory := testUserPeerManager(t)
	invitation := testPeerInvitation(uint64(now.Unix()))
	shareCode, err := invitation.toShareCode()
	if err != nil {
		t.Fatal(err)
	}
	pending, err := manager.Import(shareCode, testPeerStoreNetwork(), testPeerStoreIdentity(), uint64(now.Unix()))
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Approve(pending.DeviceID, pending.Fingerprint, uint64(now.Unix())); err != nil {
		t.Fatal(err)
	}
	source := &retryablePeerRemoval{fail: true}
	manager.SetHandshakeSource(source)
	if err := manager.Reject(pending.DeviceID); err == nil {
		t.Fatal("revocation should report a live-engine removal failure")
	}

	reloaded, err := loadPeerManagerAt(directory, readUserPeerStore, replaceUserStateFile)
	if err != nil {
		t.Fatal(err)
	}
	if peers := reloaded.List(); len(peers) != 1 || peers[0].State != peerStateRevoked {
		t.Fatalf("revocation was not persisted despite engine removal failure: %#v", peers)
	}

	source.fail = false
	if promoted, err := manager.ReconcileAuthenticatedHandshakes(now); err != nil || promoted != 0 {
		t.Fatalf("retry reconciliation promoted %d peers, error = %v; want 0, nil", promoted, err)
	}
	if len(source.removed) != 1 || source.removed[0] != hex.EncodeToString(invitation.PublicKey[:]) {
		t.Fatalf("revoked peer was not retried against the exact public key: %#v", source.removed)
	}
}

func TestPeerManagerRejectsExpiredWrongNetworkAndSelfInvitations(t *testing.T) {
	now := uint64(time.Now().Unix())
	manager, _ := testUserPeerManager(t)
	network := testPeerStoreNetwork()
	identity := testPeerStoreIdentity()

	expired := testPeerInvitation(now - 601)
	expired.ExpiresAt = now - 1
	expiredCode, err := expired.toShareCode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Import(expiredCode, network, identity, now); err != errPeerExpired {
		t.Fatalf("expired invitation should be rejected, got %v", err)
	}

	wrongNetwork := testPeerInvitation(now)
	wrongNetwork.NetworkID = peerTestBytes16(7)
	wrongNetworkCode, err := wrongNetwork.toShareCode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Import(wrongNetworkCode, network, identity, now); err != errPeerNetworkMismatch {
		t.Fatalf("wrong-network invitation should be rejected, got %v", err)
	}

	self := testPeerInvitation(now)
	self.DeviceID = peerTestBytes16(9)
	selfCode, err := self.toShareCode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Import(selfCode, network, identity, now); err != errPeerSelf {
		t.Fatalf("self invitation should be rejected, got %v", err)
	}
}

func TestPeerStoreRejectsFingerprintAndDuplicatePublicKeyTampering(t *testing.T) {
	now := uint64(time.Now().Unix())
	invitation := testPeerInvitation(now)
	peer := peerRecord{
		DeviceID:     hex.EncodeToString(invitation.DeviceID[:]),
		PublicKey:    hex.EncodeToString(invitation.PublicKey[:]),
		Fingerprint:  fingerprintPublicKey(invitation.PublicKey[:]),
		OverlayIPv4:  invitation.OverlayIPv4.String(),
		InvitationID: hex.EncodeToString(invitation.InvitationID[:]),
		ExpiresAt:    invitation.ExpiresAt,
		State:        peerStatePending,
	}
	store := peerStore{
		Version:           peerStoreVersion,
		NetworkID:         hex.EncodeToString(invitation.NetworkID[:]),
		OverlayPrefix:     invitation.OverlayPrefix.String(),
		Peers:             []peerRecord{peer},
		UsedInvitationIDs: []string{peer.InvitationID},
	}
	if err := validatePeerStore(store); err != nil {
		t.Fatal(err)
	}

	badFingerprint := clonePeerStore(store)
	badFingerprint.Peers[0].Fingerprint = "1111111111111111"
	if err := validatePeerStore(badFingerprint); err == nil {
		t.Fatal("peer store accepted a fingerprint that does not match the public key")
	}

	duplicateKey := clonePeerStore(store)
	second := peer
	secondDeviceID := peerTestBytes16(6)
	second.DeviceID = hex.EncodeToString(secondDeviceID[:])
	second.OverlayIPv4 = "10.77.0.3"
	secondInvitationID := peerTestBytes16(7)
	second.InvitationID = hex.EncodeToString(secondInvitationID[:])
	duplicateKey.Peers = append(duplicateKey.Peers, second)
	duplicateKey.UsedInvitationIDs = append(duplicateKey.UsedInvitationIDs, second.InvitationID)
	if err := validatePeerStore(duplicateKey); err == nil {
		t.Fatal("peer store accepted duplicate WireGuard public keys")
	}
}

func TestProtectedPeerStoreEnvelopeRoundTrip(t *testing.T) {
	store := peerStore{Version: peerStoreVersion, Peers: []peerRecord{}, UsedInvitationIDs: []string{}}
	envelope, err := encodeProtectedPeerStore(store)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeProtectedPeerStore(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Version != store.Version || len(decoded.Peers) != 0 || len(decoded.UsedInvitationIDs) != 0 {
		t.Fatalf("protected peer store round trip mismatch: %#v", decoded)
	}
}
