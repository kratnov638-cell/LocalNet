//go:build windows

package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
)

const (
	qrEnrollmentLifetimeSeconds = uint64(300)
	maxQREnrollmentOffers       = 128
	qrEnrollmentClaimRetention  = uint64(24 * 60 * 60)
)

var (
	errQREnrollmentExpired = errors.New("QR enrollment offer has expired")
	errQREnrollmentClaimed = errors.New("QR enrollment offer was claimed by another device")
	errQREnrollmentReplay  = errors.New("QR enrollment offer has already been consumed")
)

func (manager *peerManager) CreateQREnrollmentOffer(
	network controlNetworkData,
	identity *controlIdentityData,
	candidates []pairingInvitationCandidate,
	now uint64,
) (string, uint64, error) {
	if identity == nil || now == 0 || !validHex(identity.DeviceID, 32) || !validHex(identity.PublicKey, 64) {
		return "", 0, errors.New("LocalNet identity is unavailable or invalid")
	}
	var networkID [16]byte
	decodedNetworkID, err := hex.DecodeString(network.NetworkID)
	if err != nil || len(decodedNetworkID) != len(networkID) {
		return "", 0, errors.New("LocalNet network ID is invalid")
	}
	copy(networkID[:], decodedNetworkID)
	var hostDeviceID [16]byte
	decodedDeviceID, err := hex.DecodeString(identity.DeviceID)
	if err != nil || len(decodedDeviceID) != len(hostDeviceID) {
		return "", 0, errors.New("LocalNet host device ID is invalid")
	}
	copy(hostDeviceID[:], decodedDeviceID)
	var hostPublicKey [32]byte
	decodedPublicKey, err := hex.DecodeString(identity.PublicKey)
	if err != nil || len(decodedPublicKey) != len(hostPublicKey) {
		return "", 0, errors.New("LocalNet host public key is invalid")
	}
	copy(hostPublicKey[:], decodedPublicKey)
	prefix, err := netip.ParsePrefix(network.OverlayPrefix)
	localAddress, addressErr := netip.ParseAddr(network.LocalOverlayIPv4)
	if err != nil || addressErr != nil || !localAddress.Is4() || !isAssignableOverlayAddress(prefix, localAddress) {
		return "", 0, errors.New("LocalNet overlay network state is invalid")
	}
	if len(candidates) == 0 || len(candidates) > maxPairingCandidates {
		return "", 0, errors.New("LocalNet has no usable host UDP endpoint candidates")
	}

	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.store.NetworkID != "" && (manager.store.NetworkID != network.NetworkID || manager.store.OverlayPrefix != network.OverlayPrefix) {
		return "", 0, errPeerNetworkMismatch
	}
	reserved := make(map[netip.Addr]struct{}, len(manager.store.Peers)+len(manager.store.QREnrollmentOffers)+1)
	reserved[localAddress] = struct{}{}
	for _, peer := range manager.store.Peers {
		if address, parseErr := netip.ParseAddr(peer.OverlayIPv4); parseErr == nil {
			reserved[address] = struct{}{}
		}
	}
	for _, stored := range manager.store.QREnrollmentOffers {
		offer, parseErr := parseQREnrollmentShareCode(stored.ShareCode)
		if parseErr == nil && stored.ClaimedDeviceID != "" && offer.ExpiresAt > now {
			reserved[offer.ClientOverlay] = struct{}{}
		}
	}
	clientAddress, err := nextAvailableEnrollmentAddress(prefix, reserved)
	if err != nil {
		return "", 0, err
	}
	offer := qrEnrollmentOffer{
		NetworkID: networkID, HostDeviceID: hostDeviceID, HostPublicKey: hostPublicKey,
		OverlayNetwork: prefix, HostOverlayIPv4: localAddress, ClientOverlay: clientAddress,
		ExpiresAt: now + qrEnrollmentLifetimeSeconds,
	}
	if _, err := rand.Read(offer.OfferID[:]); err != nil {
		return "", 0, fmt.Errorf("generate QR enrollment offer ID: %w", err)
	}
	if _, err := rand.Read(offer.Secret[:]); err != nil {
		return "", 0, fmt.Errorf("generate QR enrollment secret: %w", err)
	}
	for _, candidate := range candidates {
		offer.Candidates = append(offer.Candidates, qrEnrollmentCandidate{Kind: candidate.Kind, Endpoint: candidate.Endpoint})
	}
	shareCode, err := offer.ShareCode()
	if err != nil {
		return "", 0, err
	}
	next := clonePeerStore(manager.store)
	if next.NetworkID == "" {
		next.NetworkID = network.NetworkID
		next.OverlayPrefix = network.OverlayPrefix
	}
	// Retain only unclaimed expired offers; claimed offers remain available for
	// authenticated status polling until their expiry.
	retained := next.QREnrollmentOffers[:0]
	for _, stored := range next.QREnrollmentOffers {
		old, parseErr := parseQREnrollmentShareCode(stored.ShareCode)
		if parseErr == nil && stored.ClaimedDeviceID != "" &&
			(old.ExpiresAt > now || (now >= old.ExpiresAt && now-old.ExpiresAt < qrEnrollmentClaimRetention)) {
			retained = append(retained, stored)
		}
	}
	if len(retained) >= maxQREnrollmentOffers {
		return "", 0, errPeerStoreFull
	}
	next.QREnrollmentOffers = append(retained, qrEnrollmentOfferRecord{ShareCode: shareCode})
	if err := manager.saveLocked(next); err != nil {
		return "", 0, fmt.Errorf("persist QR enrollment offer: %w", err)
	}
	manager.store = next
	return shareCode, offer.ExpiresAt, nil
}

func nextAvailableEnrollmentAddress(prefix netip.Prefix, reserved map[netip.Addr]struct{}) (netip.Addr, error) {
	if !prefix.IsValid() || !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.Bits() < 8 || prefix.Bits() > 30 || !isRFC1918Prefix(prefix) {
		return netip.Addr{}, errors.New("LocalNet overlay prefix is invalid")
	}
	networkBytes := prefix.Addr().As4()
	networkValue := uint32(networkBytes[0])<<24 | uint32(networkBytes[1])<<16 | uint32(networkBytes[2])<<8 | uint32(networkBytes[3])
	hostMask := (uint32(1) << uint(32-prefix.Bits())) - 1
	broadcastValue := networkValue | hostMask
	for candidate := networkValue + 1; candidate < broadcastValue; candidate++ {
		address := netip.AddrFrom4([4]byte{byte(candidate >> 24), byte(candidate >> 16), byte(candidate >> 8), byte(candidate)})
		if _, exists := reserved[address]; !exists {
			return address, nil
		}
	}
	return netip.Addr{}, errNoOverlayAddressAvailable
}

func (manager *peerManager) PruneExpiredQREnrollmentOffers(now uint64) error {
	if now == 0 {
		return errors.New("invalid time for QR enrollment offer cleanup")
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	next := clonePeerStore(manager.store)
	retained := next.QREnrollmentOffers[:0]
	for _, stored := range next.QREnrollmentOffers {
		offer, err := parseQREnrollmentShareCode(stored.ShareCode)
		if err != nil {
			return errors.New("cannot safely clean an invalid persisted QR enrollment offer")
		}
		keep := offer.ExpiresAt > now ||
			(stored.ClaimedDeviceID != "" && now >= offer.ExpiresAt && now-offer.ExpiresAt < qrEnrollmentClaimRetention)
		if keep {
			retained = append(retained, stored)
		}
	}
	if len(retained) == len(next.QREnrollmentOffers) {
		return nil
	}
	next.QREnrollmentOffers = retained
	if err := manager.saveLocked(next); err != nil {
		return fmt.Errorf("persist expired QR enrollment offer cleanup: %w", err)
	}
	manager.store = next
	return nil
}

// HandleQREnrollmentDatagram consumes only the versioned LocalNet enrollment
// packet family. Unknown traffic is left untouched for STUN/WireGuard.
func (manager *peerManager) HandleQREnrollmentDatagram(packet []byte, now uint64, hostPublicKey [32]byte) ([]byte, bool, error) {
	if len(packet) < 6 || string(packet[:4]) != "LNER" {
		return nil, false, nil
	}
	if packet[4] != qrEnrollmentVersion || now == 0 || len(packet) < 22 {
		return nil, true, errQREnrollmentMalformed
	}
	var offerID [16]byte
	copy(offerID[:], packet[6:22])
	if allZero(offerID[:]) {
		return nil, true, errQREnrollmentMalformed
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if packet[5] == qrEnrollmentStatusOp {
		if len(packet) != qrEnrollmentStatusSize {
			return nil, true, errQREnrollmentMalformed
		}
		deviceIDHex := hex.EncodeToString(packet[22:38])
		peerIndex := manager.findPeerLocked(deviceIDHex)
		if peerIndex < 0 {
			return nil, true, errPeerNotFound
		}
		peer := manager.store.Peers[peerIndex]
		if !peer.QREnrollment || peer.InvitationID != hex.EncodeToString(offerID[:]) {
			return nil, true, errQREnrollmentAuth
		}
		secretBytes, secretErr := hex.DecodeString(peer.EnrollmentSecret)
		hostKeyBytes, hostKeyErr := hex.DecodeString(peer.EnrollmentHostPublicKey)
		if secretErr != nil || len(secretBytes) != 32 || hostKeyErr != nil || len(hostKeyBytes) != 32 || subtle.ConstantTimeCompare(hostKeyBytes, hostPublicKey[:]) != 1 {
			clear(secretBytes)
			return nil, true, errQREnrollmentAuth
		}
		var secret [32]byte
		copy(secret[:], secretBytes)
		request, decodeErr := decodeQREnrollmentStatusRequest(packet, secret)
		clear(secretBytes)
		if decodeErr != nil || hex.EncodeToString(request.OfferID[:]) != peer.InvitationID || hex.EncodeToString(request.DeviceID[:]) != peer.DeviceID {
			return nil, true, errQREnrollmentAuth
		}
		state := qrEnrollmentStateForPeer(peer.State)
		if peer.State == peerStatePending && peer.ExpiresAt <= now {
			state = qrEnrollmentExpired
		}
		response, err := encodeQREnrollmentResponse(qrEnrollmentResponse{
			State: state, OfferID: offerID, DeviceID: request.DeviceID,
			OverlayIPv4: netip.MustParseAddr(peer.OverlayIPv4), HostKey: hostPublicKey, RequestNonce: request.Nonce,
		}, secret)
		clear(secret[:])
		return response, true, err
	}
	if packet[5] != qrEnrollmentRegisterOp || len(packet) != qrEnrollmentRegisterSize {
		return nil, true, errQREnrollmentMalformed
	}
	var stored *qrEnrollmentOfferRecord
	for index := range manager.store.QREnrollmentOffers {
		offer, err := parseQREnrollmentShareCode(manager.store.QREnrollmentOffers[index].ShareCode)
		if err == nil && offer.OfferID == offerID {
			stored = &manager.store.QREnrollmentOffers[index]
			break
		}
	}
	if stored == nil {
		return nil, true, errPeerNotFound
	}
	offer, err := parseQREnrollmentShareCode(stored.ShareCode)
	if err != nil {
		return nil, true, err
	}
	if offer.HostPublicKey != hostPublicKey {
		return nil, true, errors.New("QR enrollment offer is bound to a different Windows host identity")
	}
	request, decodeErr := decodeQREnrollmentRegistration(packet, offer.Secret)
	if decodeErr != nil {
		return nil, true, decodeErr
	}
	deviceIDHex := hex.EncodeToString(request.DeviceID[:])
	publicKeyHex := hex.EncodeToString(request.PublicKey[:])
	responseState := qrEnrollmentPending
	if stored.ClaimedDeviceID != "" {
		if stored.ClaimedDeviceID != deviceIDHex || stored.ClaimedPublicKey != publicKeyHex {
			return nil, true, errQREnrollmentClaimed
		}
		peerIndex := manager.findPeerLocked(deviceIDHex)
		if peerIndex < 0 {
			return nil, true, errQREnrollmentReplay
		}
		peer := manager.store.Peers[peerIndex]
		responseState = qrEnrollmentStateForPeer(peer.State)
		if peer.State == peerStatePending && offer.ExpiresAt <= now {
			responseState = qrEnrollmentExpired
		}
	} else {
		if offer.ExpiresAt <= now {
			return nil, true, errQREnrollmentExpired
		}
		if len(manager.store.Peers) >= maxStoredPeers || len(manager.store.UsedInvitationIDs) >= maxUsedInvitationIDs {
			return nil, true, errPeerStoreFull
		}
		for _, existing := range manager.store.Peers {
			if existing.DeviceID == deviceIDHex || existing.PublicKey == publicKeyHex || existing.OverlayIPv4 == offer.ClientOverlay.String() {
				return nil, true, errPeerAlreadyExists
			}
		}
		peer := peerRecord{
			DeviceID: deviceIDHex, PublicKey: publicKeyHex,
			Fingerprint:  fingerprintPublicKey(request.PublicKey[:]),
			OverlayIPv4:  offer.ClientOverlay.String(),
			InvitationID: hex.EncodeToString(offer.OfferID[:]), ExpiresAt: offer.ExpiresAt,
			State: peerStatePending, Candidates: []peerInvitationCandidate{}, QREnrollment: true,
			EnrollmentSecret: hex.EncodeToString(offer.Secret[:]), EnrollmentHostPublicKey: hex.EncodeToString(offer.HostPublicKey[:]),
		}
		next := clonePeerStore(manager.store)
		next.Peers = append(next.Peers, peer)
		next.UsedInvitationIDs = append(next.UsedInvitationIDs, peer.InvitationID)
		claimIndex := -1
		for index := range next.QREnrollmentOffers {
			if next.QREnrollmentOffers[index].ShareCode == stored.ShareCode {
				claimIndex = index
				break
			}
		}
		if claimIndex < 0 {
			return nil, true, errQREnrollmentMalformed
		}
		next.QREnrollmentOffers[claimIndex].ClaimedDeviceID = deviceIDHex
		next.QREnrollmentOffers[claimIndex].ClaimedPublicKey = publicKeyHex
		if err := manager.saveLocked(next); err != nil {
			return nil, true, err
		}
		manager.store = next
	}
	response, err := encodeQREnrollmentResponse(qrEnrollmentResponse{
		State: responseState, OfferID: offer.OfferID, DeviceID: request.DeviceID,
		OverlayIPv4: offer.ClientOverlay, HostKey: offer.HostPublicKey, RequestNonce: request.Nonce,
	}, offer.Secret)
	return response, true, err
}

func qrEnrollmentStateForPeer(state string) qrEnrollmentState {
	switch state {
	case peerStatePending:
		return qrEnrollmentPending
	case peerStateOffline, peerStateEnrolled, peerStateConnected:
		return qrEnrollmentApproved
	case peerStateRevoked:
		return qrEnrollmentRejected
	default:
		return qrEnrollmentExpired
	}
}
