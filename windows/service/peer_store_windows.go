//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	peerStoreVersion      = 1
	peerStoreEnvelopeSize = 10
	maxPeerStoreFileSize  = 256 * 1024
	maxStoredPeers        = 256
	maxUsedInvitationIDs  = 4096
	maxInvitationLifetime = uint64(900)
	peerStoreDPAPIEntropy = "LocalNet.Peers.v1"
	peerStatePending      = "pending_approval"
	peerStateOffline      = "offline"
	peerStateEnrolled     = "enrolled"
	peerStateConnected    = "connected"
	peerStateRevoked      = "revoked"
	peerHandshakeFreshFor = 3 * time.Minute
)

var (
	errPeerInvitationReplay  = errors.New("pairing invitation ID was already consumed")
	errPeerAlreadyExists     = errors.New("peer device ID already exists")
	errPeerAddressConflict   = errors.New("peer overlay address is already in use")
	errPeerNetworkMismatch   = errors.New("pairing invitation belongs to another LocalNet network")
	errPeerPrefixMismatch    = errors.New("pairing invitation uses a different overlay prefix")
	errPeerSelf              = errors.New("a device cannot import its own invitation")
	errPeerExpired           = errors.New("pairing invitation has expired")
	errPeerExpiryTooFar      = errors.New("pairing invitation expiry exceeds the allowed lifetime")
	errPeerNotFound          = errors.New("peer was not found")
	errPeerFingerprint       = errors.New("peer fingerprint confirmation does not match")
	errPeerNotPending        = errors.New("peer is not awaiting owner approval")
	errPeerStoreFull         = errors.New("peer or replay-protection store has reached its limit")
	errPeerInvalidInvitation = errors.New("pairing invitation is invalid")
)

type peerStore struct {
	Version            uint16                    `json:"version"`
	NetworkID          string                    `json:"network_id,omitempty"`
	OverlayPrefix      string                    `json:"overlay_prefix,omitempty"`
	Peers              []peerRecord              `json:"peers"`
	UsedInvitationIDs  []string                  `json:"used_invitation_ids"`
	QREnrollmentOffers []qrEnrollmentOfferRecord `json:"qr_enrollment_offers,omitempty"`
}

type qrEnrollmentOfferRecord struct {
	ShareCode        string `json:"share_code"`
	ClaimedDeviceID  string `json:"claimed_device_id,omitempty"`
	ClaimedPublicKey string `json:"claimed_public_key,omitempty"`
}

type peerRecord struct {
	DeviceID                           string                    `json:"device_id"`
	PublicKey                          string                    `json:"public_key"`
	Fingerprint                        string                    `json:"fingerprint"`
	OverlayIPv4                        string                    `json:"overlay_ipv4"`
	InvitationID                       string                    `json:"invitation_id"`
	ExpiresAt                          uint64                    `json:"expires_at_unix"`
	State                              string                    `json:"state"`
	Candidates                         []peerInvitationCandidate `json:"candidates,omitempty"`
	QREnrollment                       bool                      `json:"qr_enrollment,omitempty"`
	EnrollmentSecret                   string                    `json:"enrollment_secret,omitempty"`
	EnrollmentHostPublicKey            string                    `json:"enrollment_host_public_key,omitempty"`
	LastAuthenticatedHandshakeUnixNano int64                     `json:"last_authenticated_handshake_unix_nano,omitempty"`
}

type peerInvitationCandidate struct {
	Kind     uint8  `json:"kind"`
	Endpoint string `json:"endpoint"`
}

type controlPeerSummary struct {
	DeviceID    string `json:"device_id"`
	Fingerprint string `json:"fingerprint"`
	OverlayIPv4 string `json:"overlay_ipv4"`
	State       string `json:"state"`
}

type peerManager struct {
	mu              sync.RWMutex
	dataPlaneMu     sync.Mutex
	path            string
	store           peerStore
	writeState      func(string, []byte) error
	handshakeSource authenticatedHandshakeSource
}

func loadUserPeerManager() (*peerManager, error) {
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		return nil, errors.New("LOCALAPPDATA environment variable is unavailable")
	}
	directory := filepath.Join(localAppData, "LocalNet")
	if err := ensureUserStateDirectory(directory); err != nil {
		return nil, err
	}
	return loadPeerManagerAt(directory, readUserPeerStore, replaceUserStateFile)
}

func loadPeerManager() (*peerManager, error) {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		return nil, errors.New("ProgramData environment variable is unavailable")
	}
	directory := filepath.Join(programData, "LocalNet")
	if err := ensureIdentityDirectory(directory); err != nil {
		return nil, err
	}
	return loadPeerManagerAt(directory, readIdentityPeerStore, replaceIdentityFile)
}

func readUserPeerStore(path string) ([]byte, error) {
	return readUserStateFileLimit(path, maxPeerStoreFileSize)
}

func readIdentityPeerStore(path string) ([]byte, error) {
	return readIdentityFileLimit(path, maxPeerStoreFileSize)
}

func loadPeerManagerAt(
	directory string,
	readState func(string) ([]byte, error),
	writeState func(string, []byte) error,
) (*peerManager, error) {
	manager := &peerManager{
		path: filepath.Join(directory, "peers.dpapi"),
		store: peerStore{
			Version:           peerStoreVersion,
			Peers:             []peerRecord{},
			UsedInvitationIDs: []string{},
		},
		writeState: writeState,
	}
	envelope, err := readState(manager.path)
	if errors.Is(err, os.ErrNotExist) {
		return manager, nil
	}
	if err != nil {
		return nil, err
	}
	store, err := decodeProtectedPeerStore(envelope)
	if err != nil {
		return nil, err
	}
	manager.store = store
	return manager, nil
}

func encodeProtectedPeerStore(store peerStore) ([]byte, error) {
	if err := validatePeerStore(store); err != nil {
		return nil, err
	}
	plaintext, err := json.Marshal(store)
	if err != nil {
		return nil, fmt.Errorf("encode LocalNet peer store: %w", err)
	}
	defer clear(plaintext)
	if len(plaintext) == 0 || len(plaintext) > maxPeerStoreFileSize-peerStoreEnvelopeSize {
		return nil, errors.New("LocalNet peer store exceeds the accepted size")
	}
	protected, err := dpapiProtectWithEntropy(plaintext, peerStoreDPAPIEntropy)
	if err != nil {
		return nil, err
	}
	defer clear(protected)
	if len(protected) == 0 || len(protected) > maxPeerStoreFileSize-peerStoreEnvelopeSize {
		return nil, errors.New("DPAPI returned an invalid protected peer-store size")
	}
	envelope := make([]byte, peerStoreEnvelopeSize+len(protected))
	copy(envelope[:4], "LNPS")
	binary.BigEndian.PutUint16(envelope[4:6], peerStoreVersion)
	binary.BigEndian.PutUint32(envelope[6:10], uint32(len(protected)))
	copy(envelope[10:], protected)
	return envelope, nil
}

func decodeProtectedPeerStore(envelope []byte) (peerStore, error) {
	if len(envelope) < peerStoreEnvelopeSize || len(envelope) > maxPeerStoreFileSize ||
		string(envelope[:4]) != "LNPS" || binary.BigEndian.Uint16(envelope[4:6]) != peerStoreVersion {
		return peerStore{}, errors.New("LocalNet protected peer-store envelope is invalid")
	}
	protectedLength := int(binary.BigEndian.Uint32(envelope[6:10]))
	if protectedLength == 0 || protectedLength != len(envelope)-peerStoreEnvelopeSize {
		return peerStore{}, errors.New("LocalNet protected peer-store length is invalid")
	}
	plaintext, err := dpapiUnprotectWithEntropy(envelope[peerStoreEnvelopeSize:], peerStoreDPAPIEntropy)
	if err != nil {
		return peerStore{}, fmt.Errorf("unprotect LocalNet peer store: %w", err)
	}
	defer clear(plaintext)
	decoder := json.NewDecoder(bytes.NewReader(plaintext))
	decoder.DisallowUnknownFields()
	var store peerStore
	if err := decoder.Decode(&store); err != nil {
		return peerStore{}, errors.New("LocalNet peer store JSON is invalid")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return peerStore{}, errors.New("LocalNet peer store contains trailing data")
	}
	if err := validatePeerStore(store); err != nil {
		return peerStore{}, err
	}
	return store, nil
}

func validatePeerStore(store peerStore) error {
	if store.Version != peerStoreVersion || len(store.Peers) > maxStoredPeers || len(store.UsedInvitationIDs) > maxUsedInvitationIDs || len(store.QREnrollmentOffers) > maxQREnrollmentOffers {
		return errors.New("LocalNet peer store version or item count is invalid")
	}
	if (store.NetworkID == "") != (store.OverlayPrefix == "") || (len(store.UsedInvitationIDs) > 0 && store.NetworkID == "") {
		return errors.New("LocalNet peer store network binding is incomplete")
	}
	if store.NetworkID != "" {
		if !validHex(store.NetworkID, 32) {
			return errors.New("LocalNet peer store network ID is invalid")
		}
		prefix, err := netip.ParsePrefix(store.OverlayPrefix)
		if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.Bits() < 8 || prefix.Bits() > 30 || !isRFC1918Prefix(prefix) {
			return errors.New("LocalNet peer store overlay prefix is invalid")
		}
	}
	used := make(map[string]struct{}, len(store.UsedInvitationIDs))
	for _, invitationID := range store.UsedInvitationIDs {
		if !validHex(invitationID, 32) {
			return errors.New("LocalNet peer store contains an invalid consumed invitation ID")
		}
		if _, exists := used[invitationID]; exists {
			return errors.New("LocalNet peer store contains a duplicate consumed invitation ID")
		}
		used[invitationID] = struct{}{}
	}
	qrOfferIDs := make(map[string]struct{}, len(store.QREnrollmentOffers))
	qrOfferAddresses := make(map[string]struct{}, len(store.QREnrollmentOffers))
	qrOffersByID := make(map[string]qrEnrollmentOfferRecord, len(store.QREnrollmentOffers))
	for _, storedOffer := range store.QREnrollmentOffers {
		offer, err := parseQREnrollmentShareCode(storedOffer.ShareCode)
		if err != nil || !validHex(hex.EncodeToString(offer.OfferID[:]), 32) {
			return errors.New("LocalNet peer store contains an invalid QR enrollment offer")
		}
		if store.NetworkID == "" || hex.EncodeToString(offer.NetworkID[:]) != store.NetworkID || offer.OverlayNetwork.String() != store.OverlayPrefix {
			return errors.New("LocalNet QR enrollment offer is not bound to the peer store network")
		}
		offerID := hex.EncodeToString(offer.OfferID[:])
		if _, exists := qrOfferIDs[offerID]; exists {
			return errors.New("LocalNet peer store contains duplicate QR enrollment offers")
		}
		qrOfferIDs[offerID] = struct{}{}
		if _, exists := qrOfferAddresses[offer.ClientOverlay.String()]; exists {
			return errors.New("LocalNet peer store contains duplicate QR enrollment address reservations")
		}
		qrOfferAddresses[offer.ClientOverlay.String()] = struct{}{}
		qrOffersByID[offerID] = storedOffer
		if (storedOffer.ClaimedDeviceID == "") != (storedOffer.ClaimedPublicKey == "") ||
			(storedOffer.ClaimedDeviceID != "" && (!validHex(storedOffer.ClaimedDeviceID, 32) || !validHex(storedOffer.ClaimedPublicKey, 64))) {
			return errors.New("LocalNet peer store contains an invalid QR enrollment claim")
		}
	}
	deviceIDs := make(map[string]struct{}, len(store.Peers))
	publicKeys := make(map[string]struct{}, len(store.Peers))
	overlayAddresses := make(map[string]struct{}, len(store.Peers))
	peersByID := make(map[string]peerRecord, len(store.Peers))
	for _, peer := range store.Peers {
		if !validHex(peer.DeviceID, 32) || !validHex(peer.PublicKey, 64) || !validHex(peer.Fingerprint, 32) ||
			!validHex(peer.InvitationID, 32) || peer.ExpiresAt == 0 || peer.LastAuthenticatedHandshakeUnixNano < 0 || len(peer.Candidates) > maxPairingCandidates ||
			(peer.State != peerStatePending && peer.State != peerStateOffline && peer.State != peerStateEnrolled && peer.State != peerStateRevoked) {
			return errors.New("LocalNet peer store contains an invalid peer record")
		}
		if peer.QREnrollment {
			if !validHex(peer.EnrollmentSecret, 64) || !validHex(peer.EnrollmentHostPublicKey, 64) {
				return errors.New("LocalNet QR-enrolled peer is missing its protected enrollment status credentials")
			}
		} else if peer.EnrollmentSecret != "" || peer.EnrollmentHostPublicKey != "" {
			return errors.New("LocalNet non-QR peer contains QR enrollment credentials")
		}
		publicKey, _ := hex.DecodeString(peer.PublicKey)
		if fingerprintPublicKey(publicKey) != peer.Fingerprint {
			return errors.New("LocalNet peer store fingerprint does not match its public key")
		}
		address, err := netip.ParseAddr(peer.OverlayIPv4)
		prefix, prefixErr := netip.ParsePrefix(store.OverlayPrefix)
		if err != nil || prefixErr != nil || !isAssignableOverlayAddress(prefix, address) {
			return errors.New("LocalNet peer store overlay address is invalid")
		}
		if _, exists := used[peer.InvitationID]; !exists {
			return errors.New("LocalNet peer record references an invitation ID not marked as consumed")
		}
		if _, exists := deviceIDs[peer.DeviceID]; exists {
			return errors.New("LocalNet peer store contains duplicate device IDs")
		}
		if _, exists := publicKeys[peer.PublicKey]; exists {
			return errors.New("LocalNet peer store contains duplicate WireGuard public keys")
		}
		if _, exists := overlayAddresses[peer.OverlayIPv4]; exists {
			return errors.New("LocalNet peer store contains duplicate overlay addresses")
		}
		deviceIDs[peer.DeviceID] = struct{}{}
		publicKeys[peer.PublicKey] = struct{}{}
		overlayAddresses[peer.OverlayIPv4] = struct{}{}
		peersByID[peer.DeviceID] = peer
		candidateEndpoints := make(map[string]struct{}, len(peer.Candidates))
		for _, candidate := range peer.Candidates {
			endpoint, err := netip.ParseAddrPort(candidate.Endpoint)
			if err != nil || candidate.Kind > pairingCandidatePeerReflexiveIPv4 || !endpoint.Addr().Is4() || endpoint.Port() == 0 || !isUsableCandidate(endpoint.Addr()) {
				return errors.New("LocalNet peer store contains an invalid endpoint candidate")
			}
			if _, exists := candidateEndpoints[candidate.Endpoint]; exists {
				return errors.New("LocalNet peer store contains duplicate endpoint candidates")
			}
			candidateEndpoints[candidate.Endpoint] = struct{}{}
		}
	}
	for offerID, storedOffer := range qrOffersByID {
		offer, _ := parseQREnrollmentShareCode(storedOffer.ShareCode)
		if storedOffer.ClaimedDeviceID == "" {
			if _, exists := overlayAddresses[offer.ClientOverlay.String()]; exists {
				return errors.New("LocalNet unclaimed QR offer reserves an address already assigned to a peer")
			}
			for _, peer := range store.Peers {
				if peer.InvitationID == offerID {
					return errors.New("LocalNet unclaimed QR offer unexpectedly has a peer record")
				}
			}
			continue
		}
		peer, exists := peersByID[storedOffer.ClaimedDeviceID]
		if !exists || peer.PublicKey != storedOffer.ClaimedPublicKey || peer.InvitationID != offerID ||
			peer.OverlayIPv4 != offer.ClientOverlay.String() || !peer.QREnrollment ||
			peer.EnrollmentSecret != hex.EncodeToString(offer.Secret[:]) ||
			peer.EnrollmentHostPublicKey != hex.EncodeToString(offer.HostPublicKey[:]) {
			return errors.New("LocalNet QR enrollment claim does not match its peer record")
		}
	}
	if len(store.Peers) > 0 && store.NetworkID == "" {
		return errors.New("LocalNet peer store has peers without a network binding")
	}
	return nil
}

func fingerprintPublicKey(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:16])
}

func clonePeerStore(source peerStore) peerStore {
	clone := source
	clone.Peers = append([]peerRecord(nil), source.Peers...)
	clone.UsedInvitationIDs = append([]string(nil), source.UsedInvitationIDs...)
	clone.QREnrollmentOffers = append([]qrEnrollmentOfferRecord(nil), source.QREnrollmentOffers...)
	for index := range clone.Peers {
		clone.Peers[index].Candidates = append([]peerInvitationCandidate(nil), source.Peers[index].Candidates...)
	}
	return clone
}

func (manager *peerManager) saveLocked(next peerStore) error {
	if manager.writeState == nil {
		return errors.New("LocalNet peer-state writer is unavailable")
	}
	envelope, err := encodeProtectedPeerStore(next)
	if err != nil {
		return err
	}
	defer clear(envelope)
	return manager.writeState(manager.path, envelope)
}

func (manager *peerManager) Import(
	shareCode string,
	network controlNetworkData,
	identity *controlIdentityData,
	nowUnixSeconds uint64,
) (controlPeerSummary, error) {
	var summary controlPeerSummary
	if identity == nil {
		return summary, errors.New("local identity is unavailable")
	}
	invitation, err := decodePairingInvitationShareCode(shareCode)
	if err != nil {
		return summary, fmt.Errorf("%w: %v", errPeerInvalidInvitation, err)
	}
	if invitation.ExpiresAt <= nowUnixSeconds {
		return summary, errPeerExpired
	}
	if invitation.ExpiresAt-nowUnixSeconds > maxInvitationLifetime {
		return summary, errPeerExpiryTooFar
	}
	if hex.EncodeToString(invitation.NetworkID[:]) != network.NetworkID {
		return summary, errPeerNetworkMismatch
	}
	localPrefix, err := netip.ParsePrefix(network.OverlayPrefix)
	if err != nil || invitation.OverlayPrefix != localPrefix {
		return summary, errPeerPrefixMismatch
	}
	localAddress, err := netip.ParseAddr(network.LocalOverlayIPv4)
	if err != nil || invitation.OverlayIPv4 == localAddress {
		return summary, errPeerAddressConflict
	}
	if hex.EncodeToString(invitation.DeviceID[:]) == identity.DeviceID {
		return summary, errPeerSelf
	}
	publicKeyHex := hex.EncodeToString(invitation.PublicKey[:])
	deviceID := hex.EncodeToString(invitation.DeviceID[:])
	fingerprint := fingerprintPublicKey(invitation.PublicKey[:])
	invitationID := hex.EncodeToString(invitation.InvitationID[:])
	peer := peerRecord{
		DeviceID:     deviceID,
		PublicKey:    publicKeyHex,
		Fingerprint:  fingerprint,
		OverlayIPv4:  invitation.OverlayIPv4.String(),
		InvitationID: invitationID,
		ExpiresAt:    invitation.ExpiresAt,
		State:        peerStatePending,
		Candidates:   make([]peerInvitationCandidate, 0, len(invitation.Candidates)),
	}
	for _, candidate := range invitation.Candidates {
		peer.Candidates = append(peer.Candidates, peerInvitationCandidate{
			Kind:     candidate.Kind,
			Endpoint: candidate.Endpoint.String(),
		})
	}

	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.store.NetworkID != "" && (manager.store.NetworkID != network.NetworkID || manager.store.OverlayPrefix != network.OverlayPrefix) {
		return summary, errPeerNetworkMismatch
	}
	for _, used := range manager.store.UsedInvitationIDs {
		if used == invitationID {
			return summary, errPeerInvitationReplay
		}
	}
	for _, existing := range manager.store.Peers {
		if existing.DeviceID == deviceID {
			return summary, errPeerAlreadyExists
		}
		if existing.PublicKey == publicKeyHex {
			return summary, errPeerAlreadyExists
		}
		if existing.OverlayIPv4 == peer.OverlayIPv4 {
			return summary, errPeerAddressConflict
		}
	}
	for _, storedOffer := range manager.store.QREnrollmentOffers {
		offer, parseErr := parseQREnrollmentShareCode(storedOffer.ShareCode)
		if parseErr == nil && offer.ClientOverlay.String() == peer.OverlayIPv4 {
			return summary, errPeerAddressConflict
		}
	}
	if len(manager.store.Peers) >= maxStoredPeers || len(manager.store.UsedInvitationIDs) >= maxUsedInvitationIDs {
		return summary, errPeerStoreFull
	}
	next := clonePeerStore(manager.store)
	if next.NetworkID == "" {
		next.NetworkID = network.NetworkID
		next.OverlayPrefix = network.OverlayPrefix
	}
	next.UsedInvitationIDs = append(next.UsedInvitationIDs, invitationID)
	next.Peers = append(next.Peers, peer)
	if err := manager.saveLocked(next); err != nil {
		return summary, err
	}
	manager.store = next
	return peer.summary(), nil
}

func (manager *peerManager) Approve(deviceID, fingerprint string, nowUnixSeconds uint64) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	index := manager.findPeerLocked(deviceID)
	if index < 0 {
		return errPeerNotFound
	}
	peer := manager.store.Peers[index]
	if peer.ExpiresAt <= nowUnixSeconds {
		next := clonePeerStore(manager.store)
		next.Peers[index].State = peerStateRevoked
		if err := manager.saveLocked(next); err != nil {
			return err
		}
		manager.store = next
		return errPeerExpired
	}
	if peer.State != peerStatePending {
		return errPeerNotPending
	}
	if peer.Fingerprint != fingerprint {
		return errPeerFingerprint
	}
	next := clonePeerStore(manager.store)
	next.Peers[index].State = peerStateOffline
	if err := manager.saveLocked(next); err != nil {
		return err
	}
	manager.store = next
	return nil
}

func (manager *peerManager) Reject(deviceID string) error {
	// Serialize authorization revocation with every live WireGuard snapshot and
	// overlay probe. This prevents a stale approved-peer snapshot from being
	// applied after the revoked key has been removed from the engine.
	manager.dataPlaneMu.Lock()
	defer manager.dataPlaneMu.Unlock()
	manager.mu.Lock()
	defer manager.mu.Unlock()
	index := manager.findPeerLocked(deviceID)
	if index < 0 {
		return errPeerNotFound
	}
	peer := manager.store.Peers[index]
	if peer.State == peerStateRevoked {
		return errPeerNotPending
	}
	next := clonePeerStore(manager.store)
	next.Peers[index].State = peerStateRevoked
	if err := manager.saveLocked(next); err != nil {
		return err
	}
	manager.store = next
	if peer.State != peerStatePending {
		if remover, ok := manager.handshakeSource.(authenticatedPeerRemover); ok {
			if err := remover.RemovePeer(peer.PublicKey); err != nil {
				return fmt.Errorf("peer is revoked in LocalNet state but could not be removed from the live WireGuard device: %w", err)
			}
		}
	}
	return nil
}

func (manager *peerManager) List() []controlPeerSummary {
	manager.mu.RLock()
	storedPeers := append([]peerRecord(nil), manager.store.Peers...)
	source := manager.handshakeSource
	manager.mu.RUnlock()
	peers := make([]controlPeerSummary, 0, len(storedPeers))
	for _, peer := range storedPeers {
		peers = append(peers, peer.summaryWithHandshake(source))
	}
	sort.Slice(peers, func(left, right int) bool { return peers[left].DeviceID < peers[right].DeviceID })
	return peers
}

// TunnelPeers returns a detached snapshot of only owner-approved peers. Pending
// and revoked records never cross the data-plane configuration boundary.
func (manager *peerManager) TunnelPeers() []peerRecord {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	peers := make([]peerRecord, 0, len(manager.store.Peers))
	for _, peer := range manager.store.Peers {
		if peer.State != peerStateOffline && peer.State != peerStateEnrolled {
			continue
		}
		peer.Candidates = append([]peerInvitationCandidate(nil), peer.Candidates...)
		peers = append(peers, peer)
	}
	return peers
}

// SetHandshakeSource connects peer status to the reviewed WireGuard engine.
// It is only set when a caller-owned TUN-backed session exists; portable
// management mode deliberately leaves it nil and peers remain Offline.
func (manager *peerManager) SetHandshakeSource(source authenticatedHandshakeSource) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	manager.handshakeSource = source
}

// ReconcileAuthenticatedHandshakes advances only approved peers to the
// enrolled state after the WireGuard engine reports a fresh authenticated
// handshake for that peer's exact public key. The handshake source is the
// trust boundary: callers must use the reviewed engine's authenticated UAPI,
// never a UDP probe or an endpoint response. Enrollment is persisted; the
// transient connected state remains derived from handshake freshness.
func (manager *peerManager) ReconcileAuthenticatedHandshakes(now time.Time) (int, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()

	source := manager.handshakeSource
	if source == nil {
		return 0, nil
	}

	next := clonePeerStore(manager.store)
	promoted := 0
	changed := false
	remover, canRemove := source.(authenticatedPeerRemover)
	endpointSource, canReadEndpoint := source.(authenticatedPeerEndpointSource)
	for index := range next.Peers {
		peer := next.Peers[index]
		if peer.State == peerStateRevoked {
			if canRemove {
				if err := remover.RemovePeer(peer.PublicKey); err != nil {
					return 0, fmt.Errorf("retry removal of revoked peer %s from WireGuard: %w", peer.DeviceID, err)
				}
			}
			continue
		}
		if peer.State != peerStateOffline && peer.State != peerStateEnrolled {
			continue
		}
		// Invitation expiry limits importing and approving a pairing request;
		// it does not revoke a peer after the owner has approved its fingerprint.
		if peer.State == peerStateOffline && now.IsZero() {
			continue
		}
		if peer.State == peerStateOffline {
			handshakeAt, authenticated, err := source.LatestAuthenticatedHandshake(peer.PublicKey)
			if err != nil {
				return 0, fmt.Errorf("read authenticated handshake for peer %s: %w", peer.DeviceID, err)
			}
			if authenticated {
				age := now.Sub(handshakeAt)
				if !handshakeAt.IsZero() && age >= 0 && age <= peerHandshakeFreshFor {
					next.Peers[index].State = peerStateEnrolled
					promoted++
					changed = true
				}
			}
		}
		if !canReadEndpoint || now.IsZero() {
			continue
		}
		endpoint, handshakeAt, authenticated, err := endpointSource.LatestAuthenticatedPeerEndpoint(peer.PublicKey)
		if err != nil {
			return 0, fmt.Errorf("read authenticated endpoint for peer %s: %w", peer.DeviceID, err)
		}
		if !authenticated || handshakeAt.IsZero() || handshakeAt.After(now) || now.Sub(handshakeAt) > peerHandshakeFreshFor {
			continue
		}
		observedAt := handshakeAt.UnixNano()
		if observedAt <= peer.LastAuthenticatedHandshakeUnixNano {
			continue
		}
		candidates, err := prependAuthenticatedPeerEndpoint(peer.Candidates, endpoint)
		if err != nil {
			return 0, fmt.Errorf("validate authenticated endpoint for peer %s: %w", peer.DeviceID, err)
		}
		next.Peers[index].Candidates = candidates
		next.Peers[index].LastAuthenticatedHandshakeUnixNano = observedAt
		changed = true
	}
	if !changed {
		return promoted, nil
	}
	if err := manager.saveLocked(next); err != nil {
		return 0, err
	}
	manager.store = next
	return promoted, nil
}

func prependAuthenticatedPeerEndpoint(candidates []peerInvitationCandidate, endpoint netip.AddrPort) ([]peerInvitationCandidate, error) {
	if !endpoint.IsValid() || !endpoint.Addr().Is4() || endpoint.Port() == 0 || !isUsableCandidate(endpoint.Addr()) {
		return nil, errWireGuardHandshakeState
	}
	// This endpoint was observed from the authenticated peer's UAPI state;
	// it is the peer's externally reachable (server-reflexive) candidate, not
	// a peer-reflexive address learned from a connectivity check.
	observed := peerInvitationCandidate{Kind: pairingCandidateServerReflexiveIPv4, Endpoint: endpoint.String()}
	result := make([]peerInvitationCandidate, 0, maxPairingCandidates)
	result = append(result, observed)
	for _, candidate := range candidates {
		parsed, err := netip.ParseAddrPort(candidate.Endpoint)
		if err != nil {
			return nil, errWireGuardHandshakeState
		}
		if parsed == endpoint {
			continue
		}
		if len(result) == maxPairingCandidates {
			break
		}
		result = append(result, candidate)
	}
	return result, nil
}
func (manager *peerManager) ConnectedCount() uint16 {
	var count uint16
	for _, peer := range manager.List() {
		if peer.State == peerStateConnected {
			count++
		}
	}
	return count
}

func (manager *peerManager) PendingCount() uint16 {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	var count uint16
	for _, peer := range manager.store.Peers {
		if peer.State == peerStatePending {
			count++
		}
	}
	return count
}

func (manager *peerManager) Find(deviceID string) (controlPeerSummary, bool) {
	manager.mu.RLock()
	index := manager.findPeerLocked(deviceID)
	if index < 0 {
		manager.mu.RUnlock()
		return controlPeerSummary{}, false
	}
	peer := manager.store.Peers[index]
	source := manager.handshakeSource
	manager.mu.RUnlock()
	return peer.summaryWithHandshake(source), true
}

func (manager *peerManager) findPeerLocked(deviceID string) int {
	for index := range manager.store.Peers {
		if manager.store.Peers[index].DeviceID == deviceID {
			return index
		}
	}
	return -1
}

func (peer peerRecord) summary() controlPeerSummary {
	return controlPeerSummary{
		DeviceID:    peer.DeviceID,
		Fingerprint: peer.Fingerprint,
		OverlayIPv4: peer.OverlayIPv4,
		State:       peer.State,
	}
}

func (peer peerRecord) summaryWithHandshake(source authenticatedHandshakeSource) controlPeerSummary {
	summary := peer.summary()
	if peer.State != peerStateEnrolled {
		return summary
	}
	// Enrollment is durable authorization state; Connected is only a live
	// observation. Without an attached engine, expose the enrolled peer as
	// Offline rather than leaking an internal persistence state to the UI.
	summary.State = peerStateOffline
	if source == nil {
		return summary
	}
	handshakeAt, authenticated, err := source.LatestAuthenticatedHandshake(peer.PublicKey)
	if err != nil || !authenticated {
		return summary
	}
	age := time.Since(handshakeAt)
	if age >= 0 && age <= peerHandshakeFreshFor {
		summary.State = peerStateConnected
	}
	return summary
}
