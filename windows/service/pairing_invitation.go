package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
)

const (
	pairingInvitationVersion                  = 2
	pairingInvitationHeader                   = 103
	pairingCandidateSize                      = 7
	maxPairingCandidates                      = 8
	maxPairingInvitationBytes                 = pairingInvitationHeader + pairingCandidateSize*maxPairingCandidates
	pairingInvitationPrefix                   = "localnet-invite-v2:"
	pairingCandidateLocalIPv4           uint8 = 0
	pairingCandidateServerReflexiveIPv4 uint8 = 1
	pairingCandidatePeerReflexiveIPv4   uint8 = 2
)

type pairingInvitationCandidate struct {
	Kind     uint8
	Endpoint netip.AddrPort
}

type pairingInvitation struct {
	NetworkID     [16]byte
	DeviceID      [16]byte
	PublicKey     [32]byte
	OverlayPrefix netip.Prefix
	OverlayIPv4   netip.Addr
	ExpiresAt     uint64
	InvitationID  [16]byte
	Candidates    []pairingInvitationCandidate
}

func decodePairingInvitationShareCode(value string) (pairingInvitation, error) {
	var invitation pairingInvitation
	if !strings.HasPrefix(value, pairingInvitationPrefix) || len(value) <= len(pairingInvitationPrefix) {
		return invitation, errors.New("pairing invitation prefix is invalid")
	}
	encoded := value[len(pairingInvitationPrefix):]
	if len(encoded)%2 != 0 || strings.ToLower(encoded) != encoded || len(encoded) > maxPairingInvitationBytes*2 {
		return invitation, errors.New("pairing invitation encoding is invalid")
	}
	decoded, err := hex.DecodeString(encoded)
	if err != nil {
		return invitation, errors.New("pairing invitation is not valid lowercase hexadecimal")
	}
	return decodePairingInvitation(decoded)
}

func decodePairingInvitation(data []byte) (pairingInvitation, error) {
	var invitation pairingInvitation
	if len(data) < pairingInvitationHeader || len(data) > maxPairingInvitationBytes {
		return invitation, errors.New("pairing invitation size is outside accepted bounds")
	}
	if string(data[:4]) != "LNPI" || data[4] != pairingInvitationVersion {
		return invitation, errors.New("pairing invitation magic or version is invalid")
	}
	candidateCount := int(data[102])
	if candidateCount > maxPairingCandidates || len(data) != pairingInvitationHeader+candidateCount*pairingCandidateSize {
		return invitation, errors.New("pairing invitation candidate count or length is invalid")
	}
	copy(invitation.NetworkID[:], data[5:21])
	copy(invitation.DeviceID[:], data[21:37])
	copy(invitation.PublicKey[:], data[37:69])
	prefixAddress, ok := netip.AddrFromSlice(data[69:73])
	if !ok {
		return invitation, errors.New("pairing invitation overlay prefix address is invalid")
	}
	invitation.OverlayPrefix = netip.PrefixFrom(prefixAddress, int(data[73]))
	if !invitation.OverlayPrefix.IsValid() {
		return invitation, errors.New("pairing invitation overlay prefix is invalid")
	}
	overlayAddress, ok := netip.AddrFromSlice(data[74:78])
	if !ok {
		return invitation, errors.New("pairing invitation overlay address is invalid")
	}
	invitation.OverlayIPv4 = overlayAddress
	invitation.ExpiresAt = binary.BigEndian.Uint64(data[78:86])
	copy(invitation.InvitationID[:], data[86:102])
	invitation.Candidates = make([]pairingInvitationCandidate, 0, candidateCount)
	for index := 0; index < candidateCount; index++ {
		start := pairingInvitationHeader + index*pairingCandidateSize
		encoded := data[start : start+pairingCandidateSize]
		address, ok := netip.AddrFromSlice(encoded[1:5])
		if !ok {
			return pairingInvitation{}, errors.New("pairing invitation candidate address is invalid")
		}
		invitation.Candidates = append(invitation.Candidates, pairingInvitationCandidate{
			Kind:     encoded[0],
			Endpoint: netip.AddrPortFrom(address, binary.BigEndian.Uint16(encoded[5:7])),
		})
	}
	if err := invitation.validate(); err != nil {
		return pairingInvitation{}, err
	}
	return invitation, nil
}

func (invitation pairingInvitation) encode() ([]byte, error) {
	if err := invitation.validate(); err != nil {
		return nil, err
	}
	data := make([]byte, pairingInvitationHeader+len(invitation.Candidates)*pairingCandidateSize)
	copy(data[:4], "LNPI")
	data[4] = pairingInvitationVersion
	copy(data[5:21], invitation.NetworkID[:])
	copy(data[21:37], invitation.DeviceID[:])
	copy(data[37:69], invitation.PublicKey[:])
	prefixBytes := invitation.OverlayPrefix.Addr().As4()
	copy(data[69:73], prefixBytes[:])
	data[73] = byte(invitation.OverlayPrefix.Bits())
	overlayBytes := invitation.OverlayIPv4.As4()
	copy(data[74:78], overlayBytes[:])
	binary.BigEndian.PutUint64(data[78:86], invitation.ExpiresAt)
	copy(data[86:102], invitation.InvitationID[:])
	data[102] = byte(len(invitation.Candidates))
	for index, candidate := range invitation.Candidates {
		start := pairingInvitationHeader + index*pairingCandidateSize
		data[start] = candidate.Kind
		address := candidate.Endpoint.Addr().As4()
		copy(data[start+1:start+5], address[:])
		binary.BigEndian.PutUint16(data[start+5:start+7], candidate.Endpoint.Port())
	}
	return data, nil
}

func (invitation pairingInvitation) toShareCode() (string, error) {
	data, err := invitation.encode()
	if err != nil {
		return "", err
	}
	return pairingInvitationPrefix + hex.EncodeToString(data), nil
}

func createPairingInvitation(
	identity *controlIdentityData,
	network controlNetworkData,
	lifetimeSeconds uint16,
	nowUnixSeconds uint64,
	candidates ...pairingInvitationCandidate,
) (string, uint64, error) {
	if identity == nil || !validHex(identity.DeviceID, 32) || !validHex(identity.PublicKey, 64) ||
		lifetimeSeconds < 30 || lifetimeSeconds > 900 || ^uint64(0)-nowUnixSeconds < uint64(lifetimeSeconds) {
		return "", 0, errors.New("LocalNet identity, invitation lifetime or expiry is invalid")
	}
	deviceID, err := hex.DecodeString(identity.DeviceID)
	if err != nil {
		return "", 0, errors.New("LocalNet device ID is invalid")
	}
	publicKey, err := hex.DecodeString(identity.PublicKey)
	if err != nil {
		return "", 0, errors.New("LocalNet public key is invalid")
	}
	networkID, err := hex.DecodeString(network.NetworkID)
	if err != nil || len(networkID) != 16 {
		return "", 0, errors.New("LocalNet network ID is invalid")
	}
	prefix, err := netip.ParsePrefix(network.OverlayPrefix)
	if err != nil {
		return "", 0, errors.New("LocalNet overlay prefix is invalid")
	}
	localAddress, err := netip.ParseAddr(network.LocalOverlayIPv4)
	if err != nil {
		return "", 0, errors.New("LocalNet overlay address is invalid")
	}
	var invitation pairingInvitation
	copy(invitation.NetworkID[:], networkID)
	copy(invitation.DeviceID[:], deviceID)
	copy(invitation.PublicKey[:], publicKey)
	invitation.OverlayPrefix = prefix
	invitation.OverlayIPv4 = localAddress
	invitation.ExpiresAt = nowUnixSeconds + uint64(lifetimeSeconds)
	invitation.Candidates = append(invitation.Candidates, candidates...)
	if _, err := rand.Read(invitation.InvitationID[:]); err != nil {
		return "", 0, errors.New("could not generate one-time pairing invitation ID")
	}
	shareCode, err := invitation.toShareCode()
	if err != nil {
		return "", 0, err
	}
	return shareCode, invitation.ExpiresAt, nil
}

func (invitation pairingInvitation) validate() error {
	if allZero(invitation.NetworkID[:]) || allZero(invitation.DeviceID[:]) || allZero(invitation.PublicKey[:]) || allZero(invitation.InvitationID[:]) {
		return errors.New("pairing invitation contains a zero identity, key or invitation ID")
	}
	prefix := invitation.OverlayPrefix
	if !prefix.IsValid() || !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.Bits() < 8 || prefix.Bits() > 30 || !isRFC1918Prefix(prefix) {
		return errors.New("pairing invitation overlay prefix must be canonical RFC1918 /8 through /30")
	}
	address := invitation.OverlayIPv4
	if !isAssignableOverlayAddress(prefix, address) {
		return errors.New("pairing invitation overlay address is outside the RFC1918 prefix")
	}
	if invitation.ExpiresAt == 0 || len(invitation.Candidates) > maxPairingCandidates {
		return errors.New("pairing invitation expiry or candidate count is invalid")
	}
	seen := make(map[netip.AddrPort]struct{}, len(invitation.Candidates))
	for _, candidate := range invitation.Candidates {
		if candidate.Kind > pairingCandidatePeerReflexiveIPv4 || !candidate.Endpoint.IsValid() || !candidate.Endpoint.Addr().Is4() || candidate.Endpoint.Port() == 0 || !isUsableCandidate(candidate.Endpoint.Addr()) {
			return errors.New("pairing invitation candidate is invalid")
		}
		if _, exists := seen[candidate.Endpoint]; exists {
			return errors.New("pairing invitation contains a duplicate candidate")
		}
		seen[candidate.Endpoint] = struct{}{}
	}
	return nil
}

func isAssignableOverlayAddress(prefix netip.Prefix, address netip.Addr) bool {
	if !prefix.IsValid() || !prefix.Addr().Is4() || prefix != prefix.Masked() ||
		prefix.Bits() < 8 || prefix.Bits() > 30 || !isRFC1918Prefix(prefix) ||
		!address.Is4() || !prefix.Contains(address) || !isRFC1918(address) || !isUsableCandidate(address) {
		return false
	}
	networkBytes := prefix.Addr().As4()
	addressBytes := address.As4()
	networkValue := binary.BigEndian.Uint32(networkBytes[:])
	addressValue := binary.BigEndian.Uint32(addressBytes[:])
	hostMask := (uint32(1) << uint(32-prefix.Bits())) - 1
	return addressValue != networkValue && addressValue != networkValue|hostMask
}
