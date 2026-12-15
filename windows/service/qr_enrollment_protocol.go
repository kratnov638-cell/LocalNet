package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	qrEnrollmentPrefix        = "localnet-enroll-v1:"
	qrEnrollmentVersion       = 1
	qrEnrollmentHeaderSize    = 139
	qrEnrollmentCandidateSize = 7
	qrEnrollmentMaxSize       = qrEnrollmentHeaderSize + maxPairingCandidates*qrEnrollmentCandidateSize
	qrEnrollmentRegisterOp    = 1
	qrEnrollmentStatusOp      = 2
	qrEnrollmentRegisterSize  = 110
	qrEnrollmentStatusSize    = 78
	qrEnrollmentResponseSize  = 114
)

var (
	errQREnrollmentMalformed = errors.New("LocalNet QR enrollment message is malformed")
	errQREnrollmentAuth      = errors.New("LocalNet QR enrollment authentication failed")
)

type qrEnrollmentCandidate struct {
	Kind     uint8
	Endpoint netip.AddrPort
}

// qrEnrollmentOffer is the one-time capability encoded in the Windows QR.
// Secret is a bearer secret; it is never a WireGuard private key.
type qrEnrollmentOffer struct {
	NetworkID       [16]byte
	HostDeviceID    [16]byte
	HostPublicKey   [32]byte
	OverlayNetwork  netip.Prefix
	HostOverlayIPv4 netip.Addr
	ClientOverlay   netip.Addr
	ExpiresAt       uint64
	OfferID         [16]byte
	Secret          [32]byte
	Candidates      []qrEnrollmentCandidate
}

type qrEnrollmentRegistration struct {
	OfferID   [16]byte
	DeviceID  [16]byte
	PublicKey [32]byte
	Nonce     uint64
}

type qrEnrollmentStatusRequest struct {
	OfferID  [16]byte
	DeviceID [16]byte
	Nonce    uint64
}

type qrEnrollmentState uint8

const (
	qrEnrollmentPending qrEnrollmentState = iota + 1
	qrEnrollmentApproved
	qrEnrollmentRejected
	qrEnrollmentExpired
)

type qrEnrollmentResponse struct {
	State        qrEnrollmentState
	OfferID      [16]byte
	DeviceID     [16]byte
	OverlayIPv4  netip.Addr
	HostKey      [32]byte
	RequestNonce uint64
}

func (offer qrEnrollmentOffer) ShareCode() (string, error) {
	encoded, err := offer.encode()
	if err != nil {
		return "", err
	}
	return qrEnrollmentPrefix + base64.RawURLEncoding.EncodeToString(encoded), nil
}

func parseQREnrollmentShareCode(value string) (qrEnrollmentOffer, error) {
	var offer qrEnrollmentOffer
	if len(value) <= len(qrEnrollmentPrefix) || len(value) > len(qrEnrollmentPrefix)+base64.RawURLEncoding.EncodedLen(qrEnrollmentMaxSize) {
		return offer, errQREnrollmentMalformed
	}
	encoded, ok := trimExactPrefix(value, qrEnrollmentPrefix)
	if !ok {
		return offer, errQREnrollmentMalformed
	}
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return offer, errQREnrollmentMalformed
	}
	return decodeQREnrollmentOffer(data)
}

func trimExactPrefix(value, prefix string) (string, bool) {
	if len(value) < len(prefix) || value[:len(prefix)] != prefix {
		return "", false
	}
	return value[len(prefix):], true
}

func (offer qrEnrollmentOffer) encode() ([]byte, error) {
	if err := offer.validate(); err != nil {
		return nil, err
	}
	data := make([]byte, qrEnrollmentHeaderSize+len(offer.Candidates)*qrEnrollmentCandidateSize)
	copy(data[:4], "LNQR")
	data[4] = qrEnrollmentVersion
	copy(data[5:21], offer.NetworkID[:])
	copy(data[21:37], offer.HostDeviceID[:])
	copy(data[37:69], offer.HostPublicKey[:])
	network := offer.OverlayNetwork.Addr().As4()
	copy(data[69:73], network[:])
	data[73] = byte(offer.OverlayNetwork.Bits())
	host := offer.HostOverlayIPv4.As4()
	copy(data[74:78], host[:])
	client := offer.ClientOverlay.As4()
	copy(data[78:82], client[:])
	binary.BigEndian.PutUint64(data[82:90], offer.ExpiresAt)
	copy(data[90:106], offer.OfferID[:])
	copy(data[106:138], offer.Secret[:])
	data[138] = byte(len(offer.Candidates))
	offset := qrEnrollmentHeaderSize
	for _, candidate := range offer.Candidates {
		data[offset] = candidate.Kind
		address := candidate.Endpoint.Addr().As4()
		copy(data[offset+1:offset+5], address[:])
		binary.BigEndian.PutUint16(data[offset+5:offset+7], candidate.Endpoint.Port())
		offset += qrEnrollmentCandidateSize
	}
	return data, nil
}

func decodeQREnrollmentOffer(data []byte) (qrEnrollmentOffer, error) {
	var offer qrEnrollmentOffer
	if len(data) < qrEnrollmentHeaderSize || len(data) > qrEnrollmentMaxSize || string(data[:4]) != "LNQR" || data[4] != qrEnrollmentVersion {
		return offer, errQREnrollmentMalformed
	}
	count := int(data[138])
	if count > maxPairingCandidates || len(data) != qrEnrollmentHeaderSize+count*qrEnrollmentCandidateSize {
		return offer, errQREnrollmentMalformed
	}
	copy(offer.NetworkID[:], data[5:21])
	copy(offer.HostDeviceID[:], data[21:37])
	copy(offer.HostPublicKey[:], data[37:69])
	network := netip.AddrFrom4([4]byte{data[69], data[70], data[71], data[72]})
	if data[73] > 32 {
		return qrEnrollmentOffer{}, errQREnrollmentMalformed
	}
	offer.OverlayNetwork = netip.PrefixFrom(network, int(data[73]))
	offer.HostOverlayIPv4 = netip.AddrFrom4([4]byte{data[74], data[75], data[76], data[77]})
	offer.ClientOverlay = netip.AddrFrom4([4]byte{data[78], data[79], data[80], data[81]})
	offer.ExpiresAt = binary.BigEndian.Uint64(data[82:90])
	copy(offer.OfferID[:], data[90:106])
	copy(offer.Secret[:], data[106:138])
	offer.Candidates = make([]qrEnrollmentCandidate, 0, count)
	for offset := qrEnrollmentHeaderSize; offset < len(data); offset += qrEnrollmentCandidateSize {
		address := netip.AddrFrom4([4]byte{data[offset+1], data[offset+2], data[offset+3], data[offset+4]})
		port := binary.BigEndian.Uint16(data[offset+5 : offset+7])
		offer.Candidates = append(offer.Candidates, qrEnrollmentCandidate{
			Kind: data[offset], Endpoint: netip.AddrPortFrom(address, port),
		})
	}
	if err := offer.validate(); err != nil {
		return qrEnrollmentOffer{}, err
	}
	return offer, nil
}

func (offer qrEnrollmentOffer) validate() error {
	if allZero(offer.NetworkID[:]) || allZero(offer.HostDeviceID[:]) || allZero(offer.HostPublicKey[:]) ||
		allZero(offer.OfferID[:]) || allZero(offer.Secret[:]) || offer.ExpiresAt == 0 ||
		len(offer.Candidates) > maxPairingCandidates || !offer.OverlayNetwork.IsValid() ||
		!offer.OverlayNetwork.Addr().Is4() || offer.OverlayNetwork != offer.OverlayNetwork.Masked() ||
		offer.OverlayNetwork.Bits() < 8 || offer.OverlayNetwork.Bits() > 30 ||
		!isRFC1918Prefix(offer.OverlayNetwork) || !isAssignableOverlayAddress(offer.OverlayNetwork, offer.HostOverlayIPv4) ||
		!isAssignableOverlayAddress(offer.OverlayNetwork, offer.ClientOverlay) || offer.HostOverlayIPv4 == offer.ClientOverlay {
		return errQREnrollmentMalformed
	}
	seen := make(map[netip.AddrPort]struct{}, len(offer.Candidates))
	for _, candidate := range offer.Candidates {
		if candidate.Kind > pairingCandidatePeerReflexiveIPv4 || !candidate.Endpoint.IsValid() ||
			!candidate.Endpoint.Addr().Is4() || candidate.Endpoint.Port() == 0 || !isUsableCandidate(candidate.Endpoint.Addr()) {
			return errQREnrollmentMalformed
		}
		if _, exists := seen[candidate.Endpoint]; exists {
			return errQREnrollmentMalformed
		}
		seen[candidate.Endpoint] = struct{}{}
	}
	return nil
}

func encodeQREnrollmentRegistration(request qrEnrollmentRegistration, secret [32]byte) ([]byte, error) {
	if allZero(request.OfferID[:]) || allZero(request.DeviceID[:]) || allZero(request.PublicKey[:]) || allZero(secret[:]) {
		return nil, errQREnrollmentMalformed
	}
	packet := make([]byte, qrEnrollmentRegisterSize)
	copy(packet[:4], "LNER")
	packet[4], packet[5] = qrEnrollmentVersion, qrEnrollmentRegisterOp
	copy(packet[6:22], request.OfferID[:])
	copy(packet[22:38], request.DeviceID[:])
	copy(packet[38:70], request.PublicKey[:])
	binary.BigEndian.PutUint64(packet[70:78], request.Nonce)
	mac := enrollmentMAC(secret, "localnet-register-v1\x00", packet[:78])
	copy(packet[78:], mac[:])
	return packet, nil
}

func decodeQREnrollmentRegistration(packet []byte, secret [32]byte) (qrEnrollmentRegistration, error) {
	var request qrEnrollmentRegistration
	if len(packet) != qrEnrollmentRegisterSize || string(packet[:4]) != "LNER" || packet[4] != qrEnrollmentVersion || packet[5] != qrEnrollmentRegisterOp || allZero(secret[:]) {
		return request, errQREnrollmentMalformed
	}
	expected := enrollmentMAC(secret, "localnet-register-v1\x00", packet[:78])
	if !hmac.Equal(expected[:], packet[78:]) {
		return request, errQREnrollmentAuth
	}
	copy(request.OfferID[:], packet[6:22])
	copy(request.DeviceID[:], packet[22:38])
	copy(request.PublicKey[:], packet[38:70])
	request.Nonce = binary.BigEndian.Uint64(packet[70:78])
	if allZero(request.OfferID[:]) || allZero(request.DeviceID[:]) || allZero(request.PublicKey[:]) || request.Nonce == 0 {
		return qrEnrollmentRegistration{}, errQREnrollmentMalformed
	}
	return request, nil
}

func encodeQREnrollmentStatusRequest(request qrEnrollmentStatusRequest, secret [32]byte) ([]byte, error) {
	if allZero(request.OfferID[:]) || allZero(request.DeviceID[:]) || request.Nonce == 0 || allZero(secret[:]) {
		return nil, errQREnrollmentMalformed
	}
	packet := make([]byte, qrEnrollmentStatusSize)
	copy(packet[:4], "LNER")
	packet[4], packet[5] = qrEnrollmentVersion, qrEnrollmentStatusOp
	copy(packet[6:22], request.OfferID[:])
	copy(packet[22:38], request.DeviceID[:])
	binary.BigEndian.PutUint64(packet[38:46], request.Nonce)
	mac := enrollmentMAC(secret, "localnet-status-v1\x00", packet[:46])
	copy(packet[46:], mac[:])
	return packet, nil
}

func decodeQREnrollmentStatusRequest(packet []byte, secret [32]byte) (qrEnrollmentStatusRequest, error) {
	var request qrEnrollmentStatusRequest
	if len(packet) != qrEnrollmentStatusSize || string(packet[:4]) != "LNER" || packet[4] != qrEnrollmentVersion || packet[5] != qrEnrollmentStatusOp || allZero(secret[:]) {
		return request, errQREnrollmentMalformed
	}
	expected := enrollmentMAC(secret, "localnet-status-v1\x00", packet[:46])
	if !hmac.Equal(expected[:], packet[46:]) {
		return request, errQREnrollmentAuth
	}
	copy(request.OfferID[:], packet[6:22])
	copy(request.DeviceID[:], packet[22:38])
	request.Nonce = binary.BigEndian.Uint64(packet[38:46])
	if request.Nonce == 0 {
		return qrEnrollmentStatusRequest{}, errQREnrollmentMalformed
	}
	if allZero(request.OfferID[:]) || allZero(request.DeviceID[:]) {
		return qrEnrollmentStatusRequest{}, errQREnrollmentMalformed
	}
	return request, nil
}

func encodeQREnrollmentResponse(response qrEnrollmentResponse, secret [32]byte) ([]byte, error) {
	if response.State < qrEnrollmentPending || response.State > qrEnrollmentExpired || allZero(response.OfferID[:]) ||
		allZero(response.DeviceID[:]) || !response.OverlayIPv4.Is4() || allZero(response.HostKey[:]) || allZero(secret[:]) {
		return nil, errQREnrollmentMalformed
	}
	packet := make([]byte, qrEnrollmentResponseSize)
	copy(packet[:4], "LNES")
	packet[4], packet[5] = qrEnrollmentVersion, byte(response.State)
	copy(packet[6:22], response.OfferID[:])
	copy(packet[22:38], response.DeviceID[:])
	address := response.OverlayIPv4.As4()
	copy(packet[38:42], address[:])
	copy(packet[42:74], response.HostKey[:])
	binary.BigEndian.PutUint64(packet[74:82], response.RequestNonce)
	mac := enrollmentMAC(secret, "localnet-response-v1\x00", packet[:82])
	copy(packet[82:], mac[:])
	return packet, nil
}

func decodeQREnrollmentResponse(packet []byte, secret [32]byte) (qrEnrollmentResponse, error) {
	var response qrEnrollmentResponse
	if len(packet) != qrEnrollmentResponseSize || string(packet[:4]) != "LNES" || packet[4] != qrEnrollmentVersion ||
		packet[5] < byte(qrEnrollmentPending) || packet[5] > byte(qrEnrollmentExpired) || allZero(secret[:]) {
		return response, errQREnrollmentMalformed
	}
	expected := enrollmentMAC(secret, "localnet-response-v1\x00", packet[:82])
	if !hmac.Equal(expected[:], packet[82:]) {
		return response, errQREnrollmentAuth
	}
	response.State = qrEnrollmentState(packet[5])
	copy(response.OfferID[:], packet[6:22])
	copy(response.DeviceID[:], packet[22:38])
	response.OverlayIPv4 = netip.AddrFrom4([4]byte{packet[38], packet[39], packet[40], packet[41]})
	copy(response.HostKey[:], packet[42:74])
	response.RequestNonce = binary.BigEndian.Uint64(packet[74:82])
	if allZero(response.OfferID[:]) || allZero(response.DeviceID[:]) || allZero(response.HostKey[:]) || !response.OverlayIPv4.Is4() {
		return qrEnrollmentResponse{}, errQREnrollmentMalformed
	}
	return response, nil
}

func enrollmentMAC(secret [32]byte, domain string, message []byte) [32]byte {
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write(message)
	var result [32]byte
	copy(result[:], mac.Sum(nil))
	return result
}
