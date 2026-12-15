package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	controlProtocolVersion uint16 = 1
	maxControlMessageSize         = 64 * 1024
	maxControlFrameSize           = maxControlMessageSize + 4
)

var (
	errControlFrameTooShort  = errors.New("control frame is too short")
	errControlFrameTooLarge  = errors.New("control frame exceeds size limit")
	errControlFrameLength    = errors.New("control frame length is inconsistent")
	errControlInvalidMessage = errors.New("control message is invalid")
)

type controlRequest struct {
	Version   uint16         `json:"version"`
	RequestID uint64         `json:"request_id"`
	Command   controlCommand `json:"command"`
}

type controlCommand struct {
	Op              string  `json:"op"`
	LifetimeSeconds *uint16 `json:"lifetime_seconds,omitempty"`
	STUNServer      *string `json:"stun_server,omitempty"`
	ShareCode       *string `json:"share_code,omitempty"`
	DeviceID        *string `json:"device_id,omitempty"`
	Fingerprint     *string `json:"fingerprint,omitempty"`
}

func decodeControlRequest(frame []byte) (controlRequest, error) {
	var request controlRequest
	payload, err := controlPayload(frame)
	if err != nil {
		return request, err
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return request, fmt.Errorf("decode control request: %w", errControlInvalidMessage)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return request, errControlInvalidMessage
	}
	if err := validateControlRequest(request); err != nil {
		return request, err
	}
	return request, nil
}

func validateControlRequest(request controlRequest) error {
	if request.Version != controlProtocolVersion || request.RequestID == 0 {
		return errControlInvalidMessage
	}
	command := request.Command
	fieldCount := 0
	if command.LifetimeSeconds != nil {
		fieldCount++
	}
	if command.STUNServer != nil {
		fieldCount++
	}
	if command.ShareCode != nil {
		fieldCount++
	}
	if command.DeviceID != nil {
		fieldCount++
	}
	if command.Fingerprint != nil {
		fieldCount++
	}
	switch command.Op {
	case "get_status", "get_identity", "get_network", "get_network_diagnostics", "create_network", "list_peers", "start_tunnel", "stop_tunnel":
		if fieldCount != 0 {
			return errControlInvalidMessage
		}
	case "create_invitation", "create_qr_enrollment_offer":
		expected := 0
		if command.Op == "create_invitation" {
			if command.LifetimeSeconds == nil || *command.LifetimeSeconds < 30 || *command.LifetimeSeconds > 900 {
				return errControlInvalidMessage
			}
			expected++
		}
		if command.STUNServer != nil {
			expected++
		}
		if fieldCount != expected {
			return errControlInvalidMessage
		}
		if command.STUNServer != nil {
			server, err := netip.ParseAddrPort(*command.STUNServer)
			if err != nil || !server.Addr().Is4() || server.Port() == 0 || !isUsableCandidate(server.Addr()) {
				return errControlInvalidMessage
			}
		}
	case "import_pairing_invitation", "join_network":
		if request.Command.ShareCode == nil {
			return errControlInvalidMessage
		}
		if fieldCount != 1 || command.ShareCode == nil || !validPairingShareCode(*command.ShareCode) {
			return errControlInvalidMessage
		}
	case "approve_peer":
		if request.Command.DeviceID == nil || request.Command.Fingerprint == nil {
			return errControlInvalidMessage
		}
		if fieldCount != 2 || command.DeviceID == nil || command.Fingerprint == nil || !validHex(*command.DeviceID, 32) || !validHex(*command.Fingerprint, 32) {
			return errControlInvalidMessage
		}
	case "reject_peer", "connect_peer", "disconnect_peer":
		if fieldCount != 1 || command.DeviceID == nil || !validHex(*command.DeviceID, 32) {
			return errControlInvalidMessage
		}
	default:
		return errControlInvalidMessage
	}
	return nil
}

func validPairingShareCode(value string) bool {
	_, err := decodePairingInvitationShareCode(value)
	return err == nil
}

func allZero(value []byte) bool {
	for _, octet := range value {
		if octet != 0 {
			return false
		}
	}
	return true
}

func isRFC1918(address netip.Addr) bool {
	if !address.Is4() {
		return false
	}
	octets := address.As4()
	return octets[0] == 10 ||
		(octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31) ||
		(octets[0] == 192 && octets[1] == 168)
}

// isRFC1918Prefix requires the complete IPv4 prefix, not only its network
// address, to remain inside one RFC1918 block. This matches the Rust IPAM
// validation and prevents cross-boundary pools from being accepted by Go.
func isRFC1918Prefix(prefix netip.Prefix) bool {
	if !prefix.IsValid() || !prefix.Addr().Is4() || prefix != prefix.Masked() {
		return false
	}
	networkBytes := prefix.Addr().As4()
	network := binary.BigEndian.Uint32(networkBytes[:])
	hostBits := 32 - prefix.Bits()
	var hostMask uint32
	if hostBits == 32 {
		hostMask = ^uint32(0)
	} else if hostBits > 0 {
		hostMask = (uint32(1) << uint(hostBits)) - 1
	}
	var lastBytes [4]byte
	binary.BigEndian.PutUint32(lastBytes[:], network|hostMask)
	return isRFC1918(prefix.Addr()) && isRFC1918(netip.AddrFrom4(lastBytes))
}

func isUsableCandidate(address netip.Addr) bool {
	if !address.Is4() {
		return false
	}
	octets := address.As4()
	if address.IsUnspecified() ||
		octets[0] == 0 ||
		octets[0] == 127 ||
		(octets[0] >= 224 && octets[0] <= 239) ||
		octets[0] >= 240 ||
		(octets[0] == 169 && octets[1] == 254) ||
		(octets[0] == 192 && octets[1] == 0 && (octets[2] == 0 || octets[2] == 2)) ||
		(octets[0] == 192 && octets[1] == 31 && octets[2] == 196) ||
		(octets[0] == 192 && octets[1] == 52 && octets[2] == 193) ||
		(octets[0] == 192 && octets[1] == 88 && octets[2] == 99) ||
		(octets[0] == 192 && octets[1] == 175 && octets[2] == 48) ||
		(octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)) ||
		(octets[0] == 198 && octets[1] == 51 && octets[2] == 100) ||
		(octets[0] == 203 && octets[1] == 0 && octets[2] == 113) ||
		(octets[0] == 255 && octets[1] == 255 && octets[2] == 255 && octets[3] == 255) {
		return false
	}
	// 100.64.0.0/10 is intentionally retained: it is not globally
	// reachable, but peers behind the same carrier NAT may still use it.
	return true
}

func validHex(value string, expectedLength int) bool {
	if (expectedLength >= 0 && len(value) != expectedLength) || len(value) == 0 {
		return false
	}
	if value == strings.Repeat("0", len(value)) || strings.ToLower(value) != value {
		return false
	}
	for _, char := range value {
		if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'f')) {
			return false
		}
	}
	return true
}

func controlPayload(frame []byte) ([]byte, error) {
	if len(frame) < 4 {
		return nil, errControlFrameTooShort
	}
	if len(frame) > maxControlFrameSize {
		return nil, errControlFrameTooLarge
	}
	length := binary.LittleEndian.Uint32(frame[:4])
	if length == 0 || length > maxControlMessageSize {
		if length > maxControlMessageSize {
			return nil, errControlFrameTooLarge
		}
		return nil, errControlFrameLength
	}
	if uint64(length)+4 != uint64(len(frame)) {
		return nil, errControlFrameLength
	}
	return frame[4:], nil
}

func encodeControlResponse(requestID uint64, result any) ([]byte, error) {
	if requestID == 0 {
		return nil, errControlInvalidMessage
	}
	envelope := struct {
		Version   uint16 `json:"version"`
		RequestID uint64 `json:"request_id"`
		Result    any    `json:"result"`
	}{Version: controlProtocolVersion, RequestID: requestID, Result: result}
	payload, err := json.Marshal(envelope)
	if err != nil {
		return nil, errControlInvalidMessage
	}
	if len(payload) == 0 || len(payload) > maxControlMessageSize {
		return nil, errControlFrameTooLarge
	}
	frame := make([]byte, len(payload)+4)
	binary.LittleEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	return frame, nil
}

type controlStatusResponse struct {
	Status string `json:"status"`
	Data   any    `json:"data"`
}

type controlServiceStatus struct {
	State            string `json:"state"`
	Adapter          string `json:"adapter"`
	ConnectedPeers   uint16 `json:"connected_peers"`
	PendingApprovals uint16 `json:"pending_approvals"`
}

func encodeStatusResponse(requestID uint64, status controlServiceStatus) ([]byte, error) {
	result := controlStatusResponse{
		Status: "ok",
		Data: struct {
			Kind   string               `json:"kind"`
			Status controlServiceStatus `json:"status"`
		}{Kind: "status", Status: status},
	}
	return encodeControlResponse(requestID, result)
}

func encodeIdentityResponse(requestID uint64, identity controlIdentityData) ([]byte, error) {
	if !validHex(identity.DeviceID, 32) || !validHex(identity.PublicKey, 64) ||
		!validHex(identity.Fingerprint, 32) {
		return nil, errControlInvalidMessage
	}
	if identity.OverlayIPv4 != nil {
		address, err := netip.ParseAddr(*identity.OverlayIPv4)
		if err != nil || !isRFC1918(address) || !isUsableCandidate(address) {
			return nil, errControlInvalidMessage
		}
	}
	result := controlStatusResponse{
		Status: "ok",
		Data: struct {
			Kind        string  `json:"kind"`
			DeviceID    string  `json:"device_id"`
			PublicKey   string  `json:"public_key"`
			Fingerprint string  `json:"fingerprint"`
			OverlayIPv4 *string `json:"overlay_ipv4"`
		}{
			Kind:        "identity",
			DeviceID:    identity.DeviceID,
			PublicKey:   identity.PublicKey,
			Fingerprint: identity.Fingerprint,
			OverlayIPv4: identity.OverlayIPv4,
		},
	}
	return encodeControlResponse(requestID, result)
}

type controlNetworkData struct {
	NetworkID        string `json:"network_id"`
	OverlayPrefix    string `json:"overlay_prefix"`
	LocalOverlayIPv4 string `json:"local_overlay_ipv4"`
}

func encodeNetworkResponse(requestID uint64, network controlNetworkData) ([]byte, error) {
	if !validHex(network.NetworkID, 32) || len(network.OverlayPrefix) > 18 || len(network.LocalOverlayIPv4) > 18 {
		return nil, errControlInvalidMessage
	}
	prefix, err := netip.ParsePrefix(network.OverlayPrefix)
	if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.Bits() < 8 || prefix.Bits() > 30 ||
		!isRFC1918Prefix(prefix) {
		return nil, errControlInvalidMessage
	}
	localAddress, err := netip.ParseAddr(network.LocalOverlayIPv4)
	if err != nil || !localAddress.Is4() || !prefix.Contains(localAddress) || !isRFC1918(localAddress) || !isUsableCandidate(localAddress) {
		return nil, errControlInvalidMessage
	}
	networkBytes := prefix.Addr().As4()
	localBytes := localAddress.As4()
	networkValue := binary.BigEndian.Uint32(networkBytes[:])
	localValue := binary.BigEndian.Uint32(localBytes[:])
	hostMask := (uint32(1) << uint(32-prefix.Bits())) - 1
	if localValue == networkValue || localValue == networkValue|hostMask {
		return nil, errControlInvalidMessage
	}
	result := controlStatusResponse{
		Status: "ok",
		Data: struct {
			Kind             string `json:"kind"`
			NetworkID        string `json:"network_id"`
			OverlayPrefix    string `json:"overlay_prefix"`
			LocalOverlayIPv4 string `json:"local_overlay_ipv4"`
		}{
			Kind:             "network",
			NetworkID:        network.NetworkID,
			OverlayPrefix:    network.OverlayPrefix,
			LocalOverlayIPv4: network.LocalOverlayIPv4,
		},
	}
	return encodeControlResponse(requestID, result)
}

func encodeNetworkDiagnosticsResponse(requestID uint64, diagnostics controlNetworkDiagnostics) ([]byte, error) {
	if diagnostics.CapturedAtUnix == 0 || len(diagnostics.Adapters) > maxDiagnosticAdapters || len(diagnostics.Routes) > maxDiagnosticRoutes {
		return nil, errControlInvalidMessage
	}
	for _, adapter := range diagnostics.Adapters {
		if adapter.Index == 0 || !validHex(adapter.LUID, 16) || adapter.Name == "" || len(adapter.Name) > 128 || len(adapter.Description) > 128 ||
			!validDiagnosticInterfaceType(adapter.Type) || !validDiagnosticInterfaceStatus(adapter.OperStatus) || len(adapter.IPv4) > maxDiagnosticIPs {
			return nil, errControlInvalidMessage
		}
		for _, value := range adapter.IPv4 {
			prefix, err := netip.ParsePrefix(value)
			if err != nil || !prefix.Addr().Is4() || prefix.Bits() > 32 {
				return nil, errControlInvalidMessage
			}
		}
	}
	for _, route := range diagnostics.Routes {
		prefix, prefixErr := netip.ParsePrefix(route.Prefix)
		nextHop, nextHopErr := netip.ParseAddr(route.NextHop)
		if prefixErr != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || !validHex(route.InterfaceLUID, 16) ||
			nextHopErr != nil || !nextHop.Is4() || route.InterfaceIndex == 0 {
			return nil, errControlInvalidMessage
		}
	}
	if diagnostics.RecommendedOverlayPrefix != nil {
		prefix, err := netip.ParsePrefix(*diagnostics.RecommendedOverlayPrefix)
		if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.Bits() != 24 || !isRFC1918Prefix(prefix) {
			return nil, errControlInvalidMessage
		}
	}
	if (diagnostics.CurrentOverlayPrefix == nil) != (diagnostics.CurrentOverlayConflicts == nil) {
		return nil, errControlInvalidMessage
	}
	if diagnostics.CurrentOverlayPrefix != nil {
		prefix, err := netip.ParsePrefix(*diagnostics.CurrentOverlayPrefix)
		if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.Bits() < 8 || prefix.Bits() > 30 || !isRFC1918Prefix(prefix) {
			return nil, errControlInvalidMessage
		}
	}
	result := controlStatusResponse{
		Status: "ok",
		Data: struct {
			Kind                     string                     `json:"kind"`
			CapturedAtUnix           uint64                     `json:"captured_at_unix"`
			Adapters                 []controlAdapterDiagnostic `json:"adapters"`
			Routes                   []controlRouteDiagnostic   `json:"routes"`
			RecommendedOverlayPrefix *string                    `json:"recommended_overlay_prefix"`
			CurrentOverlayPrefix     *string                    `json:"current_overlay_prefix"`
			CurrentOverlayConflicts  *bool                      `json:"current_overlay_conflicts"`
		}{
			Kind:                     "network_diagnostics",
			CapturedAtUnix:           diagnostics.CapturedAtUnix,
			Adapters:                 diagnostics.Adapters,
			Routes:                   diagnostics.Routes,
			RecommendedOverlayPrefix: diagnostics.RecommendedOverlayPrefix,
			CurrentOverlayPrefix:     diagnostics.CurrentOverlayPrefix,
			CurrentOverlayConflicts:  diagnostics.CurrentOverlayConflicts,
		},
	}
	return encodeControlResponse(requestID, result)
}

func validDiagnosticInterfaceType(value string) bool {
	switch value {
	case "ethernet", "wifi", "ppp", "loopback", "tunnel", "other":
		return true
	default:
		return false
	}
}

func validDiagnosticInterfaceStatus(value string) bool {
	switch value {
	case "up", "down", "testing", "unknown", "dormant", "not_present", "lower_layer_down":
		return true
	default:
		return false
	}
}

func encodePairingInvitationResponse(requestID uint64, shareCode string, expiresAt uint64) ([]byte, error) {
	invitation, err := decodePairingInvitationShareCode(shareCode)
	if err != nil || invitation.ExpiresAt != expiresAt {
		return nil, errControlInvalidMessage
	}
	result := controlStatusResponse{
		Status: "ok",
		Data: struct {
			Kind          string `json:"kind"`
			ShareCode     string `json:"share_code"`
			ExpiresAtUnix uint64 `json:"expires_at_unix"`
		}{
			Kind:          "pairing_invitation",
			ShareCode:     shareCode,
			ExpiresAtUnix: expiresAt,
		},
	}
	return encodeControlResponse(requestID, result)
}

func encodeQREnrollmentOfferResponse(requestID uint64, shareCode string, expiresAt uint64) ([]byte, error) {
	offer, err := parseQREnrollmentShareCode(shareCode)
	if err != nil || offer.ExpiresAt != expiresAt {
		return nil, errControlInvalidMessage
	}
	result := controlStatusResponse{
		Status: "ok",
		Data: struct {
			Kind          string `json:"kind"`
			ShareCode     string `json:"share_code"`
			ExpiresAtUnix uint64 `json:"expires_at_unix"`
		}{
			Kind:          "qr_enrollment_offer",
			ShareCode:     shareCode,
			ExpiresAtUnix: expiresAt,
		},
	}
	return encodeControlResponse(requestID, result)
}

func encodePeersResponse(requestID uint64, peers []controlPeerSummary) ([]byte, error) {
	if len(peers) > maxStoredPeers {
		return nil, errControlInvalidMessage
	}
	for _, peer := range peers {
		address, err := netip.ParseAddr(peer.OverlayIPv4)
		if !validHex(peer.DeviceID, 32) || !validHex(peer.Fingerprint, 32) || err != nil ||
			!isRFC1918(address) || !isUsableCandidate(address) ||
			(peer.State != peerStatePending && peer.State != peerStateOffline && peer.State != peerStateConnected && peer.State != peerStateRevoked) {
			return nil, errControlInvalidMessage
		}
	}
	result := controlStatusResponse{
		Status: "ok",
		Data: struct {
			Kind  string               `json:"kind"`
			Peers []controlPeerSummary `json:"peers"`
		}{Kind: "peers", Peers: peers},
	}
	return encodeControlResponse(requestID, result)
}

func encodeControlErrorResponse(requestID uint64, code string, retryable bool, message string) ([]byte, error) {
	result := struct {
		Status    string `json:"status"`
		Code      string `json:"code"`
		Retryable bool   `json:"retryable"`
		Message   string `json:"message"`
	}{Status: "error", Code: code, Retryable: retryable, Message: message}
	return encodeControlResponse(requestID, result)
}

func encodeOperationAcceptedResponse(requestID uint64) ([]byte, error) {
	result := controlStatusResponse{
		Status: "ok",
		Data: struct {
			Kind        string `json:"kind"`
			OperationID uint64 `json:"operation_id"`
		}{Kind: "operation_accepted", OperationID: requestID},
	}
	return encodeControlResponse(requestID, result)
}

type controlRequestHandler interface {
	HandleControlRequest(controlRequest) ([]byte, error)
}

type networkProvider interface {
	Get() (controlNetworkData, bool)
	Create() (controlNetworkData, error)
}

type networkJoinProvider interface {
	Join(pairingInvitation) (controlNetworkData, error)
	RemoveIfMatches([16]byte) error
}

var (
	errNetworkAlreadyExists      = errors.New("LocalNet network already exists")
	errOverlayPrefixConflict     = errors.New("invitation overlay prefix overlaps a local route")
	errNoOverlayAddressAvailable = errors.New("invitation overlay prefix has no free address for this device")
)

type serviceControlHandler struct {
	status        controlServiceStatus
	identity      *controlIdentityData
	localIdentity *localIdentity
	network       networkProvider
	peers         *peerManager
	tunnel        *tunnelSession
	recovery      networkRecoveryGate
}

func (handler serviceControlHandler) HandleControlRequest(request controlRequest) ([]byte, error) {
	switch request.Command.Op {
	case "get_status":
		status := handler.status
		if handler.tunnel != nil {
			tunnelState, _, _ := handler.tunnel.Status()
			switch tunnelState {
			case "running":
				status.Adapter = "up"
			case "stopped":
				status.Adapter = "not_created"
			case "unavailable":
				status.Adapter = "not_created"
			case "failed":
				status.Adapter = "error"
			}
		}
		if handler.peers != nil {
			if request.Command.Op == "connect_peer" {
				if response, err := handler.refreshPeerEnrollment(request.RequestID); response != nil || err != nil {
					return response, err
				}
			}
			status.ConnectedPeers = handler.peers.ConnectedCount()
			status.PendingApprovals = handler.peers.PendingCount()
		}
		if blockErr := handler.recovery.startBlockReason(); blockErr != nil {
			status.State = "error"
			status.Adapter = "error"
		}
		return encodeStatusResponse(request.RequestID, status)
	case "start_tunnel":
		if blockErr := handler.recovery.startBlockReason(); blockErr != nil {
			return encodeControlErrorResponse(request.RequestID, "recovery_required", false, blockErr.Error())
		}
		if handler.tunnel == nil || handler.localIdentity == nil {
			return encodeControlErrorResponse(request.RequestID, "not_ready", false, "tunnel session is not available")
		}
		if err := handler.tunnel.Start(handler.localIdentity); err != nil {
			if errors.Is(err, errTunnelBackendMissing) {
				return encodeControlErrorResponse(request.RequestID, "not_ready", false, "Windows tunnel backend is not enabled; no adapter or system network settings were changed")
			}
			if errors.Is(err, errWintunRuntimeUnavailable) {
				return encodeControlErrorResponse(request.RequestID, "not_ready", false, "the signed Wintun runtime (wintun.dll) is missing beside the LocalNet service executable; stage the verified runtime before starting the tunnel")
			}
			if errors.Is(err, errTunnelNoEndpoint) {
				return encodeControlErrorResponse(request.RequestID, "network_unreachable", true, "no approved peer has a usable endpoint candidate")
			}
			return encodeControlErrorResponse(request.RequestID, "internal", false, "LocalNet tunnel could not be started: "+err.Error())
		}
		return encodeOperationAcceptedResponse(request.RequestID)
	case "stop_tunnel":
		if handler.tunnel == nil {
			return encodeControlErrorResponse(request.RequestID, "not_ready", false, "tunnel session is not available")
		}
		if err := handler.tunnel.Stop(); err != nil {
			return encodeControlErrorResponse(request.RequestID, "internal", false, "LocalNet tunnel could not be stopped: "+err.Error())
		}
		return encodeOperationAcceptedResponse(request.RequestID)
	case "get_identity":
		if handler.identity == nil {
			return encodeControlErrorResponse(request.RequestID, "not_ready", false, "local identity is not available")
		}
		return encodeIdentityResponse(request.RequestID, *handler.identity)
	case "get_network":
		if handler.network == nil {
			return encodeControlErrorResponse(request.RequestID, "not_ready", false, "network manager is not available")
		}
		network, ok := handler.network.Get()
		if !ok {
			return encodeControlErrorResponse(request.RequestID, "not_found", false, "no LocalNet network has been created")
		}
		return encodeNetworkResponse(request.RequestID, network)
	case "get_network_diagnostics":
		diagnostics, err := queryWindowsNetworkDiagnostics(handler.network)
		if err != nil {
			return encodeControlErrorResponse(request.RequestID, "internal", true, "read-only Windows network diagnostics could not be collected")
		}
		return encodeNetworkDiagnosticsResponse(request.RequestID, diagnostics)
	case "create_network":
		if handler.network == nil {
			return encodeControlErrorResponse(request.RequestID, "not_ready", false, "network manager is not available")
		}
		network, err := handler.network.Create()
		if errors.Is(err, errNetworkAlreadyExists) {
			return encodeControlErrorResponse(request.RequestID, "conflict", false, "a LocalNet network already exists")
		}
		if errors.Is(err, errNoOverlayPrefixAvailable) {
			return encodeControlErrorResponse(request.RequestID, "conflict", false, "no non-overlapping RFC1918 overlay prefix is available")
		}
		if err != nil {
			return encodeControlErrorResponse(request.RequestID, "internal", false, "could not create LocalNet network")
		}
		return encodeNetworkResponse(request.RequestID, network)
	case "join_network":
		if request.Command.ShareCode == nil {
			return encodeControlErrorResponse(request.RequestID, "invalid_request", false, "pairing invitation is required")
		}
		if handler.identity == nil || handler.network == nil || handler.peers == nil {
			return encodeControlErrorResponse(request.RequestID, "not_ready", false, "network join is not available")
		}
		if _, exists := handler.network.Get(); exists {
			return encodeControlErrorResponse(request.RequestID, "conflict", false, "this device already belongs to a LocalNet network")
		}
		joiner, ok := handler.network.(networkJoinProvider)
		if !ok {
			return encodeControlErrorResponse(request.RequestID, "not_ready", false, "network join provider is not available")
		}
		invitation, err := decodePairingInvitationShareCode(*request.Command.ShareCode)
		if err != nil {
			return encodeControlErrorResponse(request.RequestID, "invalid_request", false, "pairing invitation is malformed or unsupported")
		}
		now := uint64(time.Now().Unix())
		if invitation.ExpiresAt <= now {
			return encodeControlErrorResponse(request.RequestID, "expired", false, "pairing invitation has expired")
		}
		if invitation.ExpiresAt-now > maxInvitationLifetime {
			return encodeControlErrorResponse(request.RequestID, "invalid_request", false, "pairing invitation expiry exceeds the allowed lifetime")
		}
		if hex.EncodeToString(invitation.DeviceID[:]) == handler.identity.DeviceID {
			return encodeControlErrorResponse(request.RequestID, "invalid_request", false, "a device cannot join its own invitation")
		}
		network, err := joiner.Join(invitation)
		if err != nil {
			if errors.Is(err, errNetworkAlreadyExists) {
				return encodeControlErrorResponse(request.RequestID, "conflict", false, "this device already belongs to a LocalNet network")
			}
			if errors.Is(err, errOverlayPrefixConflict) || errors.Is(err, errNoOverlayAddressAvailable) {
				return encodeControlErrorResponse(request.RequestID, "conflict", false, "invitation overlay prefix conflicts with a local route or has no free address")
			}
			return encodeControlErrorResponse(request.RequestID, "internal", false, "could not join the LocalNet network")
		}
		if _, err := handler.peers.Import(*request.Command.ShareCode, network, handler.identity, now); err != nil {
			if rollbackErr := joiner.RemoveIfMatches(invitation.NetworkID); rollbackErr != nil {
				return encodeControlErrorResponse(request.RequestID, "internal", false, "peer import failed and joined network rollback also failed")
			}
			return peerControlErrorResponse(request.RequestID, err)
		}
		return encodePeersResponse(request.RequestID, handler.peers.List())
	case "create_invitation":
		if request.Command.LifetimeSeconds == nil {
			return encodeControlErrorResponse(request.RequestID, "invalid_request", false, "invitation lifetime is required")
		}
		if handler.identity == nil {
			return encodeControlErrorResponse(request.RequestID, "not_ready", false, "local identity is not available")
		}
		if handler.network == nil {
			return encodeControlErrorResponse(request.RequestID, "not_ready", false, "network manager is not available")
		}
		network, ok := handler.network.Get()
		if !ok {
			return encodeControlErrorResponse(request.RequestID, "not_found", false, "create a LocalNet network before inviting a peer")
		}
		var candidates []pairingInvitationCandidate
		if handler.tunnel != nil {
			var candidateErr error
			candidates, candidateErr = handler.invitationCandidates(request.Command.STUNServer)
			if candidateErr != nil {
				return candidateErrorResponse(request.RequestID, candidateErr)
			}
		} else if request.Command.STUNServer != nil {
			return encodeControlErrorResponse(request.RequestID, "not_ready", true, "start the tunnel before requesting STUN endpoint discovery")
		}
		shareCode, expiresAt, err := createPairingInvitation(
			handler.identity,
			network,
			*request.Command.LifetimeSeconds,
			uint64(time.Now().Unix()),
			candidates...,
		)
		if err != nil {
			return encodeControlErrorResponse(request.RequestID, "internal", false, "could not create pairing invitation")
		}
		return encodePairingInvitationResponse(request.RequestID, shareCode, expiresAt)
	case "create_qr_enrollment_offer":
		if handler.identity == nil || handler.network == nil || handler.peers == nil || handler.tunnel == nil {
			return encodeControlErrorResponse(request.RequestID, "not_ready", false, "QR enrollment is not available")
		}
		network, ok := handler.network.Get()
		if !ok {
			return encodeControlErrorResponse(request.RequestID, "not_found", false, "create a LocalNet network before inviting a device")
		}
		state, _, _ := handler.tunnel.Status()
		if state != "running" {
			return encodeControlErrorResponse(request.RequestID, "not_ready", true, "start the LocalNet tunnel before creating a QR enrollment offer")
		}
		candidates, err := handler.invitationCandidates(request.Command.STUNServer)
		if err != nil {
			return candidateErrorResponse(request.RequestID, err)
		}
		if len(candidates) == 0 {
			return encodeControlErrorResponse(request.RequestID, "network_unreachable", true, "the active WireGuard UDP endpoint is unavailable")
		}
		shareCode, expiresAt, err := handler.peers.CreateQREnrollmentOffer(network, handler.identity, candidates, uint64(time.Now().Unix()))
		if err != nil {
			return encodeControlErrorResponse(request.RequestID, "internal", false, "could not persist the one-time QR enrollment offer")
		}
		return encodeQREnrollmentOfferResponse(request.RequestID, shareCode, expiresAt)
	case "import_pairing_invitation":
		if request.Command.ShareCode == nil {
			return encodeControlErrorResponse(request.RequestID, "invalid_request", false, "pairing invitation is required")
		}
		if handler.identity == nil || handler.network == nil || handler.peers == nil {
			return encodeControlErrorResponse(request.RequestID, "not_ready", false, "peer management is not available")
		}
		network, ok := handler.network.Get()
		if !ok {
			return encodeControlErrorResponse(request.RequestID, "not_found", false, "create or join a LocalNet network before importing a peer")
		}
		_, err := handler.peers.Import(
			*request.Command.ShareCode,
			network,
			handler.identity,
			uint64(time.Now().Unix()),
		)
		if err != nil {
			return peerControlErrorResponse(request.RequestID, err)
		}
		return encodePeersResponse(request.RequestID, handler.peers.List())
	case "list_peers":
		if handler.peers == nil {
			return encodeControlErrorResponse(request.RequestID, "not_ready", false, "peer manager is not available")
		}
		if response, err := handler.refreshPeerEnrollment(request.RequestID); response != nil || err != nil {
			return response, err
		}
		return encodePeersResponse(request.RequestID, handler.peers.List())
	case "approve_peer":
		if request.Command.DeviceID == nil || request.Command.Fingerprint == nil {
			return encodeControlErrorResponse(request.RequestID, "invalid_request", false, "device ID and fingerprint are required")
		}
		if handler.peers == nil {
			return encodeControlErrorResponse(request.RequestID, "not_ready", false, "peer manager is not available")
		}
		if err := handler.peers.Approve(*request.Command.DeviceID, *request.Command.Fingerprint, uint64(time.Now().Unix())); err != nil {
			return peerControlErrorResponse(request.RequestID, err)
		}
		if err := handler.syncTunnelPeers(); err != nil {
			return encodeControlErrorResponse(request.RequestID, "internal", true, "peer approval was saved but tunnel configuration could not be refreshed")
		}
		return encodePeersResponse(request.RequestID, handler.peers.List())
	case "reject_peer":
		if request.Command.DeviceID == nil {
			return encodeControlErrorResponse(request.RequestID, "invalid_request", false, "device ID is required")
		}
		if handler.peers == nil {
			return encodeControlErrorResponse(request.RequestID, "not_ready", false, "peer manager is not available")
		}
		if err := handler.peers.Reject(*request.Command.DeviceID); err != nil {
			return peerControlErrorResponse(request.RequestID, err)
		}
		if err := handler.syncTunnelPeers(); err != nil {
			return encodeControlErrorResponse(request.RequestID, "internal", true, "peer revocation was saved but tunnel configuration could not be refreshed")
		}
		return encodePeersResponse(request.RequestID, handler.peers.List())
	case "connect_peer", "disconnect_peer":
		if request.Command.DeviceID == nil {
			return encodeControlErrorResponse(request.RequestID, "invalid_request", false, "device ID is required")
		}
		if handler.peers == nil {
			return encodeControlErrorResponse(request.RequestID, "not_ready", false, "peer manager is not available")
		}
		if request.Command.Op == "connect_peer" {
			if response, err := handler.refreshPeerEnrollment(request.RequestID); response != nil || err != nil {
				return response, err
			}
		}
		peer, ok := handler.peers.Find(*request.Command.DeviceID)
		if !ok {
			return encodeControlErrorResponse(request.RequestID, "not_found", false, "peer was not found")
		}
		if peer.State == peerStatePending {
			return encodeControlErrorResponse(request.RequestID, "conflict", false, "peer requires explicit fingerprint approval first")
		}
		if peer.State == peerStateRevoked {
			return encodeControlErrorResponse(request.RequestID, "conflict", false, "peer has been revoked")
		}
		if handler.tunnel == nil {
			return encodeControlErrorResponse(request.RequestID, "not_ready", true, "Windows tunnel session is not available")
		}
		var tunnelErr error
		if request.Command.Op == "connect_peer" {
			tunnelErr = handler.tunnel.ConnectPeer(*request.Command.DeviceID)
		} else {
			tunnelErr = handler.tunnel.DisconnectPeer(*request.Command.DeviceID)
		}
		if tunnelErr != nil {
			switch {
			case errors.Is(tunnelErr, errTunnelPeerPunchFailed):
				return encodeControlErrorResponse(request.RequestID, "internal", true, "peer configuration was applied, but its handshake trigger failed and will be retried")
			case errors.Is(tunnelErr, errTunnelNotRunning), errors.Is(tunnelErr, errTunnelPeerPunchMissing):
				return encodeControlErrorResponse(request.RequestID, "not_ready", true, tunnelErr.Error())
			case errors.Is(tunnelErr, errTunnelPeerNotApproved):
				return encodeControlErrorResponse(request.RequestID, "conflict", false, tunnelErr.Error())
			case errors.Is(tunnelErr, errTunnelNoEndpoint):
				return encodeControlErrorResponse(request.RequestID, "not_ready", false, "peer has no usable endpoint candidates; exchange a fresh pairing invitation")
			default:
				return encodeControlErrorResponse(request.RequestID, "internal", true, "could not update the live WireGuard peer configuration")
			}
		}
		return encodePeersResponse(request.RequestID, handler.peers.List())
	default:
		return encodeControlErrorResponse(request.RequestID, "not_ready", false, "operation is not available in this build")
	}
}

func candidateErrorResponse(id uint64, err error) ([]byte, error) {
	switch {
	case errors.Is(err, errSTUNBindNotOpen), errors.Is(err, errSTUNBindClosed), errors.Is(err, errTunnelNotRunning):
		return encodeControlErrorResponse(id, "not_ready", true, "start the tunnel before requesting STUN endpoint discovery")
	case errors.Is(err, context.DeadlineExceeded):
		return encodeControlErrorResponse(id, "network_unreachable", true, "STUN: за 3 секунды не получен ответ на запрос")
	case errors.Is(err, errSTUNServerRejected):
		return encodeControlErrorResponse(id, "network_unreachable", false, "STUN: сервер отклонил запрос")
	case errors.Is(err, errSTUNResponseInvalid):
		return encodeControlErrorResponse(id, "network_unreachable", false, "STUN: ответ не содержит корректного адреса IPv4 и порта")
	default:
		return encodeControlErrorResponse(id, "internal", true, "could not discover the running tunnel endpoint candidates")
	}
}

func (handler serviceControlHandler) invitationCandidates(server *string) ([]pairingInvitationCandidate, error) {
	if server == nil {
		return handler.tunnel.PairingCandidates()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return handler.tunnel.PairingCandidatesWithSTUN(ctx, *server)
}

func (handler serviceControlHandler) refreshPeerEnrollment(requestID uint64) ([]byte, error) {
	if handler.peers == nil {
		return nil, nil
	}
	if handler.tunnel != nil {
		state, _, _ := handler.tunnel.Status()
		if state == "running" {
			if _, err := handler.tunnel.Reconcile(time.Now()); err != nil {
				return encodeControlErrorResponse(requestID, "internal", true, "authenticated peer handshake state could not be synchronized")
			}
			return nil, nil
		}
	}
	if _, err := handler.peers.ReconcileAuthenticatedHandshakes(time.Now()); err != nil {
		return encodeControlErrorResponse(requestID, "internal", false, "authenticated peer handshake state could not be verified")
	}
	return nil, nil
}

func (handler serviceControlHandler) syncTunnelPeers() error {
	if handler.tunnel == nil {
		return nil
	}
	state, _, _ := handler.tunnel.Status()
	if state != "running" {
		return nil
	}
	if err := handler.tunnel.SyncPeers(); err != nil {
		return err
	}
	// Approval has already been persisted and the peer configuration has been
	// applied. A small overlay packet triggers the initial authenticated
	// WireGuard handshake on both devices; probe failures are retried by the
	// tunnel reconcile loop and do not roll back owner approval.
	return handler.tunnel.InitiatePeerHandshakes()
}

func peerControlErrorResponse(requestID uint64, err error) ([]byte, error) {
	switch {
	case errors.Is(err, errPeerNotFound):
		return encodeControlErrorResponse(requestID, "not_found", false, "peer was not found")
	case errors.Is(err, errPeerExpired):
		return encodeControlErrorResponse(requestID, "expired", false, "pairing invitation has expired")
	case errors.Is(err, errPeerFingerprint):
		return encodeControlErrorResponse(requestID, "unauthorized", false, "confirmed fingerprint does not match the peer key")
	case errors.Is(err, errPeerInvitationReplay), errors.Is(err, errPeerAlreadyExists), errors.Is(err, errPeerAddressConflict),
		errors.Is(err, errPeerNetworkMismatch), errors.Is(err, errPeerPrefixMismatch), errors.Is(err, errPeerNotPending), errors.Is(err, errPeerStoreFull):
		return encodeControlErrorResponse(requestID, "conflict", false, "peer invitation conflicts with existing LocalNet state")
	case errors.Is(err, errPeerSelf), errors.Is(err, errPeerExpiryTooFar):
		return encodeControlErrorResponse(requestID, "invalid_request", false, "pairing invitation is not valid for this device")
	case errors.Is(err, errPeerInvalidInvitation):
		return encodeControlErrorResponse(requestID, "invalid_request", false, "pairing invitation is malformed or unsupported")
	default:
		return encodeControlErrorResponse(requestID, "internal", false, "peer operation could not be completed")
	}
}

type controlIdentityData struct {
	DeviceID    string  `json:"device_id"`
	PublicKey   string  `json:"public_key"`
	Fingerprint string  `json:"fingerprint"`
	OverlayIPv4 *string `json:"overlay_ipv4"`
}

func serveControlConnection(connection net.Conn, handler controlRequestHandler) error {
	defer connection.Close()
	var header [4]byte
	if _, err := io.ReadFull(connection, header[:]); err != nil {
		return err
	}
	length := binary.LittleEndian.Uint32(header[:])
	if length == 0 {
		return errControlFrameLength
	}
	if length > maxControlMessageSize {
		return errControlFrameTooLarge
	}
	frame := make([]byte, int(length)+4)
	copy(frame[:4], header[:])
	if _, err := io.ReadFull(connection, frame[4:]); err != nil {
		return err
	}
	request, err := decodeControlRequest(frame)
	if err != nil {
		return err
	}
	response, err := handler.HandleControlRequest(request)
	if err != nil {
		return err
	}
	for len(response) > 0 {
		written, writeErr := connection.Write(response)
		if writeErr != nil {
			return writeErr
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		response = response[written:]
	}
	return nil
}

// serveControlStream handles framed control messages over inherited stdin/stdout
// pipes. The parent UI owns the child process, so this path needs no named pipe,
// service registration or system-wide IPC endpoint.
func serveControlStream(reader io.Reader, writer io.Writer, handler controlRequestHandler) error {
	for {
		var header [4]byte
		read, err := io.ReadFull(reader, header[:])
		if err == io.EOF && read == 0 {
			return nil
		}
		if err != nil {
			return err
		}
		length := binary.LittleEndian.Uint32(header[:])
		if length == 0 {
			return errControlFrameLength
		}
		if length > maxControlMessageSize {
			return errControlFrameTooLarge
		}
		frame := make([]byte, int(length)+4)
		copy(frame[:4], header[:])
		if _, err := io.ReadFull(reader, frame[4:]); err != nil {
			return err
		}
		request, err := decodeControlRequest(frame)
		if err != nil {
			return err
		}
		response, err := handler.HandleControlRequest(request)
		if err != nil {
			return err
		}
		for len(response) > 0 {
			written, writeErr := writer.Write(response)
			if writeErr != nil {
				return writeErr
			}
			if written == 0 {
				return io.ErrShortWrite
			}
			response = response[written:]
		}
	}
}
