package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

var errWireGuardHandshakeState = errors.New("WireGuard returned invalid handshake state")

type authenticatedHandshakeSource interface {
	LatestAuthenticatedHandshake(publicKey string) (time.Time, bool, error)
}

type authenticatedPeerEndpointSource interface {
	LatestAuthenticatedPeerEndpoint(publicKey string) (netip.AddrPort, time.Time, bool, error)
}

type authenticatedPeerRemover interface {
	RemovePeer(publicKey string) error
}

type wireGuardHandshakeSource struct {
	device *device.Device
}

// newWireGuardDevice binds the reviewed WireGuard engine to a caller-owned TUN.
// The caller must create the TUN only after an explicit connect operation.
// The default Windows bind keeps outer UDP sockets in this service process.
func newWireGuardDevice(tunDevice tun.Device) *device.Device {
	return device.NewDevice(
		tunDevice,
		conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelError, "LocalNet.WireGuard"),
	)
}

func newWireGuardDeviceWithSharedBind(tunDevice tun.Device) (*device.Device, *sharedUDPBind) {
	bind := newSharedUDPBind(conn.NewDefaultBind())
	engine := device.NewDevice(tunDevice, bind, device.NewLogger(device.LogLevelError, "LocalNet.WireGuard"))
	return engine, bind
}

func newWireGuardHandshakeSource(tunnel *device.Device) authenticatedHandshakeSource {
	return wireGuardHandshakeSource{device: tunnel}
}

// wireGuardListenPortFromUAPI returns the actual UDP port opened by the
// WireGuard bind. A configured listen_port=0 is only a request for an
// ephemeral port; callers must read the value after Device.Up succeeds.
func wireGuardListenPortFromUAPI(state string) (uint16, error) {
	scanner := bufio.NewScanner(strings.NewReader(state))
	var port uint64
	found := false
	for scanner.Scan() {
		field, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok || field != "listen_port" {
			continue
		}
		if found {
			return 0, errWireGuardHandshakeState
		}
		parsed, err := strconv.ParseUint(value, 10, 16)
		if err != nil || parsed == 0 {
			return 0, errWireGuardHandshakeState
		}
		port = parsed
		found = true
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	if !found {
		return 0, errWireGuardHandshakeState
	}
	return uint16(port), nil
}

func wireGuardListenPort(tunnel *device.Device) (uint16, error) {
	if tunnel == nil {
		return 0, errWireGuardHandshakeState
	}
	state, err := tunnel.IpcGet()
	if err != nil {
		return 0, err
	}
	return wireGuardListenPortFromUAPI(state)
}

// RemovePeer removes the exact public key from the live WireGuard device.
// The peer manager persists revocation before invoking this operation, so a
// removal error never restores authorization in LocalNet's control plane.
func (source wireGuardHandshakeSource) RemovePeer(publicKey string) error {
	if source.device == nil || len(publicKey) != 64 {
		return errWireGuardHandshakeState
	}
	key, err := hex.DecodeString(publicKey)
	if err != nil || hex.EncodeToString(key) != publicKey {
		return errWireGuardHandshakeState
	}
	return source.device.IpcSet("public_key=" + publicKey + "\nremove=true\n")
}

// LatestAuthenticatedHandshake reads the pinned WireGuard engine's UAPI
// handshake timestamp for one exact peer key. The timestamp is emitted only
// after the engine has authenticated that peer's NoiseIK handshake.
func (source wireGuardHandshakeSource) LatestAuthenticatedHandshake(publicKey string) (time.Time, bool, error) {
	if source.device == nil || len(publicKey) != 64 {
		return time.Time{}, false, errWireGuardHandshakeState
	}
	key, err := hex.DecodeString(publicKey)
	if err != nil || hex.EncodeToString(key) != publicKey {
		return time.Time{}, false, errWireGuardHandshakeState
	}
	state, err := source.device.IpcGet()
	if err != nil {
		return time.Time{}, false, err
	}

	expectedKey := publicKey
	currentKey := ""
	var seconds, nanoseconds int64
	var latest time.Time
	flush := func() error {
		if currentKey != expectedKey || seconds == 0 {
			return nil
		}
		if seconds < 0 || nanoseconds < 0 || nanoseconds >= int64(time.Second) {
			return errWireGuardHandshakeState
		}
		latest = time.Unix(seconds, nanoseconds)
		return nil
	}

	scanner := bufio.NewScanner(strings.NewReader(state))
	for scanner.Scan() {
		field, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		switch field {
		case "public_key":
			if err := flush(); err != nil {
				return time.Time{}, false, err
			}
			currentKey = value
			seconds = 0
			nanoseconds = 0
		case "last_handshake_time_sec":
			if currentKey == expectedKey {
				seconds, err = strconv.ParseInt(value, 10, 64)
				if err != nil {
					return time.Time{}, false, errWireGuardHandshakeState
				}
			}
		case "last_handshake_time_nsec":
			if currentKey == expectedKey {
				nanoseconds, err = strconv.ParseInt(value, 10, 64)
				if err != nil {
					return time.Time{}, false, errWireGuardHandshakeState
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return time.Time{}, false, err
	}
	if err := flush(); err != nil {
		return time.Time{}, false, err
	}
	if latest.IsZero() {
		return time.Time{}, false, nil
	}
	return latest, true, nil
}

// LatestAuthenticatedPeerEndpoint reads the endpoint and handshake timestamp
// from one exact peer stanza in WireGuard's authenticated UAPI state.
func (source wireGuardHandshakeSource) LatestAuthenticatedPeerEndpoint(publicKey string) (netip.AddrPort, time.Time, bool, error) {
	if source.device == nil || !validHex(publicKey, 64) {
		return netip.AddrPort{}, time.Time{}, false, errWireGuardHandshakeState
	}
	state, err := source.device.IpcGet()
	if err != nil {
		return netip.AddrPort{}, time.Time{}, false, err
	}
	return latestAuthenticatedPeerEndpointFromUAPI(state, publicKey)
}

func latestAuthenticatedPeerEndpointFromUAPI(state, publicKey string) (netip.AddrPort, time.Time, bool, error) {
	if !validHex(publicKey, 64) {
		return netip.AddrPort{}, time.Time{}, false, errWireGuardHandshakeState
	}
	scanner := bufio.NewScanner(strings.NewReader(state))
	scanner.Buffer(make([]byte, 1024), 64*1024)
	var targetStanzaSeen, inTarget bool
	var endpointSeen, secondsSeen, nanosSeen bool
	var endpointText string
	var seconds, nanos int64
	var endpoint netip.AddrPort
	var handshake time.Time
	flush := func() error {
		if !inTarget {
			return nil
		}
		if targetStanzaSeen || !secondsSeen || !nanosSeen || seconds < 0 || nanos < 0 || nanos >= int64(time.Second) {
			return errWireGuardHandshakeState
		}
		targetStanzaSeen = true
		// wireguard-go omits endpoint until a listen-only QR peer sends traffic.
		// A nonzero handshake still requires a valid endpoint below.
		if seconds == 0 && nanos == 0 {
			return nil
		}
		parsed, err := netip.ParseAddrPort(endpointText)
		// The relay endpoint is virtual. Do not retain it as a direct path.
		if err == nil && parsed == relayPeerAddr {
			return nil
		}
		if err != nil || !parsed.Addr().Is4() || parsed.Port() == 0 || !isUsableCandidate(parsed.Addr()) {
			return errWireGuardHandshakeState
		}
		endpoint = parsed
		handshake = time.Unix(seconds, nanos)
		return nil
	}
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		field, value, ok := strings.Cut(line, "=")
		if !ok || field == "" {
			return netip.AddrPort{}, time.Time{}, false, errWireGuardHandshakeState
		}
		if field == "public_key" {
			if err := flush(); err != nil {
				return netip.AddrPort{}, time.Time{}, false, err
			}
			inTarget = value == publicKey
			if inTarget {
				endpointSeen, secondsSeen, nanosSeen = false, false, false
				endpointText, seconds, nanos = "", 0, 0
			}
			continue
		}
		if !inTarget {
			continue
		}
		switch field {
		case "endpoint":
			if endpointSeen {
				return netip.AddrPort{}, time.Time{}, false, errWireGuardHandshakeState
			}
			endpointSeen, endpointText = true, value
		case "last_handshake_time_sec":
			if secondsSeen {
				return netip.AddrPort{}, time.Time{}, false, errWireGuardHandshakeState
			}
			secondsSeen = true
			parsed, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				return netip.AddrPort{}, time.Time{}, false, errWireGuardHandshakeState
			}
			seconds = parsed
		case "last_handshake_time_nsec":
			if nanosSeen {
				return netip.AddrPort{}, time.Time{}, false, errWireGuardHandshakeState
			}
			nanosSeen = true
			parsed, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				return netip.AddrPort{}, time.Time{}, false, errWireGuardHandshakeState
			}
			nanos = parsed
		}
	}
	if err := scanner.Err(); err != nil {
		return netip.AddrPort{}, time.Time{}, false, err
	}
	if err := flush(); err != nil {
		return netip.AddrPort{}, time.Time{}, false, err
	}
	if !targetStanzaSeen || handshake.IsZero() {
		return netip.AddrPort{}, time.Time{}, false, nil
	}
	return endpoint, handshake, true, nil
}
