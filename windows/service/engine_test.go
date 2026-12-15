//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

type handshakeOnlySource struct {
	authenticatedHandshakeSource
	authenticatedPeerRemover
}
type fixedListenPortBind struct {
	conn.Bind
	actualPort uint16
}

func (bind *fixedListenPortBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	receivers, _, err := bind.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	return receivers, bind.actualPort, nil
}

func TestWireGuardListenPortFromUAPI(t *testing.T) {
	for _, test := range []struct {
		name  string
		state string
		want  uint16
		valid bool
	}{
		{name: "valid", state: "private_key=" + strings.Repeat("a", 64) + "\nlisten_port=51820\n", want: 51820, valid: true},
		{name: "missing", state: "private_key=" + strings.Repeat("a", 64) + "\n"},
		{name: "zero", state: "listen_port=0\n"},
		{name: "overflow", state: "listen_port=65536\n"},
		{name: "malformed", state: "listen_port=abc\n"},
		{name: "duplicate", state: "listen_port=51820\nlisten_port=51821\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := wireGuardListenPortFromUAPI(test.state)
			if test.valid {
				if err != nil || got != test.want {
					t.Fatalf("port = %d, error = %v; want %d", got, err, test.want)
				}
				return
			}
			if err == nil || got != 0 {
				t.Fatalf("port = %d, error = %v; want a closed failure", got, err)
			}
		})
	}
}

func TestWireGuardListenPortReadsActualPortAfterEphemeralBind(t *testing.T) {
	var privateKey [32]byte
	if _, err := rand.Read(privateKey[:]); err != nil {
		t.Fatal(err)
	}
	bind := &fixedListenPortBind{Bind: bindtest.NewChannelBinds()[0], actualPort: 51820}
	engine := device.NewDevice(tuntest.NewChannelTUN().TUN(), bind, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(engine.Close)
	if err := engine.IpcSet("private_key=" + hex.EncodeToString(privateKey[:]) + "\nlisten_port=0\n"); err != nil {
		t.Fatalf("configure ephemeral listen port: %v", err)
	}
	if err := engine.Up(); err != nil {
		t.Fatalf("bring WireGuard engine up: %v", err)
	}
	port, err := wireGuardListenPort(engine)
	if err != nil || port != bind.actualPort {
		t.Fatalf("actual WireGuard listen port = %d, error = %v; want %d", port, err, bind.actualPort)
	}
}

func TestWireGuardEngineCanOpenSharedBindAfterUAPIListenPortReset(t *testing.T) {
	var privateKey [32]byte
	if _, err := rand.Read(privateKey[:]); err != nil {
		t.Fatal(err)
	}
	bind := newSharedUDPBind(newMuxTestBind())
	engine := device.NewDevice(tuntest.NewChannelTUN().TUN(), bind, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(engine.Close)
	if err := engine.IpcSet("private_key=" + hex.EncodeToString(privateKey[:]) + "\nlisten_port=0\nreplace_peers=true\n"); err != nil {
		t.Fatalf("configure WireGuard ephemeral listen port: %v", err)
	}
	if err := engine.Up(); err != nil {
		t.Fatalf("bring WireGuard engine up after UAPI's pre-open Close: %v", err)
	}
	port, err := wireGuardListenPort(engine)
	if err != nil || port != 51820 {
		t.Fatalf("actual WireGuard listen port = %d, error = %v; want 51820", port, err)
	}
}

func TestWireGuardEngineExchangesAuthenticatedIPv4PacketsInMemory(t *testing.T) {
	var privateKeys [2][32]byte
	var publicKeys [2][32]byte
	for i := range privateKeys {
		if _, err := rand.Read(privateKeys[i][:]); err != nil {
			t.Fatalf("generate private key %d: %v", i, err)
		}
		publicKey, err := curve25519.X25519(privateKeys[i][:], curve25519.Basepoint)
		if err != nil {
			t.Fatalf("derive public key %d: %v", i, err)
		}
		copy(publicKeys[i][:], publicKey)
	}

	binds := bindtest.NewChannelBinds()
	tuns := [2]*tuntest.ChannelTUN{tuntest.NewChannelTUN(), tuntest.NewChannelTUN()}
	devices := [2]*device.Device{
		device.NewDevice(tuns[0].TUN(), binds[0], device.NewLogger(device.LogLevelSilent, "")),
		device.NewDevice(tuns[1].TUN(), binds[1], device.NewLogger(device.LogLevelSilent, "")),
	}
	for _, tunnel := range devices {
		tunnel := tunnel
		t.Cleanup(tunnel.Close)
	}

	for i := range devices {
		peer := i ^ 1
		config := fmt.Sprintf(
			"private_key=%s\nlisten_port=0\nreplace_peers=true\npublic_key=%s\nprotocol_version=1\nreplace_allowed_ips=true\nallowed_ip=1.0.0.%d/32\n",
			hex.EncodeToString(privateKeys[i][:]),
			hex.EncodeToString(publicKeys[peer][:]),
			peer+1,
		)
		if err := devices[i].IpcSet(config); err != nil {
			t.Fatalf("configure peer %d: %v", i, err)
		}
		if err := devices[i].Up(); err != nil {
			t.Fatalf("bring peer %d up: %v", i, err)
		}
	}

	// bindtest assigns deterministic in-memory endpoint identifiers 1 and 2.
	for i := range devices {
		endpoint := i + 1
		config := fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:%d\n", hex.EncodeToString(publicKeys[i^1][:]), endpoint)
		if err := devices[i].IpcSet(config); err != nil {
			t.Fatalf("set peer %d endpoint: %v", i, err)
		}
	}

	for _, direction := range [][2]int{{1, 0}, {0, 1}} {
		sender, receiver := direction[0], direction[1]
		packet := tuntest.Ping(
			netip.AddrFrom4([4]byte{1, 0, 0, byte(receiver + 1)}),
			netip.AddrFrom4([4]byte{1, 0, 0, byte(sender + 1)}),
		)
		select {
		case tuns[sender].Outbound <- packet:
		case <-time.After(time.Second):
			t.Fatalf("timed out queuing packet from peer %d", sender)
		}

		select {
		case received := <-tuns[receiver].Inbound:
			if string(received) != string(packet) {
				t.Fatalf("peer %d received a packet different from the transmitted IPv4 packet", receiver)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for authenticated packet delivery from peer %d to peer %d", sender, receiver)
		}
	}

	// The peer manager reports Connected only when the reviewed WireGuard
	// engine exposes a fresh authenticated handshake for the exact approved key.
	manager, _ := testUserPeerManager(t)
	now := uint64(time.Now().Unix())
	makeInvitation := func(deviceID byte, publicKey [32]byte, overlay string, invitationID byte) pairingInvitation {
		invitation := testPeerInvitation(now)
		invitation.DeviceID = peerTestBytes16(deviceID)
		invitation.PublicKey = publicKey
		invitation.OverlayIPv4 = netip.MustParseAddr(overlay)
		invitation.InvitationID = peerTestBytes16(invitationID)
		if deviceID == 21 {
			invitation.Candidates = []pairingInvitationCandidate{
				{Kind: pairingCandidateLocalIPv4, Endpoint: netip.MustParseAddrPort("192.168.10.21:51820")},
				{Kind: pairingCandidateLocalIPv4, Endpoint: netip.MustParseAddrPort("192.168.10.22:51820")},
			}
		}
		return invitation
	}
	addPeer := func(invitation pairingInvitation, approve bool) controlPeerSummary {
		t.Helper()
		shareCode, err := invitation.toShareCode()
		if err != nil {
			t.Fatal(err)
		}
		peer, err := manager.Import(shareCode, testPeerStoreNetwork(), testPeerStoreIdentity(), now)
		if err != nil {
			t.Fatal(err)
		}
		if approve {
			if err := manager.Approve(peer.DeviceID, peer.Fingerprint, now); err != nil {
				t.Fatal(err)
			}
		}
		return peer
	}
	connectedPeer := addPeer(makeInvitation(21, publicKeys[1], "10.77.0.2", 31), true)
	offlinePeer := addPeer(makeInvitation(22, publicKeys[0], "10.77.0.3", 32), true)
	pendingPeer := addPeer(makeInvitation(23, peerTestBytes32(13), "10.77.0.4", 33), false)
	handshakeSource := newWireGuardHandshakeSource(devices[0])
	manager.SetHandshakeSource(handshakeOnlySource{authenticatedHandshakeSource: handshakeSource, authenticatedPeerRemover: handshakeSource.(authenticatedPeerRemover)})
	if promoted, err := manager.ReconcileAuthenticatedHandshakes(time.Now()); err != nil || promoted != 1 {
		t.Fatalf("authenticated WireGuard handshake promoted %d peers, error = %v; want exactly the approved matching peer", promoted, err)
	}
	connectedKey := hex.EncodeToString(publicKeys[1][:])
	session := &tunnelSession{
		engine:              devices[0],
		peers:               manager,
		endpointSelections:  map[string]int{connectedKey: 1},
		endpointLastAttempt: map[string]time.Time{connectedKey: time.Now()},
	}
	if err := session.refreshPeerEndpointsLocked(time.Now()); err != nil {
		t.Fatalf("refresh endpoint selection after authenticated handshake: %v", err)
	}
	if session.endpointSelections[connectedKey] != 0 {
		t.Fatalf("authenticated endpoint selection = %d, want preferred observed candidate at index 0", session.endpointSelections[connectedKey])
	}
	staleNow := time.Now().Add(peerHandshakeFreshFor + time.Second)
	session.endpointLastAttempt[connectedKey] = staleNow.Add(-peerEndpointRefreshInterval - time.Second)
	if err := session.refreshPeerEndpointsLocked(staleNow); err != nil {
		t.Fatalf("resume candidate failover after stale handshake: %v", err)
	}
	if session.endpointSelections[connectedKey] != 1 {
		t.Fatalf("stale handshake did not resume candidate failover: selection=%d", session.endpointSelections[connectedKey])
	}
	if _, scheduled := session.pendingPeerPunches[connectedKey]; !scheduled {
		t.Fatal("candidate rotation did not schedule an overlay handshake trigger")
	}

	listed := make(map[string]string)
	for _, peer := range manager.List() {
		listed[peer.DeviceID] = peer.State
	}
	if listed[connectedPeer.DeviceID] != peerStateConnected {
		t.Fatalf("exact approved peer with a fresh WireGuard handshake state = %q, want connected; all=%#v", listed[connectedPeer.DeviceID], listed)
	}
	if listed[offlinePeer.DeviceID] != peerStateOffline {
		t.Fatalf("approved peer without a handshake state = %q, want offline", listed[offlinePeer.DeviceID])
	}
	if listed[pendingPeer.DeviceID] != peerStatePending {
		t.Fatalf("unapproved peer state = %q, want pending approval", listed[pendingPeer.DeviceID])
	}
	if manager.ConnectedCount() != 1 {
		t.Fatalf("connected peer count = %d, want 1", manager.ConnectedCount())
	}
	if summary, ok := manager.Find(connectedPeer.DeviceID); !ok || summary.State != peerStateConnected {
		t.Fatalf("peer lookup did not expose authenticated connected state: %#v, found=%v", summary, ok)
	}
	if _, err := encodePeersResponse(99, manager.List()); err != nil {
		t.Fatalf("encode peers response with engine-confirmed connected state: %v", err)
	}
	if err := manager.Reject(connectedPeer.DeviceID); err != nil {
		t.Fatalf("revoke authenticated peer and remove it from the live WireGuard device: %v", err)
	}
	connectedPeerPublicKey := connectedKey
	if _, authenticated, err := handshakeSource.LatestAuthenticatedHandshake(connectedPeerPublicKey); err != nil || authenticated {
		t.Fatalf("revoked peer remained in the live WireGuard device (key %s), authenticated=%v, err=%v", connectedPeerPublicKey, authenticated, err)
	}
	if revoked, ok := manager.Find(connectedPeer.DeviceID); !ok || revoked.State != peerStateRevoked {
		t.Fatalf("revoked peer state = %#v, found=%v; want revoked", revoked, ok)
	}
}

func TestLatestAuthenticatedPeerEndpointFromUAPI(t *testing.T) {
	key := strings.Repeat("a", 64)
	seconds := time.Now().Add(-10 * time.Second).Unix()
	valid := "public_key=" + key + "\nendpoint=8.8.8.8:51820\nlast_handshake_time_sec=" + fmt.Sprint(seconds) + "\nlast_handshake_time_nsec=123456789\n"
	wantEndpoint := netip.MustParseAddrPort("8.8.8.8:51820")
	wantTime := time.Unix(seconds, 123456789)
	endpoint, handshake, ok, err := latestAuthenticatedPeerEndpointFromUAPI(valid, key)
	if err != nil || !ok || endpoint != wantEndpoint || !handshake.Equal(wantTime) {
		t.Fatalf("valid endpoint parse = %s/%s/%v/%v", endpoint, handshake, ok, err)
	}
	other := "public_key=" + strings.Repeat("b", 64) + "\nendpoint=1.1.1.1:51820\nlast_handshake_time_sec=1\nlast_handshake_time_nsec=0\n"
	if _, _, ok, err := latestAuthenticatedPeerEndpointFromUAPI(other, key); err != nil || ok {
		t.Fatalf("missing exact peer stanza = ok:%v err:%v", ok, err)
	}
	noHandshake := "public_key=" + key + "\nendpoint=8.8.8.8:51820\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\n"
	if _, _, ok, err := latestAuthenticatedPeerEndpointFromUAPI(noHandshake, key); err != nil || ok {
		t.Fatalf("zero handshake timestamp = ok:%v err:%v", ok, err)
	}
	noEndpointNoHandshake := "public_key=" + key + "\nendpoint=\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\n"
	if _, _, ok, err := latestAuthenticatedPeerEndpointFromUAPI(noEndpointNoHandshake, key); err != nil || ok {
		t.Fatalf("empty endpoint without handshake = ok:%v err:%v", ok, err)
	}
	unlearned := "public_key=" + key + "\nprotocol_version=1\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\n"
	if ep, at, ok, err := latestAuthenticatedPeerEndpointFromUAPI(other+unlearned, key); err != nil || ok || ep.IsValid() || !at.IsZero() {
		t.Fatalf("QR peer before first handshake = %v/%v/%v/%v", ep, at, ok, err)
	}
	emptyEndpointWithHandshake := "public_key=" + key + "\nendpoint=\nlast_handshake_time_sec=" + fmt.Sprint(seconds) + "\nlast_handshake_time_nsec=1\n"
	if _, _, _, err := latestAuthenticatedPeerEndpointFromUAPI(emptyEndpointWithHandshake, key); err == nil {
		t.Fatal("empty endpoint with an authenticated handshake was accepted")
	}
}

func TestLatestAuthenticatedPeerEndpointFromUAPIFailsClosed(t *testing.T) {
	key := strings.Repeat("a", 64)
	base := "public_key=" + key + "\nendpoint=8.8.8.8:51820\nlast_handshake_time_sec=123\nlast_handshake_time_nsec=456\n"
	for _, test := range []struct {
		name  string
		state string
		key   string
	}{
		{name: "missing endpoint", state: "public_key=" + key + "\nlast_handshake_time_sec=123\nlast_handshake_time_nsec=456\n"},
		{name: "missing seconds", state: "public_key=" + key + "\nendpoint=8.8.8.8:51820\nlast_handshake_time_nsec=456\n"},
		{name: "missing nanos", state: "public_key=" + key + "\nendpoint=8.8.8.8:51820\nlast_handshake_time_sec=123\n"},
		{name: "duplicate endpoint", state: base + "endpoint=1.1.1.1:51820\n"},
		{name: "duplicate seconds", state: base + "last_handshake_time_sec=124\n"},
		{name: "duplicate target stanza", state: base + "public_key=" + key + "\nendpoint=1.1.1.1:51820\nlast_handshake_time_sec=124\nlast_handshake_time_nsec=0\n"},
		{name: "invalid endpoint", state: "public_key=" + key + "\nendpoint=127.0.0.1:51820\nlast_handshake_time_sec=123\nlast_handshake_time_nsec=456\n"},
		{name: "invalid nanos", state: "public_key=" + key + "\nendpoint=8.8.8.8:51820\nlast_handshake_time_sec=123\nlast_handshake_time_nsec=1000000000\n"},
		{name: "malformed field", state: "public_key=" + key + "\nendpoint=8.8.8.8:51820\nmalformed\nlast_handshake_time_sec=123\nlast_handshake_time_nsec=456\n"},
		{name: "invalid key", state: base, key: strings.Repeat("A", 64)},
	} {
		t.Run(test.name, func(t *testing.T) {
			parseKey := test.key
			if parseKey == "" {
				parseKey = key
			}
			if _, _, _, err := latestAuthenticatedPeerEndpointFromUAPI(test.state, parseKey); err == nil {
				t.Fatal("malformed or ambiguous UAPI peer stanza was accepted")
			}
		})
	}
}
