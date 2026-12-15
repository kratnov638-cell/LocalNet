//go:build windows

package main

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

type fakePeerPunchRouteVerifier struct {
	interfaceIndex uint32
	err            error
	local          netip.Addr
	remote         netip.Addr
	callCount      int
}

func (verifier *fakePeerPunchRouteVerifier) VerifyRoute(local, remote netip.Addr) (uint32, error) {
	verifier.local = local
	verifier.remote = remote
	verifier.callCount++
	return verifier.interfaceIndex, verifier.err
}

type fakePeerPunchRawConn struct{ fd uintptr }

func (connection fakePeerPunchRawConn) Control(callback func(uintptr)) error {
	callback(connection.fd)
	return nil
}
func (fakePeerPunchRawConn) Read(func(uintptr) bool) error  { return nil }
func (fakePeerPunchRawConn) Write(func(uintptr) bool) error { return nil }

type fakePeerPunchUDPConn struct {
	writes int
}

func (*fakePeerPunchUDPConn) SetWriteDeadline(time.Time) error { return nil }
func (connection *fakePeerPunchUDPConn) Write(payload []byte) (int, error) {
	connection.writes++
	return len(payload), nil
}
func (*fakePeerPunchUDPConn) Close() error { return nil }

type fakePeerPunchSender struct {
	calls    [][2]netip.Addr
	failures int
}

func (sender *fakePeerPunchSender) Send(localOverlay, remoteOverlay netip.Addr) error {
	sender.calls = append(sender.calls, [2]netip.Addr{localOverlay, remoteOverlay})
	if sender.failures > 0 {
		sender.failures--
		return errors.New("simulated overlay send failure")
	}
	return nil
}

type blockingPeerPunchSender struct {
	entered chan struct{}
	release chan struct{}
}

func (sender *blockingPeerPunchSender) Send(netip.Addr, netip.Addr) error {
	close(sender.entered)
	<-sender.release
	return nil
}

func TestTunnelSessionPunchesOnlyApprovedPeersAndRetriesFailure(t *testing.T) {
	manager := &peerManager{store: peerStore{Peers: []peerRecord{
		tunnelTestPeer(peerStateOffline, tunnelTestKey(71), "10.77.0.71", "192.168.10.71:51820"),
		tunnelTestPeer(peerStatePending, tunnelTestKey(73), "10.77.0.73", "192.168.10.73:51820"),
		tunnelTestPeer(peerStateRevoked, tunnelTestKey(74), "10.77.0.74", "192.168.10.74:51820"),
	}}}
	sender := &fakePeerPunchSender{failures: 1}
	session := &tunnelSession{
		peers:                manager,
		localOverlayIPv4:     netip.MustParseAddr("10.77.0.1"),
		punchSender:          sender,
		pendingPeerPunches:   make(map[string]struct{}),
		peerPunchLastAttempt: make(map[string]time.Time),
	}
	session.markApprovedPeersForPunchLocked()
	if len(session.pendingPeerPunches) != 1 {
		t.Fatalf("pending peer punches = %d, want only the owner-approved peer", len(session.pendingPeerPunches))
	}
	if err := session.sendPendingPeerPunchesLocked(time.Now()); err == nil {
		t.Fatal("simulated first send failure was not reported")
	}
	if len(sender.calls) != 1 || len(session.pendingPeerPunches) != 1 {
		t.Fatalf("failed probe was not retained for retry: calls=%d pending=%d", len(sender.calls), len(session.pendingPeerPunches))
	}
	if err := session.sendPendingPeerPunchesLocked(time.Now().Add(4 * time.Second)); err != nil || len(sender.calls) != 1 {
		t.Fatalf("probe retry was not rate limited: calls=%d err=%v", len(sender.calls), err)
	}
	if err := session.sendPendingPeerPunchesLocked(time.Now().Add(6 * time.Second)); err != nil {
		t.Fatalf("retry after interval failed: %v", err)
	}
	if len(sender.calls) != 2 || len(session.pendingPeerPunches) != 0 {
		t.Fatalf("successful retry state: calls=%d pending=%d", len(sender.calls), len(session.pendingPeerPunches))
	}
	for _, call := range sender.calls {
		if call[0] != netip.MustParseAddr("10.77.0.1") || call[1] != netip.MustParseAddr("10.77.0.71") {
			t.Fatalf("probe escaped approved peer overlay: local=%s remote=%s", call[0], call[1])
		}
	}
}

func TestTunnelSessionDoesNotPunchWithoutOverlaySourceOrApprovedCandidate(t *testing.T) {
	manager := &peerManager{store: peerStore{Peers: []peerRecord{
		tunnelTestPeer(peerStateOffline, tunnelTestKey(75), "10.77.0.75", ""),
		tunnelTestPeer(peerStatePending, tunnelTestKey(76), "10.77.0.76", "192.168.10.76:51820"),
	}}}
	sender := &fakePeerPunchSender{}
	session := &tunnelSession{peers: manager, punchSender: sender}
	session.markApprovedPeersForPunchLocked()
	if len(session.pendingPeerPunches) != 0 {
		t.Fatalf("peers without configured endpoint were scheduled: %#v", session.pendingPeerPunches)
	}
	if err := session.sendPendingPeerPunchesLocked(time.Now()); err != nil || len(sender.calls) != 0 {
		t.Fatalf("probe ran without a bound overlay source: calls=%d err=%v", len(sender.calls), err)
	}
}

func TestUDPPeerPunchSenderRejectsInvalidOverlayAddresses(t *testing.T) {
	for _, test := range []struct {
		local  string
		remote string
	}{
		{local: "127.0.0.1", remote: "10.77.0.2"},
		{local: "10.77.0.1", remote: "8.8.8.8"},
		{local: "10.77.0.1", remote: "10.77.0.1"},
	} {
		if err := (udpPeerPunchSender{}).Send(netip.MustParseAddr(test.local), netip.MustParseAddr(test.remote)); err == nil {
			t.Fatalf("accepted invalid overlay probe addresses %s -> %s", test.local, test.remote)
		}
	}
}

func TestUDPPeerPunchSenderRequiresMatchingBestRouteInterface(t *testing.T) {
	local := netip.MustParseAddr("10.77.0.1")
	remote := netip.MustParseAddr("10.77.0.2")
	const wantInterfaceIndex = uint32(12)
	t.Run("matching interface pins socket and sends", func(t *testing.T) {
		verifier := &fakePeerPunchRouteVerifier{interfaceIndex: wantInterfaceIndex}
		connection := &fakePeerPunchUDPConn{}
		dialCalls, setCalls := 0, 0
		var gotInterfaceIndex uint32
		sender := udpPeerPunchSender{
			routeVerifier: verifier,
			setUnicastIf: func(fd uintptr, index uint32) error {
				setCalls++
				gotInterfaceIndex = index
				if fd != 123 {
					t.Fatalf("setsockopt fd=%d", fd)
				}
				return nil
			},
			dialUDP: func(network string, source, destination *net.UDPAddr, control func(string, string, syscall.RawConn) error) (peerPunchUDPConn, error) {
				dialCalls++
				if network != "udp4" || !source.IP.Equal(net.IP(local.AsSlice())) || !destination.IP.Equal(net.IP(remote.AsSlice())) || destination.Port != peerHandshakeProbePort {
					t.Fatalf("unexpected UDP endpoints: %q %v %v", network, source, destination)
				}
				if err := control("udp4", "udp", fakePeerPunchRawConn{fd: 123}); err != nil {
					return nil, err
				}
				return connection, nil
			},
		}
		if err := sender.Send(local, remote); err != nil {
			t.Fatalf("Send failed: %v", err)
		}
		if verifier.callCount != 1 || verifier.local != local || verifier.remote != remote {
			t.Fatalf("verifier calls=%d %s -> %s", verifier.callCount, verifier.local, verifier.remote)
		}
		if dialCalls != 1 || setCalls != 1 || gotInterfaceIndex != wantInterfaceIndex || connection.writes != 1 {
			t.Fatalf("dials=%d setsockopt=%d interface=%d writes=%d", dialCalls, setCalls, gotInterfaceIndex, connection.writes)
		}
	})
	t.Run("setsockopt failure prevents write", func(t *testing.T) {
		connection := &fakePeerPunchUDPConn{}
		sender := udpPeerPunchSender{routeVerifier: &fakePeerPunchRouteVerifier{interfaceIndex: wantInterfaceIndex}, setUnicastIf: func(uintptr, uint32) error { return errors.New("setsockopt denied") }, dialUDP: func(_ string, _ *net.UDPAddr, _ *net.UDPAddr, control func(string, string, syscall.RawConn) error) (peerPunchUDPConn, error) {
			if err := control("udp4", "udp", fakePeerPunchRawConn{fd: 123}); err != nil {
				return nil, err
			}
			return connection, nil
		}}
		if err := sender.Send(local, remote); err == nil {
			t.Fatal("accepted IP_UNICAST_IF failure")
		}
		if connection.writes != 0 {
			t.Fatalf("writes after setsockopt failure=%d", connection.writes)
		}
	})
	t.Run("dial failure prevents write", func(t *testing.T) {
		connection := &fakePeerPunchUDPConn{}
		sender := udpPeerPunchSender{routeVerifier: &fakePeerPunchRouteVerifier{interfaceIndex: wantInterfaceIndex}, dialUDP: func(string, *net.UDPAddr, *net.UDPAddr, func(string, string, syscall.RawConn) error) (peerPunchUDPConn, error) {
			return nil, errors.New("simulated dial failure")
		}}
		if err := sender.Send(local, remote); err == nil {
			t.Fatal("accepted dial failure")
		}
		if connection.writes != 0 {
			t.Fatalf("writes after dial failure=%d", connection.writes)
		}
	})
	t.Run("route lookup error refuses before dial", func(t *testing.T) {
		dialCalls := 0
		sender := udpPeerPunchSender{routeVerifier: &fakePeerPunchRouteVerifier{err: errors.New("GetBestRoute2 failed")}, dialUDP: func(string, *net.UDPAddr, *net.UDPAddr, func(string, string, syscall.RawConn) error) (peerPunchUDPConn, error) {
			dialCalls++
			return &fakePeerPunchUDPConn{}, nil
		}}
		if err := sender.Send(local, remote); err == nil {
			t.Fatal("accepted route lookup error")
		}
		if dialCalls != 0 {
			t.Fatalf("dial calls after route error=%d", dialCalls)
		}
	})
}

func TestPeerPunchLocalAddressInterfaceIndex(t *testing.T) {
	local := netip.MustParseAddr("10.77.0.1")
	other := netip.MustParseAddr("10.77.0.2")
	for _, test := range []struct {
		name      string
		addresses []peerPunchLocalAddress
		wantIndex uint32
		wantErr   bool
	}{
		{name: "unique local address", addresses: []peerPunchLocalAddress{{Address: local, InterfaceIndex: 12}, {Address: other, InterfaceIndex: 13}}, wantIndex: 12},
		{name: "missing local address", addresses: []peerPunchLocalAddress{{Address: other, InterfaceIndex: 13}}, wantErr: true},
		{name: "duplicate local address", addresses: []peerPunchLocalAddress{{Address: local, InterfaceIndex: 12}, {Address: local, InterfaceIndex: 12}}, wantErr: true},
		{name: "zero interface index", addresses: []peerPunchLocalAddress{{Address: local, InterfaceIndex: 0}}, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := peerPunchLocalAddressInterfaceIndex(local, test.addresses)
			if (err != nil) != test.wantErr {
				t.Fatalf("peerPunchLocalAddressInterfaceIndex() error = %v, wantErr %v", err, test.wantErr)
			}
			if err == nil && got != test.wantIndex {
				t.Fatalf("peerPunchLocalAddressInterfaceIndex() = %d, want %d", got, test.wantIndex)
			}
		})
	}
}

func TestPeerPunchInterfaceIndexOptionUsesNetworkByteOrder(t *testing.T) {
	value, err := peerPunchInterfaceIndexOption(0x01020304)
	if err != nil {
		t.Fatal(err)
	}
	if value != [4]byte{1, 2, 3, 4} {
		t.Fatalf("IP_UNICAST_IF option bytes = %v, want network byte order [1 2 3 4]", value)
	}
	if _, err := peerPunchInterfaceIndexOption(0); err == nil {
		t.Fatal("zero interface index was accepted")
	}
}

func TestPeerRevocationSerializesWithInFlightOverlayProbe(t *testing.T) {
	now := time.Now()
	manager, _ := testUserPeerManager(t)
	peer := newApprovedEndpointTestPeer(t, manager, now, []pairingInvitationCandidate{{
		Kind: pairingCandidateLocalIPv4, Endpoint: netip.MustParseAddrPort("192.168.10.71:51820"),
	}})
	sender := &blockingPeerPunchSender{entered: make(chan struct{}), release: make(chan struct{})}
	session := &tunnelSession{
		peers: manager, localOverlayIPv4: netip.MustParseAddr("10.77.0.1"), punchSender: sender,
		pendingPeerPunches: make(map[string]struct{}), peerPunchLastAttempt: make(map[string]time.Time),
	}
	session.markApprovedPeersForPunchLocked()
	punchDone := make(chan error, 1)
	go func() { punchDone <- session.sendPendingPeerPunchesLocked(now) }()
	<-sender.entered
	revokeDone := make(chan error, 1)
	go func() { revokeDone <- manager.Reject(peer.DeviceID) }()
	if manager.dataPlaneMu.TryLock() {
		manager.dataPlaneMu.Unlock()
		t.Fatal("probe sender did not hold the data-plane serialization lock")
	}
	close(sender.release)
	if err := <-punchDone; err != nil {
		t.Fatal(err)
	}
	if err := <-revokeDone; err != nil {
		t.Fatal(err)
	}
	stored, ok := manager.Find(peer.DeviceID)
	if !ok || stored.State != peerStateRevoked {
		t.Fatalf("peer was not durably revoked after the in-flight probe completed: %#v", stored)
	}
}

func TestTunnelSessionConnectsAndDisconnectsOneApprovedPeer(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	manager, _ := testUserPeerManager(t)
	now := time.Now()
	peer := addApprovedTunnelPeer(t, manager, &identity, 81, "192.168.10.81:51820", now)
	sender := &fakePeerPunchSender{}
	session := newTunnelSession(manager, func(string, int) (tun.Device, error) {
		return tuntest.NewChannelTUN().TUN(), nil
	}, func(tunDevice tun.Device) *device.Device {
		return device.NewDevice(tunDevice, bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
	})
	session.localOverlayIPv4 = netip.MustParseAddr("10.77.0.1")
	session.punchSender = sender
	if err := session.Start(&identity); err != nil {
		t.Fatalf("start tunnel: %v", err)
	}
	defer session.Stop()
	key := tunnelTestKey(81)
	if len(sender.calls) != 1 {
		t.Fatalf("initial handshake probe count = %d, want 1", len(sender.calls))
	}
	if err := session.DisconnectPeer(peer.DeviceID); err != nil {
		t.Fatalf("disconnect approved peer: %v", err)
	}
	state, err := session.engine.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(state, "public_key="+key) {
		t.Fatalf("disconnected peer remained in the WireGuard configuration: %s", state)
	}
	if err := session.InitiatePeerHandshakes(); err != nil {
		t.Fatalf("initiate peer handshakes with one peer disconnected: %v", err)
	}
	if len(sender.calls) != 1 {
		t.Fatalf("disconnected peer was probed again: calls=%d", len(sender.calls))
	}
	if err := session.ConnectPeer(peer.DeviceID); err != nil {
		t.Fatalf("reconnect approved peer: %v", err)
	}
	state, err = session.engine.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(state, "public_key="+key) || len(sender.calls) != 2 {
		t.Fatalf("reconnect did not restore WireGuard peer and trigger handshake: calls=%d state=%s", len(sender.calls), state)
	}
}

func TestPeerRevocationCannotBeOverwrittenByConcurrentTunnelStart(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	manager, _ := testUserPeerManager(t)
	peer := addApprovedTunnelPeer(t, manager, &identity, 92, "192.168.10.92:51820", time.Now())
	enteredFactory := make(chan struct{})
	releaseFactory := make(chan struct{})
	var engine *device.Device
	session := newTunnelSession(manager, func(string, int) (tun.Device, error) {
		return tuntest.NewChannelTUN().TUN(), nil
	}, func(tunDevice tun.Device) *device.Device {
		close(enteredFactory)
		<-releaseFactory
		engine = device.NewDevice(tunDevice, bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
		return engine
	})
	startDone := make(chan error, 1)
	go func() { startDone <- session.Start(&identity) }()
	<-enteredFactory
	revokeDone := make(chan error, 1)
	go func() { revokeDone <- manager.Reject(peer.DeviceID) }()
	if manager.dataPlaneMu.TryLock() {
		manager.dataPlaneMu.Unlock()
		t.Fatal("Start did not hold the data-plane lock across peer snapshot and engine creation")
	}
	close(releaseFactory)
	if err := <-startDone; err != nil {
		t.Fatalf("concurrent tunnel start: %v", err)
	}
	if err := <-revokeDone; err != nil {
		t.Fatalf("concurrent peer revocation: %v", err)
	}
	defer session.Stop()
	state, err := engine.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(state, "public_key="+tunnelTestKey(92)) {
		t.Fatalf("concurrent Start reinstalled a peer after its revocation completed: %s", state)
	}
}

func TestDisconnectPeerKeepsFailClosedMarkerWhenWireGuardUpdatesFail(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	manager, _ := testUserPeerManager(t)
	peer := addApprovedTunnelPeer(t, manager, &identity, 93, "192.168.10.93:51820", time.Now())
	session := newTunnelSession(manager, func(string, int) (tun.Device, error) {
		return tuntest.NewChannelTUN().TUN(), nil
	}, func(tunDevice tun.Device) *device.Device {
		return device.NewDevice(tunDevice, bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
	})
	if err := session.Start(&identity); err != nil {
		t.Fatalf("start in-memory tunnel: %v", err)
	}
	defer session.Stop()
	if session.configured != 1 {
		t.Fatalf("initial configured peer count = %d, want 1", session.configured)
	}
	session.applyPeerConfig = func(*device.Device, string) error {
		return errors.New("simulated WireGuard IpcSet failure")
	}
	if err := session.DisconnectPeer(peer.DeviceID); err == nil {
		t.Fatal("disconnect should report the failed WireGuard update")
	}
	if _, marked := session.disconnectedPeers[tunnelTestKey(93)]; !marked {
		t.Fatal("failed disconnect cleared the fail-closed session marker")
	}
	if session.configured != 1 {
		t.Fatalf("failed IpcSet changed configured count to %d", session.configured)
	}
	session.applyPeerConfig = nil
	if err := session.SyncPeers(); err != nil {
		t.Fatalf("periodic peer sync should retry the fail-closed disconnect: %v", err)
	}
	state, err := session.engine.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(state, "public_key="+tunnelTestKey(93)) || session.configured != 0 {
		t.Fatalf("periodic sync re-added a manually disconnected peer: configured=%d state=%s", session.configured, state)
	}
}
