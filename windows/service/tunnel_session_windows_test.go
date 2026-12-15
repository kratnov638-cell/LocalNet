//go:build windows

package main

import (
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func tunnelTestPeer(state, key string, overlay string, endpoint string) peerRecord {
	peer := peerRecord{
		DeviceID:    strings.Repeat("a", 32),
		PublicKey:   key,
		Fingerprint: strings.Repeat("b", 32),
		OverlayIPv4: overlay,
		State:       state,
	}
	if endpoint != "" {
		peer.Candidates = []peerInvitationCandidate{{Kind: 0, Endpoint: endpoint}}
	}
	return peer
}

func tunnelTestKey(value byte) string {
	key := peerTestBytes32(value)
	return hex.EncodeToString(key[:])
}

func addApprovedTunnelPeer(t *testing.T, manager *peerManager, identity *localIdentity, key byte, endpoint string, now time.Time) controlPeerSummary {
	t.Helper()
	invitation := testPeerInvitation(uint64(now.Unix()))
	invitation.DeviceID = peerTestBytes16(key)
	invitation.PublicKey = peerTestBytes32(key)
	invitation.InvitationID = peerTestBytes16(key + 40)
	invitation.OverlayIPv4 = netip.AddrFrom4([4]byte{10, 77, 0, key})
	if endpoint != "" {
		invitation.Candidates = []pairingInvitationCandidate{{Kind: 0, Endpoint: netip.MustParseAddrPort(endpoint)}}
	}
	shareCode, err := invitation.toShareCode()
	if err != nil {
		t.Fatal(err)
	}
	identityView := identity.controlView()
	peer, err := manager.Import(shareCode, testPeerStoreNetwork(), &identityView, uint64(now.Unix()))
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Approve(peer.DeviceID, peer.Fingerprint, uint64(now.Unix())); err != nil {
		t.Fatal(err)
	}
	return peer
}

func TestBuildWireGuardDeviceConfigAuthorizesOnlyOwnerApprovedPeerIPs(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()

	offlineKey := tunnelTestKey(11)
	enrolledKey := tunnelTestKey(12)
	pendingKey := tunnelTestKey(13)
	revokedKey := tunnelTestKey(14)
	peers := []peerRecord{
		tunnelTestPeer(peerStateOffline, offlineKey, "10.77.0.2", "192.168.10.10:51820"),
		tunnelTestPeer(peerStateEnrolled, enrolledKey, "10.77.0.3", "192.168.10.11:51820"),
		tunnelTestPeer(peerStatePending, pendingKey, "10.77.0.4", "192.168.10.12:51820"),
		tunnelTestPeer(peerStateRevoked, revokedKey, "10.77.0.5", "192.168.10.13:51820"),
	}

	configuration, count, err := buildWireGuardDeviceConfig(&identity, peers)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("configured peer count = %d, want 2", count)
	}
	if !strings.Contains(configuration, "public_key="+offlineKey+"\n") || !strings.Contains(configuration, "public_key="+enrolledKey+"\n") {
		t.Fatal("approved peers were not included in the WireGuard configuration")
	}
	if strings.Contains(configuration, pendingKey) || strings.Contains(configuration, revokedKey) {
		t.Fatal("pending or revoked peer leaked into the WireGuard configuration")
	}
	if !strings.Contains(configuration, "allowed_ip=10.77.0.2/32") || !strings.Contains(configuration, "allowed_ip=10.77.0.3/32") {
		t.Fatal("owner-approved peers did not receive their exact overlay /32 AllowedIPs")
	}

	tunDevice := tuntest.NewChannelTUN().TUN()
	engine := device.NewDevice(tunDevice, bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(engine.Close)
	if err := engine.IpcSet(configuration); err != nil {
		t.Fatalf("official WireGuard UAPI rejected LocalNet-generated configuration: %v", err)
	}
	state, err := engine.IpcGet()
	if err != nil {
		t.Fatalf("read configured WireGuard state: %v", err)
	}
	if !strings.Contains(state, "public_key="+offlineKey+"\n") || !strings.Contains(state, "public_key="+enrolledKey+"\n") {
		t.Fatalf("WireGuard engine did not retain both approved peers: %s", state)
	}
	if !strings.Contains(state, "allowed_ip=10.77.0.2/32") {
		t.Fatalf("approved offline peer did not receive its handshake-triggering AllowedIP: %s", state)
	}
	if !strings.Contains(state, "allowed_ip=10.77.0.3/32") {
		t.Fatalf("enrolled peer AllowedIP was not installed in the engine: %s", state)
	}
}

func TestBuildWireGuardPeerConfigAllowsApprovedPeerWithoutPreknownEndpoint(t *testing.T) {
	key := tunnelTestKey(71)
	configuration, count, err := buildWireGuardPeerConfig(
		[]peerRecord{func() peerRecord {
			peer := tunnelTestPeer(peerStateOffline, key, "10.77.0.71", "")
			peer.QREnrollment = true
			return peer
		}()},
		tunnelTestKey(72),
	)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 || !strings.Contains(configuration, "public_key="+key+"\n") ||
		!strings.Contains(configuration, "allowed_ip=10.77.0.71/32\n") || strings.Contains(configuration, "endpoint=") {
		t.Fatalf("approved endpoint-less peer configuration = %q, count=%d", configuration, count)
	}
}

func TestBuildWireGuardDeviceConfigSkipsPeersWithoutEndpoint(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	peer := tunnelTestPeer(peerStateOffline, tunnelTestKey(15), "10.77.0.6", "")
	configuration, count, err := buildWireGuardDeviceConfig(&identity, []peerRecord{peer})
	if err != nil {
		t.Fatal(err)
	}
	if count != 0 || !strings.Contains(configuration, "private_key=") || !strings.Contains(configuration, "listen_port=0") || strings.Contains(configuration, "public_key=") {
		t.Fatalf("peer without endpoint produced a data-plane config: count=%d config=%q", count, configuration)
	}
}

func TestBuildWireGuardPeerConfigUsesSelectedEndpointCandidate(t *testing.T) {
	key := tunnelTestKey(26)
	peer := tunnelTestPeer(peerStateOffline, key, "10.77.0.26", "192.168.10.26:51820")
	peer.Candidates = append(peer.Candidates, peerInvitationCandidate{Kind: 0, Endpoint: "8.8.4.4:51821"})
	configuration, count, err := buildWireGuardPeerConfigWithSelections([]peerRecord{peer}, tunnelTestKey(27), map[string]int{key: 1})
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 || !strings.Contains(configuration, "endpoint=8.8.4.4:51821\n") || strings.Contains(configuration, "endpoint=192.168.10.26:51820\n") {
		t.Fatalf("selected endpoint was not applied: count=%d config=%q", count, configuration)
	}
	configuration, count, err = buildWireGuardPeerConfigWithSelections([]peerRecord{peer}, tunnelTestKey(27), map[string]int{key: 99})
	if err != nil || count != 1 || !strings.Contains(configuration, "endpoint=192.168.10.26:51820\n") {
		t.Fatalf("invalid selection fallback = count %d, config %q, err %v", count, configuration, err)
	}
}

func TestPeerManagerTunnelSnapshotExcludesPendingAndRevokedAndCopiesCandidates(t *testing.T) {
	manager := &peerManager{store: peerStore{Peers: []peerRecord{
		tunnelTestPeer(peerStatePending, tunnelTestKey(21), "10.77.0.21", "192.168.10.21:51820"),
		tunnelTestPeer(peerStateOffline, tunnelTestKey(22), "10.77.0.22", "192.168.10.22:51820"),
		tunnelTestPeer(peerStateEnrolled, tunnelTestKey(23), "10.77.0.23", "192.168.10.23:51820"),
		tunnelTestPeer(peerStateRevoked, tunnelTestKey(24), "10.77.0.24", "192.168.10.24:51820"),
	}}}
	snapshot := manager.TunnelPeers()
	if len(snapshot) != 2 || snapshot[0].State == peerStatePending || snapshot[0].State == peerStateRevoked || snapshot[1].State == peerStatePending || snapshot[1].State == peerStateRevoked {
		t.Fatalf("tunnel peer snapshot included unauthorized records: %#v", snapshot)
	}
	snapshot[0].Candidates[0].Endpoint = "192.168.10.99:51820"
	if manager.store.Peers[1].Candidates[0].Endpoint == "192.168.10.99:51820" {
		t.Fatal("tunnel peer snapshot shares mutable candidate storage with the peer manager")
	}
}

func TestTunnelSessionStartsListenOnlyWithoutPeerEndpoint(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	manager, _ := testUserPeerManager(t)
	addApprovedTunnelPeer(t, manager, &identity, 19, "", time.Now())
	created := 0
	bind := bindtest.NewChannelBinds()[0]
	session := newTunnelSession(manager, func(string, int) (tun.Device, error) {
		created++
		return tuntest.NewChannelTUN().TUN(), nil
	}, func(tunDevice tun.Device) *device.Device {
		return device.NewDevice(tunDevice, bind, device.NewLogger(device.LogLevelSilent, ""))
	})
	if err := session.Start(&identity); err != nil {
		t.Fatalf("start listen-only tunnel without endpoint: %v", err)
	}
	if created != 1 {
		t.Fatalf("TUN factory called %d times, want one listen-only adapter", created)
	}
	state, configured, lastError := session.Status()
	if state != "running" || configured != 0 || lastError != "" {
		t.Fatalf("session status = %q/%d/%q, want running/0/empty", state, configured, lastError)
	}
	if err := session.Stop(); err != nil {
		t.Fatalf("stop listen-only tunnel: %v", err)
	}
}

func TestTunnelSessionStartsAndStopsInMemoryWithoutWindowsAdapter(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	manager, _ := testUserPeerManager(t)
	addApprovedTunnelPeer(t, manager, &identity, 20, "192.168.10.20:51820", time.Now())
	channelTUN := tuntest.NewChannelTUN()
	bind := bindtest.NewChannelBinds()[0]
	created := 0
	session := newTunnelSession(manager, func(name string, mtu int) (tun.Device, error) {
		created++
		if name != localNetTunnelName || mtu != localNetTunnelMTU {
			t.Fatalf("unexpected TUN request: name=%q mtu=%d", name, mtu)
		}
		return channelTUN.TUN(), nil
	}, func(tunDevice tun.Device) *device.Device {
		return device.NewDevice(tunDevice, bind, device.NewLogger(device.LogLevelSilent, ""))
	})
	if err := session.Start(&identity); err != nil {
		t.Fatalf("start in-memory tunnel session: %v", err)
	}
	if created != 1 {
		t.Fatalf("TUN factory calls = %d, want 1", created)
	}
	if manager.handshakeSource == nil {
		t.Fatal("running session did not attach the authenticated handshake source")
	}
	state, configured, lastError := session.Status()
	if state != "running" || configured != 1 || lastError != "" {
		t.Fatalf("running status = %q/%d/%q", state, configured, lastError)
	}
	if err := session.Start(&identity); err != errTunnelAlreadyRunning {
		t.Fatalf("second start error = %v, want already-running", err)
	}
	if err := session.Stop(); err != nil {
		t.Fatalf("stop in-memory tunnel session: %v", err)
	}
	if manager.handshakeSource != nil {
		t.Fatal("stopped session left a handshake source attached")
	}
	state, configured, lastError = session.Status()
	if state != "stopped" || configured != 0 || lastError != "" {
		t.Fatalf("stopped status = %q/%d/%q", state, configured, lastError)
	}
}

func TestTunnelSessionReconcilePreservesApprovedAllowedIPThroughEnrollment(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	manager, _ := testUserPeerManager(t)
	now := time.Now()
	invitation := testPeerInvitation(uint64(now.Unix()))
	invitation.PublicKey = peerTestBytes32(18)
	invitation.Candidates = []pairingInvitationCandidate{{Kind: 0, Endpoint: netip.MustParseAddrPort("192.168.10.18:51820")}}
	shareCode, err := invitation.toShareCode()
	if err != nil {
		t.Fatal(err)
	}
	identityView := identity.controlView()
	peer, err := manager.Import(shareCode, testPeerStoreNetwork(), &identityView, uint64(now.Unix()))
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Approve(peer.DeviceID, peer.Fingerprint, uint64(now.Unix())); err != nil {
		t.Fatal(err)
	}

	channelTUN := tuntest.NewChannelTUN()
	session := newTunnelSession(manager, func(string, int) (tun.Device, error) {
		return channelTUN.TUN(), nil
	}, func(tunDevice tun.Device) *device.Device {
		return device.NewDevice(tunDevice, bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
	})
	if err := session.Start(&identity); err != nil {
		t.Fatalf("start approved peer session: %v", err)
	}
	defer session.Stop()
	state, err := session.engine.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(state, "allowed_ip=10.77.0.2/32") || manager.List()[0].State != peerStateOffline {
		t.Fatalf("approved peer did not retain its handshake-only route while remaining offline: state=%#v uapi=%s", manager.List(), state)
	}

	publicKey := hex.EncodeToString(invitation.PublicKey[:])
	manager.SetHandshakeSource(fixedAuthenticatedHandshake{publicKey: publicKey, when: now})
	promoted, err := session.Reconcile(now)
	if err != nil || promoted != 1 {
		t.Fatalf("authenticated reconciliation promoted %d peers, error=%v", promoted, err)
	}
	state, err = session.engine.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(state, "allowed_ip=10.77.0.2/32") || manager.TunnelPeers()[0].State != peerStateEnrolled {
		t.Fatalf("authenticated peer did not remain authorized after enrollment: state=%#v uapi=%s", manager.TunnelPeers(), state)
	}
}

func TestTunnelSessionReconcileDoesNotReapplyUnchangedPeerSnapshot(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	manager, _ := testUserPeerManager(t)
	peer := addApprovedTunnelPeer(t, manager, &identity, 28, "192.168.10.28:51820", time.Now())
	session := newTunnelSession(manager, func(string, int) (tun.Device, error) {
		return tuntest.NewChannelTUN().TUN(), nil
	}, func(tunDevice tun.Device) *device.Device {
		return device.NewDevice(tunDevice, bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
	})
	if err := session.Start(&identity); err != nil {
		t.Fatalf("start tunnel session: %v", err)
	}
	defer session.Stop()

	applyCalls := 0
	session.applyPeerConfig = func(engine *device.Device, configuration string) error {
		applyCalls++
		return engine.IpcSet(configuration)
	}
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := session.Reconcile(time.Now()); err != nil {
			t.Fatalf("unchanged reconciliation %d: %v", attempt, err)
		}
	}
	if applyCalls != 0 {
		t.Fatalf("unchanged reconciliation reapplied WireGuard peer snapshot %d times, want 0", applyCalls)
	}

	if err := session.DisconnectPeer(peer.DeviceID); err != nil {
		t.Fatalf("disconnect approved peer after unchanged reconciliations: %v", err)
	}
	if applyCalls != 1 {
		t.Fatalf("changed peer snapshot was applied %d times, want exactly 1", applyCalls)
	}
	if _, err := session.Reconcile(time.Now()); err != nil {
		t.Fatalf("reconcile after disconnect: %v", err)
	}
	if applyCalls != 1 {
		t.Fatalf("unchanged disconnected snapshot was reapplied; apply calls=%d, want 1", applyCalls)
	}
}

func TestTunnelSessionWithoutFactoryFailsClosed(t *testing.T) {
	session := newTunnelSession(nil, nil, nil)
	if err := session.Start(nil); err != errTunnelBackendMissing {
		t.Fatalf("start without TUN factory error = %v, want backend missing", err)
	}
	state, configured, lastError := session.Status()
	if state != "unavailable" || configured != 0 || lastError == "" {
		t.Fatalf("unavailable status = %q/%d/%q", state, configured, lastError)
	}
}

func TestTunnelSessionUsesJournaledTransactionalLifecycle(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	manager, _ := testUserPeerManager(t)
	addApprovedTunnelPeer(t, manager, &identity, 31, "192.168.10.31:51820", time.Now())

	journal := &runnerMemoryJournal{}
	resources := &fakeTunnelNetworkResources{}
	runner := newTestTunnelTransactionRunner(t, journal, resources)
	session := newTunnelSession(manager, nil, func(tunDevice tun.Device) *device.Device {
		return device.NewDevice(tunDevice, bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
	})
	session.transactionFactory = func() (*tunnelTransactionRunner, error) { return runner, nil }

	if err := session.Start(&identity); err != nil {
		t.Fatalf("start transactional tunnel session: %v", err)
	}
	if state, configured, lastError := session.Status(); state != "running" || configured != 1 || lastError != "" {
		t.Fatalf("transactional running status = %q/%d/%q", state, configured, lastError)
	}
	if persisted, ok := journal.Current(); !ok || persisted.Phase != transactionCommitted || !persisted.RouteOwned || !persisted.AddressOwned {
		t.Fatalf("tunnel Start did not commit its protected journal: %#v, %v", persisted, ok)
	}
	if err := session.Start(&identity); err != errTunnelAlreadyRunning {
		t.Fatalf("duplicate transactional Start error = %v, want already-running", err)
	}
	if err := session.Stop(); err != nil {
		t.Fatalf("stop transactional tunnel session: %v", err)
	}
	if state, configured, lastError := session.Status(); state != "stopped" || configured != 0 || lastError != "" {
		t.Fatalf("transactional stopped status = %q/%d/%q", state, configured, lastError)
	}
	if persisted, ok := journal.Current(); !ok || persisted.Phase != transactionRolledBack || persisted.RouteOwned || persisted.AddressOwned {
		t.Fatalf("tunnel Stop did not persist a complete rollback: %#v, %v", persisted, ok)
	}
	if resources.addressPresent || resources.routePresent {
		t.Fatal("transactional Stop left LocalNet-owned address or route present")
	}
	if err := session.Stop(); err != nil {
		t.Fatalf("idempotent transactional Stop: %v", err)
	}
}

func TestTunnelSessionSyncPeersRemovesRevokedPeersAndUpdatesConfiguredCount(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	manager, _ := testUserPeerManager(t)
	now := time.Now()
	first := addApprovedTunnelPeer(t, manager, &identity, 41, "192.168.10.41:51820", now)
	second := addApprovedTunnelPeer(t, manager, &identity, 42, "192.168.10.42:51820", now)

	session := newTunnelSession(manager, func(string, int) (tun.Device, error) {
		return tuntest.NewChannelTUN().TUN(), nil
	}, func(tunDevice tun.Device) *device.Device {
		return device.NewDevice(tunDevice, bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
	})
	if err := session.Start(&identity); err != nil {
		t.Fatalf("start tunnel session: %v", err)
	}
	defer session.Stop()

	if err := manager.Reject(first.DeviceID); err != nil {
		t.Fatalf("revoke first peer: %v", err)
	}
	if err := session.SyncPeers(); err != nil {
		t.Fatalf("sync after first peer revocation: %v", err)
	}
	state, err := session.engine.IpcGet()
	if err != nil {
		t.Fatalf("read WireGuard state after first revocation: %v", err)
	}
	if strings.Contains(state, "public_key="+tunnelTestKey(41)) || !strings.Contains(state, "public_key="+tunnelTestKey(42)) {
		t.Fatalf("WireGuard peer snapshot after first revocation is incorrect: %s", state)
	}
	if _, configured, _ := session.Status(); configured != 1 {
		t.Fatalf("configured peer count after first revocation = %d, want 1", configured)
	}

	if err := manager.Reject(second.DeviceID); err != nil {
		t.Fatalf("revoke second peer: %v", err)
	}
	if err := session.SyncPeers(); err != nil {
		t.Fatalf("sync after final peer revocation: %v", err)
	}
	state, err = session.engine.IpcGet()
	if err != nil {
		t.Fatalf("read WireGuard state after final revocation: %v", err)
	}
	if strings.Contains(state, "public_key=") {
		t.Fatalf("empty approved peer snapshot left peers configured: %s", state)
	}
	if _, configured, _ := session.Status(); configured != 0 {
		t.Fatalf("configured peer count after final revocation = %d, want 0", configured)
	}
}

func TestTunnelSessionSyncPeersIpcSetFailurePreservesConfiguredCount(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	manager, _ := testUserPeerManager(t)
	addApprovedTunnelPeer(t, manager, &identity, 43, "192.168.10.43:51820", time.Now())

	session := newTunnelSession(manager, func(string, int) (tun.Device, error) {
		return tuntest.NewChannelTUN().TUN(), nil
	}, func(tunDevice tun.Device) *device.Device {
		return device.NewDevice(tunDevice, bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
	})
	if err := session.Start(&identity); err != nil {
		t.Fatalf("start tunnel session: %v", err)
	}
	defer session.Stop()
	if _, configured, _ := session.Status(); configured != 1 {
		t.Fatalf("initial configured peer count = %d, want 1", configured)
	}

	session.engine.Close()
	if err := session.SyncPeers(); err == nil {
		t.Fatal("SyncPeers succeeded after the WireGuard engine was closed")
	}
	if _, configured, _ := session.Status(); configured != 1 {
		t.Fatalf("configured peer count after failed IpcSet = %d, want previous value 1", configured)
	}
}
