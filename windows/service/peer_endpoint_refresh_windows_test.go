//go:build windows

package main

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

type endpointHandshakeTestSource struct {
	key      string
	when     time.Time
	endpoint netip.AddrPort
	valid    bool
	err      error
}

func (source endpointHandshakeTestSource) LatestAuthenticatedHandshake(key string) (time.Time, bool, error) {
	return source.when, key == source.key, nil
}

func (source endpointHandshakeTestSource) LatestAuthenticatedPeerEndpoint(key string) (netip.AddrPort, time.Time, bool, error) {
	if key != source.key {
		return netip.AddrPort{}, time.Time{}, false, nil
	}
	return source.endpoint, source.when, source.valid, source.err
}

func newApprovedEndpointTestPeer(t *testing.T, manager *peerManager, now time.Time, candidates []pairingInvitationCandidate) controlPeerSummary {
	t.Helper()
	invitation := testPeerInvitation(uint64(now.Unix()))
	invitation.Candidates = append([]pairingInvitationCandidate(nil), candidates...)
	code, err := invitation.toShareCode()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := manager.Import(code, testPeerStoreNetwork(), testPeerStoreIdentity(), uint64(now.Unix()))
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Approve(peer.DeviceID, peer.Fingerprint, uint64(now.Unix())); err != nil {
		t.Fatal(err)
	}
	return peer
}

func endpointTestPeerKey(t *testing.T, manager *peerManager, deviceID string) string {
	t.Helper()
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	for _, peer := range manager.store.Peers {
		if peer.DeviceID == deviceID {
			return peer.PublicKey
		}
	}
	t.Fatalf("peer %s not found", deviceID)
	return ""
}

func TestPeerManagerPersistsAuthenticatedEndpointAndPreservesFallbacks(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	manager, directory := testUserPeerManager(t)
	candidates := make([]pairingInvitationCandidate, maxPairingCandidates)
	for index := range candidates {
		candidates[index] = pairingInvitationCandidate{Kind: 0, Endpoint: netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(index + 1)}), 51820)}
	}
	peer := newApprovedEndpointTestPeer(t, manager, now, candidates)
	key := endpointTestPeerKey(t, manager, peer.DeviceID)
	observed := candidates[5].Endpoint
	when := now.Add(-time.Second)
	manager.SetHandshakeSource(endpointHandshakeTestSource{key: key, when: when, endpoint: observed, valid: true})
	if promoted, err := manager.ReconcileAuthenticatedHandshakes(now); err != nil || promoted != 1 {
		t.Fatalf("reconcile promoted=%d err=%v", promoted, err)
	}
	stored := manager.TunnelPeers()[0]
	if stored.State != peerStateEnrolled || len(stored.Candidates) != maxPairingCandidates || stored.Candidates[0] != (peerInvitationCandidate{Kind: pairingCandidateServerReflexiveIPv4, Endpoint: observed.String()}) || stored.LastAuthenticatedHandshakeUnixNano != when.UnixNano() {
		t.Fatalf("authenticated endpoint promotion failed: %#v", stored)
	}
	for index := 1; index < len(stored.Candidates); index++ {
		if stored.Candidates[index].Endpoint == observed.String() {
			t.Fatal("observed endpoint remained duplicated among fallbacks")
		}
	}
	reloaded, err := loadPeerManagerAt(directory, readUserPeerStore, replaceUserStateFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.TunnelPeers()[0]; got.LastAuthenticatedHandshakeUnixNano != when.UnixNano() || got.Candidates[0] != stored.Candidates[0] {
		t.Fatalf("endpoint observation did not survive reload: %#v", got)
	}
}

func TestPeerManagerRefreshesEnrolledPeerAndRejectsHandshakeRegression(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	manager, _ := testUserPeerManager(t)
	peer := newApprovedEndpointTestPeer(t, manager, now, []pairingInvitationCandidate{
		{Kind: pairingCandidateLocalIPv4, Endpoint: netip.MustParseAddrPort("192.168.10.2:51820")},
	})
	key := endpointTestPeerKey(t, manager, peer.DeviceID)
	firstTime := now.Add(-20 * time.Second)
	firstEndpoint := netip.MustParseAddrPort("8.8.8.8:62000")
	manager.SetHandshakeSource(endpointHandshakeTestSource{key: key, when: firstTime, endpoint: firstEndpoint, valid: true})
	if promoted, err := manager.ReconcileAuthenticatedHandshakes(now); err != nil || promoted != 1 {
		t.Fatalf("initial reconcile promoted=%d err=%v", promoted, err)
	}

	secondTime := now.Add(-10 * time.Second)
	secondEndpoint := netip.MustParseAddrPort("9.9.9.9:62001")
	manager.SetHandshakeSource(endpointHandshakeTestSource{key: key, when: secondTime, endpoint: secondEndpoint, valid: true})
	if promoted, err := manager.ReconcileAuthenticatedHandshakes(now); err != nil || promoted != 0 {
		t.Fatalf("enrolled peer refresh promoted=%d err=%v", promoted, err)
	}
	stored := manager.TunnelPeers()[0]
	if stored.State != peerStateEnrolled || stored.LastAuthenticatedHandshakeUnixNano != secondTime.UnixNano() || stored.Candidates[0] != (peerInvitationCandidate{Kind: pairingCandidateServerReflexiveIPv4, Endpoint: secondEndpoint.String()}) {
		t.Fatalf("newer authenticated endpoint did not refresh enrolled peer: %#v", stored)
	}

	manager.SetHandshakeSource(endpointHandshakeTestSource{key: key, when: firstTime, endpoint: firstEndpoint, valid: true})
	if promoted, err := manager.ReconcileAuthenticatedHandshakes(now); err != nil || promoted != 0 {
		t.Fatalf("regressing reconcile promoted=%d err=%v", promoted, err)
	}
	stored = manager.TunnelPeers()[0]
	if stored.LastAuthenticatedHandshakeUnixNano != secondTime.UnixNano() || stored.Candidates[0].Endpoint != secondEndpoint.String() {
		t.Fatalf("older handshake regressed persisted endpoint: %#v", stored)
	}
}

func TestPeerManagerDoesNotRefreshPendingPeer(t *testing.T) {
	now := time.Now()
	manager, _ := testUserPeerManager(t)
	invitation := testPeerInvitation(uint64(now.Unix()))
	code, err := invitation.toShareCode()
	if err != nil {
		t.Fatal(err)
	}
	pending, err := manager.Import(code, testPeerStoreNetwork(), testPeerStoreIdentity(), uint64(now.Unix()))
	if err != nil {
		t.Fatal(err)
	}
	endpoint := netip.MustParseAddrPort("8.8.8.8:62000")
	manager.SetHandshakeSource(endpointHandshakeTestSource{
		key: endpointTestPeerKey(t, manager, pending.DeviceID), when: now.Add(-time.Second), endpoint: endpoint, valid: true,
	})
	if promoted, err := manager.ReconcileAuthenticatedHandshakes(now); err != nil || promoted != 0 {
		t.Fatalf("pending peer reconcile promoted=%d err=%v", promoted, err)
	}
	stored := manager.store.Peers[0]
	if stored.State != peerStatePending || len(stored.Candidates) != 0 || stored.LastAuthenticatedHandshakeUnixNano != 0 {
		t.Fatalf("pending peer was refreshed before approval: %#v", stored)
	}
}

func TestPeerManagerIgnoresStaleFutureAndInvalidAuthenticatedEndpoints(t *testing.T) {
	for _, test := range []struct {
		name     string
		when     func(time.Time) time.Time
		endpoint string
	}{
		{name: "zero", when: func(time.Time) time.Time { return time.Time{} }, endpoint: "8.8.8.8:62000"},
		{name: "stale", when: func(now time.Time) time.Time { return now.Add(-peerHandshakeFreshFor - time.Second) }, endpoint: "8.8.8.8:62000"},
		{name: "future", when: func(now time.Time) time.Time { return now.Add(time.Second) }, endpoint: "8.8.8.8:62000"},
		{name: "loopback", when: func(now time.Time) time.Time { return now.Add(-time.Second) }, endpoint: "127.0.0.1:62000"},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := time.Now()
			manager, _ := testUserPeerManager(t)
			original := []pairingInvitationCandidate{{Kind: 0, Endpoint: netip.MustParseAddrPort("192.168.1.2:51820")}}
			peer := newApprovedEndpointTestPeer(t, manager, now, original)
			manager.SetHandshakeSource(endpointHandshakeTestSource{key: endpointTestPeerKey(t, manager, peer.DeviceID), when: test.when(now), endpoint: netip.MustParseAddrPort(test.endpoint), valid: true})
			if _, err := manager.ReconcileAuthenticatedHandshakes(now); err == nil && test.name == "loopback" {
				t.Fatal("invalid loopback endpoint was accepted")
			} else if err != nil && test.name != "loopback" {
				t.Fatal(err)
			}
			stored := manager.TunnelPeers()[0]
			if len(stored.Candidates) != 1 || stored.Candidates[0] != (peerInvitationCandidate{Kind: original[0].Kind, Endpoint: original[0].Endpoint.String()}) || stored.LastAuthenticatedHandshakeUnixNano != 0 {
				t.Fatalf("stale/future/invalid endpoint changed peer state: %#v", stored)
			}
		})
	}
}

func TestPeerManagerEndpointWriteFailureDoesNotCommitMemoryOrDisk(t *testing.T) {
	now := time.Now()
	manager, directory := testUserPeerManager(t)
	original := []pairingInvitationCandidate{{Kind: 0, Endpoint: netip.MustParseAddrPort("192.168.1.2:51820")}}
	peer := newApprovedEndpointTestPeer(t, manager, now, original)
	manager.SetHandshakeSource(endpointHandshakeTestSource{key: endpointTestPeerKey(t, manager, peer.DeviceID), when: now.Add(-time.Second), endpoint: netip.MustParseAddrPort("8.8.8.8:62000"), valid: true})
	manager.writeState = func(string, []byte) error { return errors.New("simulated peer store failure") }
	if _, err := manager.ReconcileAuthenticatedHandshakes(now); err == nil {
		t.Fatal("expected peer store write failure")
	}
	stored := manager.TunnelPeers()[0]
	if stored.State != peerStateOffline || len(stored.Candidates) != 1 || stored.Candidates[0] != (peerInvitationCandidate{Kind: original[0].Kind, Endpoint: original[0].Endpoint.String()}) || stored.LastAuthenticatedHandshakeUnixNano != 0 {
		t.Fatalf("failed persistence partially committed memory: %#v", stored)
	}
	reloaded, err := loadPeerManagerAt(directory, readUserPeerStore, replaceUserStateFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.TunnelPeers()[0]; got.State != peerStateOffline || len(got.Candidates) != 1 || got.Candidates[0] != (peerInvitationCandidate{Kind: original[0].Kind, Endpoint: original[0].Endpoint.String()}) {
		t.Fatalf("failed persistence changed durable state: %#v", got)
	}
}
