package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func validPairingCodeBytes() []byte {
	data := make([]byte, pairingInvitationHeader)
	copy(data[:4], "LNPI")
	data[4] = pairingInvitationVersion
	for index := 5; index < 21; index++ {
		data[index] = 1
	}
	for index := 21; index < 37; index++ {
		data[index] = 2
	}
	for index := 37; index < 69; index++ {
		data[index] = 3
	}
	copy(data[69:73], []byte{10, 203, 0, 0})
	data[73] = 24
	copy(data[74:78], []byte{10, 203, 0, 2})
	binary.BigEndian.PutUint64(data[78:86], 2_000_000_000)
	for index := 86; index < 102; index++ {
		data[index] = 9
	}
	data[102] = 0
	return data
}

func pairingCode(data []byte) string {
	return pairingInvitationPrefix + hex.EncodeToString(data)
}

func framedJSON(t *testing.T, path string) []byte {
	t.Helper()
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	payload = []byte(strings.TrimSpace(string(payload)))
	frame := make([]byte, len(payload)+4)
	binary.LittleEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	return frame
}

func TestControlRequestDecodesRustGoldenFixture(t *testing.T) {
	request, err := decodeControlRequest(framedJSON(t, "..\\..\\protocol\\control-v1-get-status.request.json"))
	if err != nil {
		t.Fatal(err)
	}
	if request.Version != 1 || request.RequestID != 7 || request.Command.Op != "get_status" {
		t.Fatalf("unexpected decoded request: %#v", request)
	}
}

func TestControlIdentityRequestDecodesRustGoldenFixture(t *testing.T) {
	request, err := decodeControlRequest(framedJSON(t, "..\\..\\protocol\\control-v1-get-identity.request.json"))
	if err != nil {
		t.Fatal(err)
	}
	if request.Version != 1 || request.RequestID != 8 || request.Command.Op != "get_identity" {
		t.Fatalf("unexpected decoded identity request: %#v", request)
	}
}

func TestQRControlOptionalSTUN(t *testing.T) {
	server := "8.8.8.8:3478"
	request := controlRequest{Version: 1, RequestID: 17, Command: controlCommand{Op: "create_qr_enrollment_offer", STUNServer: &server}}
	if err := validateControlRequest(request); err != nil {
		t.Fatal(err)
	}
	for _, server = range []string{"localhost:3478", "127.0.0.1:3478", "8.8.8.8:0"} {
		if validateControlRequest(request) == nil {
			t.Fatalf("accepted %q", server)
		}
	}
	server = "8.8.8.8:3478"
	request.Command.DeviceID = &server
	if validateControlRequest(request) == nil {
		t.Fatal("accepted unrelated field on QR request")
	}
}

func TestControlCreateQREnrollmentOfferDecodesRustGoldenFixture(t *testing.T) {
	request, err := decodeControlRequest(framedJSON(t, "..\\..\\protocol\\control-v1-create-qr-enrollment-offer.request.json"))
	if err != nil {
		t.Fatal(err)
	}
	if request.Version != 1 || request.RequestID != 16 || request.Command.Op != "create_qr_enrollment_offer" {
		t.Fatalf("unexpected decoded QR enrollment request: %#v", request)
	}
}

func TestControlNetworkRequestsDecodeRustGoldenFixtures(t *testing.T) {
	for _, test := range []struct {
		path      string
		requestID uint64
		op        string
	}{
		{"..\\..\\protocol\\control-v1-get-network.request.json", 9, "get_network"},
		{"..\\..\\protocol\\control-v1-create-network.request.json", 10, "create_network"},
	} {
		request, err := decodeControlRequest(framedJSON(t, test.path))
		if err != nil {
			t.Fatalf("decode %s: %v", test.path, err)
		}
		if request.Version != 1 || request.RequestID != test.requestID || request.Command.Op != test.op {
			t.Errorf("unexpected request for %s: %#v", test.path, request)
		}
	}
}

func TestControlResponseMatchesRustGoldenFixture(t *testing.T) {
	frame, err := encodeStatusResponse(7, controlServiceStatus{
		State:            "ready",
		Adapter:          "down",
		ConnectedPeers:   0,
		PendingApprovals: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	expected := framedJSON(t, "..\\..\\protocol\\control-v1-status.response.json")
	if string(frame) != string(expected) {
		t.Fatalf("response differs from shared fixture\nactual:   %s\nexpected: %s", frame[4:], expected[4:])
	}
}

func TestControlIdentityResponseMatchesRustGoldenFixture(t *testing.T) {
	frame, err := encodeIdentityResponse(8, controlIdentityData{
		DeviceID:    strings.Repeat("01", 16),
		PublicKey:   strings.Repeat("03", 32),
		Fingerprint: "aabbccddeeff00112233445566778899",
	})
	if err != nil {
		t.Fatal(err)
	}
	expected := framedJSON(t, "..\\..\\protocol\\control-v1-identity.response.json")
	if string(frame) != string(expected) {
		t.Fatalf("identity response differs from shared fixture\nactual: %s\nexpected: %s", frame[4:], expected[4:])
	}
}

func TestControlNetworkResponseMatchesRustGoldenFixture(t *testing.T) {
	frame, err := encodeNetworkResponse(9, controlNetworkData{
		NetworkID:        strings.Repeat("01", 16),
		OverlayPrefix:    "10.77.0.0/24",
		LocalOverlayIPv4: "10.77.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	expected := framedJSON(t, "..\\..\\protocol\\control-v1-network.response.json")
	if !bytes.Equal(frame, expected) {
		t.Fatalf("network response differs from shared fixture\nactual: %s\nexpected: %s", frame[4:], expected[4:])
	}
}

func TestControlNetworkResponseRejectsInvalidConfiguration(t *testing.T) {
	valid := controlNetworkData{
		NetworkID:        strings.Repeat("01", 16),
		OverlayPrefix:    "10.77.0.0/24",
		LocalOverlayIPv4: "10.77.0.1",
	}
	invalid := []controlNetworkData{
		{OverlayPrefix: valid.OverlayPrefix, LocalOverlayIPv4: valid.LocalOverlayIPv4},
		{NetworkID: valid.NetworkID, OverlayPrefix: "8.8.8.0/24", LocalOverlayIPv4: "8.8.8.1"},
		{NetworkID: valid.NetworkID, OverlayPrefix: valid.OverlayPrefix, LocalOverlayIPv4: "10.77.0.0"},
		{NetworkID: valid.NetworkID, OverlayPrefix: valid.OverlayPrefix, LocalOverlayIPv4: "10.77.0.255"},
		{NetworkID: valid.NetworkID, OverlayPrefix: valid.OverlayPrefix, LocalOverlayIPv4: "10.77.1.1"},
		{NetworkID: valid.NetworkID, OverlayPrefix: "10.77.0.1/24", LocalOverlayIPv4: "10.77.0.2"},
	}
	for index, network := range invalid {
		if _, err := encodeNetworkResponse(9, network); err == nil {
			t.Errorf("invalid network configuration %d was accepted", index)
		}
	}
}

func TestControlIdentityResponseRejectsInvalidMetadata(t *testing.T) {
	valid := controlIdentityData{
		DeviceID:    strings.Repeat("01", 16),
		PublicKey:   strings.Repeat("03", 32),
		Fingerprint: "aabbccddeeff00112233445566778899",
	}
	invalid := []controlIdentityData{
		{PublicKey: valid.PublicKey, Fingerprint: valid.Fingerprint},
		{DeviceID: valid.DeviceID, Fingerprint: valid.Fingerprint},
		{DeviceID: valid.DeviceID, PublicKey: valid.PublicKey, Fingerprint: "not-a-fingerprint"},
	}
	publicAddress := "8.8.8.8"
	invalid = append(invalid, controlIdentityData{
		DeviceID: valid.DeviceID, PublicKey: valid.PublicKey, Fingerprint: valid.Fingerprint, OverlayIPv4: &publicAddress,
	})
	for index, identity := range invalid {
		if _, err := encodeIdentityResponse(8, identity); err == nil {
			t.Errorf("invalid identity metadata %d was accepted", index)
		}
	}
}

func TestControlHandlerReturnsLocalIdentity(t *testing.T) {
	handler := serviceControlHandler{identity: &controlIdentityData{
		DeviceID:    strings.Repeat("01", 16),
		PublicKey:   strings.Repeat("03", 32),
		Fingerprint: "aabbccddeeff00112233445566778899",
	}}
	request := controlRequest{
		Version:   1,
		RequestID: 8,
		Command:   controlCommand{Op: "get_identity"},
	}
	actual, err := handler.HandleControlRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	expected := framedJSON(t, "..\\..\\protocol\\control-v1-identity.response.json")
	if string(actual) != string(expected) {
		t.Fatalf("handler identity response differs from fixture\nactual: %s\nexpected: %s", actual[4:], expected[4:])
	}
}

type fakeNetworkProvider struct {
	network   controlNetworkData
	exists    bool
	createErr error
}

func (provider *fakeNetworkProvider) Get() (controlNetworkData, bool) {
	return provider.network, provider.exists
}

func (provider *fakeNetworkProvider) Create() (controlNetworkData, error) {
	if provider.createErr != nil {
		return controlNetworkData{}, provider.createErr
	}
	if provider.exists {
		return controlNetworkData{}, errNetworkAlreadyExists
	}
	provider.exists = true
	return provider.network, nil
}

func TestControlHandlerGetsAndCreatesNetwork(t *testing.T) {
	data := controlNetworkData{
		NetworkID:        strings.Repeat("01", 16),
		OverlayPrefix:    "10.77.0.0/24",
		LocalOverlayIPv4: "10.77.0.1",
	}
	provider := &fakeNetworkProvider{network: data, exists: true}
	handler := serviceControlHandler{network: provider}

	getResponse, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 9, Command: controlCommand{Op: "get_network"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if expected := framedJSON(t, "..\\..\\protocol\\control-v1-network.response.json"); !bytes.Equal(getResponse, expected) {
		t.Fatalf("get_network response differs from fixture\nactual: %s\nexpected: %s", getResponse[4:], expected[4:])
	}

	createProvider := &fakeNetworkProvider{network: data}
	createHandler := serviceControlHandler{network: createProvider}
	createResponse, err := createHandler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 10, Command: controlCommand{Op: "create_network"},
	})
	if err != nil {
		t.Fatal(err)
	}
	expectedCreate, err := encodeNetworkResponse(10, createProvider.network)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(createResponse, expectedCreate) {
		t.Fatal("create_network did not return the persisted network data")
	}
}

func TestControlHandlerCreatesVersion2PairingInvitation(t *testing.T) {
	network := testPeerStoreNetwork()
	identity := testPeerStoreIdentity()
	provider := &fakeNetworkProvider{network: network, exists: true}
	handler := serviceControlHandler{identity: identity, network: provider}
	lifetime := uint16(600)
	frame, err := handler.HandleControlRequest(controlRequest{
		Version:   1,
		RequestID: 31,
		Command:   controlCommand{Op: "create_invitation", LifetimeSeconds: &lifetime},
	})
	if err != nil {
		t.Fatal(err)
	}
	var response struct {
		Version   uint8  `json:"version"`
		RequestID uint64 `json:"request_id"`
		Result    struct {
			Status string `json:"status"`
			Data   struct {
				Kind          string `json:"kind"`
				ShareCode     string `json:"share_code"`
				ExpiresAtUnix uint64 `json:"expires_at_unix"`
			} `json:"data"`
		} `json:"result"`
	}
	if err := json.Unmarshal(frame[4:], &response); err != nil {
		t.Fatal(err)
	}
	if response.RequestID != 31 || response.Result.Status != "ok" || response.Result.Data.Kind != "pairing_invitation" {
		t.Fatalf("unexpected invitation response: %#v", response)
	}
	invitation, err := decodePairingInvitationShareCode(response.Result.Data.ShareCode)
	if err != nil {
		t.Fatal(err)
	}
	if invitation.ExpiresAt != response.Result.Data.ExpiresAtUnix || invitation.ExpiresAt < uint64(time.Now().Unix())+590 {
		t.Fatalf("invitation expiry is inconsistent: %#v", invitation)
	}
	if invitation.DeviceID != peerTestBytes16(9) || invitation.PublicKey != peerTestBytes32(8) {
		t.Fatalf("invitation does not contain local public identity: %#v", invitation)
	}
}

func TestControlHandlerRequiresRunningTunnelForExplicitSTUNInvitation(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	identityView := identity.controlView()
	network, _ := testUserNetworkManager(t)
	if _, err := network.Create(); err != nil {
		t.Fatal(err)
	}
	lifetime := uint16(600)
	server := "8.8.8.8:3478"
	handler := serviceControlHandler{identity: &identityView, network: network}
	response, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 73,
		Command: controlCommand{Op: "create_invitation", LifetimeSeconds: &lifetime, STUNServer: &server},
	})
	if err != nil || !bytes.Contains(response, []byte(`"code":"not_ready"`)) || !bytes.Contains(response, []byte("start the tunnel")) {
		t.Fatalf("explicit STUN invitation without a running tunnel should fail closed: %s, %v", response, err)
	}
}

func TestRFC1918PrefixRequiresBothNetworkAndBroadcastInsidePrivateRange(t *testing.T) {
	for _, test := range []struct {
		prefix string
		valid  bool
	}{
		{prefix: "10.0.0.0/8", valid: true},
		{prefix: "172.16.0.0/12", valid: true},
		{prefix: "192.168.0.0/16", valid: true},
		{prefix: "172.16.0.0/8", valid: false},
		{prefix: "192.168.0.0/15", valid: false},
		{prefix: "10.0.0.0/7", valid: false},
	} {
		t.Run(test.prefix, func(t *testing.T) {
			prefix := netip.MustParsePrefix(test.prefix)
			if got := isRFC1918Prefix(prefix); got != test.valid {
				t.Fatalf("isRFC1918Prefix(%s) = %v, want %v", prefix, got, test.valid)
			}
		})
	}
}

func TestControlHandlerJoinsNetworkAndImportsHostAsPendingPeer(t *testing.T) {
	now := uint64(time.Now().Unix())
	networkManager, _ := testUserNetworkManager(t)
	peerManager, _ := testUserPeerManager(t)
	identity := testPeerStoreIdentity()
	invitation := testPeerInvitation(now)
	shareCode, err := invitation.toShareCode()
	if err != nil {
		t.Fatal(err)
	}
	handler := serviceControlHandler{identity: identity, network: networkManager, peers: peerManager}
	response, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 37,
		Command: controlCommand{Op: "join_network", ShareCode: &shareCode},
	})
	if err != nil || !bytes.Contains(response, []byte(`"state":"pending_approval"`)) {
		t.Fatalf("join did not import the host as a pending peer: %s, %v", response, err)
	}
	joined, ok := networkManager.Get()
	if !ok || joined.NetworkID != hex.EncodeToString(invitation.NetworkID[:]) || joined.LocalOverlayIPv4 != "10.77.0.1" {
		t.Fatalf("join did not persist the expected local network: %#v, %v", joined, ok)
	}
}

func TestControlHandlerRollsBackJoinedNetworkWhenPeerImportFails(t *testing.T) {
	now := uint64(time.Now().Unix())
	peerManager, _ := testUserPeerManager(t)
	network := testPeerStoreNetwork()
	identity := testPeerStoreIdentity()
	invitation := testPeerInvitation(now)
	shareCode, err := invitation.toShareCode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peerManager.Import(shareCode, network, identity, now); err != nil {
		t.Fatal(err)
	}
	networkManager, directory := testUserNetworkManager(t)
	handler := serviceControlHandler{identity: identity, network: networkManager, peers: peerManager}
	response, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 38,
		Command: controlCommand{Op: "join_network", ShareCode: &shareCode},
	})
	if err != nil || !bytes.Contains(response, []byte(`"code":"conflict"`)) {
		t.Fatalf("replayed host invitation should reject join: %s, %v", response, err)
	}
	if _, ok := networkManager.Get(); ok {
		t.Fatal("failed peer import left a joined network in memory")
	}
	if _, err := os.Stat(filepath.Join(directory, "network.dpapi")); !os.IsNotExist(err) {
		t.Fatalf("failed peer import did not roll back network persistence: %v", err)
	}
}

func TestControlHandlerImportsListsApprovesAndRequiresLiveTunnelForConnect(t *testing.T) {
	now := uint64(time.Now().Unix())
	manager, _ := testUserPeerManager(t)
	provider := &fakeNetworkProvider{network: testPeerStoreNetwork(), exists: true}
	identity := testPeerStoreIdentity()
	handler := serviceControlHandler{identity: identity, network: provider, peers: manager}
	shareCode, err := testPeerInvitation(now).toShareCode()
	if err != nil {
		t.Fatal(err)
	}
	importResponse, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 32,
		Command: controlCommand{Op: "import_pairing_invitation", ShareCode: &shareCode},
	})
	if err != nil {
		t.Fatal(err)
	}
	var peersResponse struct {
		Result struct {
			Status string `json:"status"`
			Data   struct {
				Kind  string               `json:"kind"`
				Peers []controlPeerSummary `json:"peers"`
			} `json:"data"`
		} `json:"result"`
	}
	if err := json.Unmarshal(importResponse[4:], &peersResponse); err != nil {
		t.Fatal(err)
	}
	if peersResponse.Result.Status != "ok" || peersResponse.Result.Data.Kind != "peers" || len(peersResponse.Result.Data.Peers) != 1 {
		t.Fatalf("import did not return one pending peer: %#v", peersResponse)
	}
	pending := peersResponse.Result.Data.Peers[0]
	if pending.State != peerStatePending {
		t.Fatalf("imported peer was not left pending approval: %#v", pending)
	}
	replayResponse, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 33,
		Command: controlCommand{Op: "import_pairing_invitation", ShareCode: &shareCode},
	})
	if err != nil || !bytes.Contains(replayResponse, []byte(`"code":"conflict"`)) {
		t.Fatalf("replayed invitation did not return a conflict: %s, %v", replayResponse, err)
	}

	deviceID := pending.DeviceID
	fingerprint := pending.Fingerprint
	wrongFingerprint := "0000000000000000"
	wrongResponse, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 34,
		Command: controlCommand{Op: "approve_peer", DeviceID: &deviceID, Fingerprint: &wrongFingerprint},
	})
	if err != nil || !bytes.Contains(wrongResponse, []byte(`"code":"unauthorized"`)) {
		t.Fatalf("wrong fingerprint was not rejected: %s, %v", wrongResponse, err)
	}
	approved, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 35,
		Command: controlCommand{Op: "approve_peer", DeviceID: &deviceID, Fingerprint: &fingerprint},
	})
	if err != nil || !bytes.Contains(approved, []byte(`"state":"offline"`)) {
		t.Fatalf("owner approval did not move peer to offline/approved state: %s, %v", approved, err)
	}
	connect, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 36,
		Command: controlCommand{Op: "connect_peer", DeviceID: &deviceID},
	})
	if err != nil || !bytes.Contains(connect, []byte(`"code":"not_ready"`)) {
		t.Fatalf("connect without a live tunnel must report not_ready: %s, %v", connect, err)
	}
}

func TestControlHandlerConnectsAndDisconnectsApprovedPeer(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	manager, _ := testUserPeerManager(t)
	peer := addApprovedTunnelPeer(t, manager, &identity, 91, "192.168.10.91:51820", time.Now())
	sender := &fakePeerPunchSender{}
	tunnel := newTunnelSession(manager, func(string, int) (tun.Device, error) {
		return tuntest.NewChannelTUN().TUN(), nil
	}, func(tunDevice tun.Device) *device.Device {
		return device.NewDevice(tunDevice, bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
	})
	tunnel.localOverlayIPv4 = netip.MustParseAddr("10.77.0.1")
	tunnel.punchSender = sender
	if err := tunnel.Start(&identity); err != nil {
		t.Fatalf("start in-memory tunnel: %v", err)
	}
	defer tunnel.Stop()
	identityView := identity.controlView()
	handler := serviceControlHandler{identity: &identityView, peers: manager, tunnel: tunnel}
	manager.SetHandshakeSource(fixedAuthenticatedHandshake{publicKey: tunnelTestKey(91)})
	deviceID := peer.DeviceID
	for _, operation := range []string{"disconnect_peer", "connect_peer"} {
		response, err := handler.HandleControlRequest(controlRequest{
			Version: 1, RequestID: 100, Command: controlCommand{Op: operation, DeviceID: &deviceID},
		})
		if err != nil || !bytes.Contains(response, []byte(`"status":"ok"`)) || !bytes.Contains(response, []byte(`"kind":"peers"`)) {
			t.Fatalf("%s failed for an approved peer: %s, %v", operation, response, err)
		}
		state, err := tunnel.engine.IpcGet()
		if err != nil {
			t.Fatal(err)
		}
		containsPeer := bytes.Contains([]byte(state), []byte("public_key="+tunnelTestKey(91)))
		if (operation == "connect_peer") != containsPeer {
			t.Fatalf("%s produced unexpected WireGuard peer state: %s", operation, state)
		}
	}
	if len(sender.calls) != 2 {
		t.Fatalf("expected one initial and one explicit connect probe, got %d", len(sender.calls))
	}
}

func TestControlHandlerStartTunnelFailsClosedWithoutWindowsBackend(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	tunnel := newTunnelSession(nil, nil, nil)
	handler := serviceControlHandler{
		localIdentity: &identity,
		tunnel:        tunnel,
		recovery:      networkRecoveryGate{state: networkRecoveryClean},
	}
	response, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 91, Command: controlCommand{Op: "start_tunnel"},
	})
	if err != nil || !bytes.Contains(response, []byte(`"code":"not_ready"`)) {
		t.Fatalf("start_tunnel must report backend unavailable: %s, %v", response, err)
	}
	state, _, lastError := tunnel.Status()
	if state != "unavailable" || lastError != errTunnelBackendMissing.Error() {
		t.Fatalf("unexpected fail-closed tunnel state: %q, %q", state, lastError)
	}
	status, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 92, Command: controlCommand{Op: "get_status"},
	})
	if err != nil || !bytes.Contains(status, []byte(`"adapter":"not_created"`)) {
		t.Fatalf("status must not claim an adapter exists: %s, %v", status, err)
	}
	stopped, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 93, Command: controlCommand{Op: "stop_tunnel"},
	})
	if err != nil || !bytes.Contains(stopped, []byte(`"kind":"operation_accepted"`)) {
		t.Fatalf("stopping an inactive session should be idempotent: %s, %v", stopped, err)
	}
}

func TestControlHandlerIncludesActionableTunnelStartFailure(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	peers, _ := testUserPeerManager(t)
	tunnel := newTunnelSession(peers, func(string, int) (tun.Device, error) {
		return nil, io.ErrClosedPipe
	}, nil)
	identityView := identity.controlView()
	handler := serviceControlHandler{
		identity:      &identityView,
		localIdentity: &identity,
		peers:         peers,
		tunnel:        tunnel,
		recovery:      networkRecoveryGate{state: networkRecoveryClean},
	}
	response, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 97, Command: controlCommand{Op: "start_tunnel"},
	})
	if err != nil || !bytes.Contains(response, []byte(`"code":"internal"`)) || !bytes.Contains(response, []byte(io.ErrClosedPipe.Error())) {
		t.Fatalf("Start response must preserve the actionable backend failure: %s, %v", response, err)
	}
}

func TestControlHandlerReportsMissingWintunRuntimeAsNotReady(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	peers, _ := testUserPeerManager(t)
	tunnel := newTunnelSession(peers, func(string, int) (tun.Device, error) {
		return nil, errWintunRuntimeUnavailable
	}, nil)
	identityView := identity.controlView()
	handler := serviceControlHandler{
		identity:      &identityView,
		localIdentity: &identity,
		peers:         peers,
		tunnel:        tunnel,
		recovery:      networkRecoveryGate{state: networkRecoveryClean},
	}
	response, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 98, Command: controlCommand{Op: "start_tunnel"},
	})
	if err != nil || !bytes.Contains(response, []byte(`"code":"not_ready"`)) || !bytes.Contains(response, []byte("wintun.dll")) {
		t.Fatalf("missing Wintun runtime should return an actionable not_ready error: %s, %v", response, err)
	}
}

func TestControlHandlerRejectsStartWhenRecoveryIsIncomplete(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	tunnel := newTunnelSession(nil, nil, nil)
	handler := serviceControlHandler{
		localIdentity: &identity,
		tunnel:        tunnel,
		recovery: networkRecoveryGate{
			state:   networkRecoveryRequired,
			message: "interrupted transaction requires recovery",
		},
	}
	response, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 94, Command: controlCommand{Op: "start_tunnel"},
	})
	if err != nil || !bytes.Contains(response, []byte(`"code":"recovery_required"`)) {
		t.Fatalf("Start must be rejected by the recovery gate: %s, %v", response, err)
	}
	state, _, _ := tunnel.Status()
	if state != "stopped" {
		t.Fatalf("rejected Start reached the tunnel controller: state=%q", state)
	}
	status, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 95, Command: controlCommand{Op: "get_status"},
	})
	if err != nil || !bytes.Contains(status, []byte(`"state":"error"`)) {
		t.Fatalf("status must surface the recovery blocker: %s, %v", status, err)
	}
}

func TestControlHandlerRejectsStartWhenRecoveryGateWasNotEvaluated(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	tunnel := newTunnelSession(nil, nil, nil)
	handler := serviceControlHandler{localIdentity: &identity, tunnel: tunnel}
	response, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 96, Command: controlCommand{Op: "start_tunnel"},
	})
	if err != nil || !bytes.Contains(response, []byte(`"code":"recovery_required"`)) {
		t.Fatalf("Start must fail closed when recovery was not evaluated: %s, %v", response, err)
	}
	state, _, _ := tunnel.Status()
	if state != "stopped" {
		t.Fatalf("unevaluated recovery gate reached the tunnel controller: %q", state)
	}
}

func TestControlHandlerReconcilesAuthenticatedEnrollmentBeforeListingPeers(t *testing.T) {
	now := time.Now()
	manager, directory := testUserPeerManager(t)
	invitation := testPeerInvitation(uint64(now.Unix()))
	shareCode, err := invitation.toShareCode()
	if err != nil {
		t.Fatal(err)
	}
	pending, err := manager.Import(shareCode, testPeerStoreNetwork(), testPeerStoreIdentity(), uint64(now.Unix()))
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Approve(pending.DeviceID, pending.Fingerprint, uint64(now.Unix())); err != nil {
		t.Fatal(err)
	}
	manager.SetHandshakeSource(fixedAuthenticatedHandshake{
		publicKey: hex.EncodeToString(invitation.PublicKey[:]),
		when:      now,
	})

	handler := serviceControlHandler{peers: manager}
	response, err := handler.HandleControlRequest(controlRequest{
		Version:   1,
		RequestID: 73,
		Command:   controlCommand{Op: "list_peers"},
	})
	if err != nil || !bytes.Contains(response, []byte(`"state":"connected"`)) {
		t.Fatalf("peer listing did not reconcile authenticated enrollment: %s, %v", response, err)
	}

	reloaded, err := loadPeerManagerAt(directory, readUserPeerStore, replaceUserStateFile)
	if err != nil {
		t.Fatal(err)
	}
	if peers := reloaded.List(); len(peers) != 1 || peers[0].State != peerStateOffline {
		t.Fatalf("control listing did not persist enrollment independently of live connection: %#v", peers)
	}
}

func TestControlHandlerRejectsMissingOrExistingNetwork(t *testing.T) {
	handler := serviceControlHandler{network: &fakeNetworkProvider{}}
	missing, err := handler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 9, Command: controlCommand{Op: "get_network"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(missing, []byte(`"code":"not_found"`)) {
		t.Fatalf("missing network response did not report not_found: %s", missing[4:])
	}

	existingProvider := &fakeNetworkProvider{exists: true}
	existingHandler := serviceControlHandler{network: existingProvider}
	conflict, err := existingHandler.HandleControlRequest(controlRequest{
		Version: 1, RequestID: 10, Command: controlCommand{Op: "create_network"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(conflict, []byte(`"code":"conflict"`)) {
		t.Fatalf("existing network response did not report conflict: %s", conflict[4:])
	}
}

func TestControlDecoderRejectsUnknownFieldsAndOperations(t *testing.T) {
	for _, payload := range []string{
		`{"version":1,"request_id":1,"command":{"op":"get_status","extra":true}}`,
		`{"version":1,"request_id":1,"command":{"op":"run_shell"}}`,
		`{"version":1,"request_id":1,"command":{"op":"get_status","device_id":"abababababababababababababababab"}}`,
	} {
		frame := make([]byte, len(payload)+4)
		binary.LittleEndian.PutUint32(frame[:4], uint32(len(payload)))
		copy(frame[4:], payload)
		if _, err := decodeControlRequest(frame); err == nil {
			t.Fatalf("accepted invalid request: %s", payload)
		}
	}
}

func TestControlDecoderRejectsInvalidLengthAndOversize(t *testing.T) {
	if _, err := decodeControlRequest([]byte{1, 2, 3}); err == nil {
		t.Fatal("accepted short frame")
	}
	tooLarge := make([]byte, maxControlFrameSize+1)
	binary.LittleEndian.PutUint32(tooLarge[:4], maxControlMessageSize+1)
	if _, err := decodeControlRequest(tooLarge); err == nil {
		t.Fatal("accepted oversized frame")
	}
}

func TestPairingInvitationShareCodeValidationMatchesCoreBounds(t *testing.T) {
	valid := pairingCode(validPairingCodeBytes())
	if !validPairingShareCode(valid) {
		t.Fatal("rejected a valid minimal pairing bundle")
	}

	invalidCases := map[string][]byte{}
	badMagic := validPairingCodeBytes()
	badMagic[0] = 'X'
	invalidCases["magic"] = badMagic
	badVersion := validPairingCodeBytes()
	badVersion[4] = 3
	invalidCases["version"] = badVersion
	zeroKey := validPairingCodeBytes()
	clear(zeroKey[37:69])
	invalidCases["zero public key"] = zeroKey
	publicOverlay := validPairingCodeBytes()
	copy(publicOverlay[74:78], []byte{8, 8, 8, 8})
	invalidCases["non-private overlay"] = publicOverlay
	wrongLength := append(validPairingCodeBytes(), 0)
	invalidCases["trailing byte"] = wrongLength
	tooMany := validPairingCodeBytes()
	tooMany[102] = 9
	invalidCases["candidate limit"] = tooMany

	for name, data := range invalidCases {
		if validPairingShareCode(pairingCode(data)) {
			t.Errorf("accepted invalid pairing bundle: %s", name)
		}
	}
}

func TestPairingInvitationShareCodeValidatesCandidateRecords(t *testing.T) {
	candidate := []byte{0, 192, 168, 1, 20, 0xaf, 0xc8}
	valid := append(validPairingCodeBytes(), candidate...)
	valid[102] = 1
	if !validPairingShareCode(pairingCode(valid)) {
		t.Fatal("rejected a valid candidate record")
	}

	zeroPort := append([]byte(nil), valid...)
	zeroPort[108], zeroPort[109] = 0, 0
	if validPairingShareCode(pairingCode(zeroPort)) {
		t.Fatal("accepted a candidate with port zero")
	}

	loopback := append([]byte(nil), valid...)
	copy(loopback[104:108], []byte{127, 0, 0, 1})
	if validPairingShareCode(pairingCode(loopback)) {
		t.Fatal("accepted a loopback candidate")
	}

	duplicate := append(append([]byte(nil), valid...), candidate...)
	duplicate[102] = 2
	if validPairingShareCode(pairingCode(duplicate)) {
		t.Fatal("accepted duplicate candidate endpoints")
	}
}

func TestControlConnectionServesStatusUsingRustGoldenFixture(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	handler := serviceControlHandler{status: controlServiceStatus{
		State:            "ready",
		Adapter:          "down",
		ConnectedPeers:   0,
		PendingApprovals: 1,
	}, recovery: networkRecoveryGate{state: networkRecoveryClean}}
	done := make(chan error, 1)
	go func() {
		done <- serveControlConnection(server, handler)
	}()

	request := framedJSON(t, "..\\..\\protocol\\control-v1-get-status.request.json")
	if _, err := client.Write(request); err != nil {
		t.Fatal(err)
	}
	var header [4]byte
	if _, err := io.ReadFull(client, header[:]); err != nil {
		t.Fatal(err)
	}
	length := binary.LittleEndian.Uint32(header[:])
	response := make([]byte, int(length)+4)
	copy(response[:4], header[:])
	if _, err := io.ReadFull(client, response[4:]); err != nil {
		t.Fatal(err)
	}
	if expected := framedJSON(t, "..\\..\\protocol\\control-v1-status.response.json"); !bytes.Equal(response, expected) {
		t.Fatalf("control response differs from shared fixture\nactual: %s\nexpected: %s", response[4:], expected[4:])
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestControlConnectionRejectsOversizedFrameBeforeReadingPayload(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	done := make(chan error, 1)
	go func() {
		done <- serveControlConnection(server, serviceControlHandler{})
	}()
	var header [4]byte
	binary.LittleEndian.PutUint32(header[:], maxControlMessageSize+1)
	if _, err := client.Write(header[:]); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != errControlFrameTooLarge {
		t.Fatalf("expected oversized-frame error, got %v", err)
	}
}

func TestControlStreamServesRequestOverInheritedPipes(t *testing.T) {
	request := framedJSON(t, "..\\..\\protocol\\control-v1-get-status.request.json")
	var response bytes.Buffer
	handler := serviceControlHandler{status: controlServiceStatus{
		State:            "ready",
		Adapter:          "down",
		ConnectedPeers:   0,
		PendingApprovals: 1,
	}, recovery: networkRecoveryGate{state: networkRecoveryClean}}
	if err := serveControlStream(bytes.NewReader(request), &response, handler); err != nil {
		t.Fatal(err)
	}
	expected := framedJSON(t, "..\\..\\protocol\\control-v1-status.response.json")
	if !bytes.Equal(response.Bytes(), expected) {
		t.Fatalf("stdio control response differs from shared fixture\nactual: %s\nexpected: %s", response.Bytes()[4:], expected[4:])
	}
}
