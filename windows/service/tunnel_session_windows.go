//go:build windows

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	localNetTunnelName          = "LocalNet"
	localNetTunnelMTU           = 1280
	peerEndpointRefreshInterval = 5 * time.Second
)

var (
	errTunnelAlreadyRunning   = errors.New("LocalNet tunnel is already running")
	errTunnelNotRunning       = errors.New("LocalNet tunnel is not running")
	errTunnelNoEndpoint       = errors.New("no approved peer has a usable endpoint candidate")
	errTunnelPeerNotApproved  = errors.New("peer is not owner-approved")
	errTunnelPeerPunchMissing = errors.New("overlay-bound peer handshake trigger is unavailable")
	errTunnelPeerPunchFailed  = errors.New("peer handshake trigger failed after applying the WireGuard configuration")
	errTunnelBackendMissing   = errors.New("Windows TUN backend is not enabled in this host")
	errTunnelPeerStoreMissing = errors.New("LocalNet peer manager is unavailable")
)

type tunnelDeviceFactory func(name string, mtu int) (tun.Device, error)
type wireGuardDeviceFactory func(tun.Device) *device.Device

type tunnelSession struct {
	mu                       sync.Mutex
	state                    string
	lastError                string
	createTUN                tunnelDeviceFactory
	createEngine             wireGuardDeviceFactory
	applyPeerConfig          func(*device.Device, string) error
	peers                    *peerManager
	engine                   *device.Device
	configured               int
	lastPeerConfiguration    string
	peerConfigurationApplied bool
	localPublicKey           string
	transactionFactory       func() (*tunnelTransactionRunner, error)
	transaction              *tunnelTransactionRunner
	tunDevice                *windowsWintunDevice
	sharedBind               *sharedUDPBind
	localOverlayIPv4         netip.Addr
	punchSender              peerPunchSender
	pendingPeerPunches       map[string]struct{}
	peerPunchLastAttempt     map[string]time.Time
	disconnectedPeers        map[string]struct{}
	endpointSelections       map[string]int
	endpointLastAttempt      map[string]time.Time
	qrEnrollmentHandler      func([]byte) ([]byte, bool, error)
}

func newTunnelSession(peers *peerManager, createTUN tunnelDeviceFactory, createEngine wireGuardDeviceFactory) *tunnelSession {
	session := &tunnelSession{
		state:                "stopped",
		createTUN:            createTUN,
		peers:                peers,
		punchSender:          udpPeerPunchSender{},
		pendingPeerPunches:   make(map[string]struct{}),
		peerPunchLastAttempt: make(map[string]time.Time),
		disconnectedPeers:    make(map[string]struct{}),
		endpointSelections:   make(map[string]int),
		endpointLastAttempt:  make(map[string]time.Time),
	}
	if createEngine == nil {
		session.createEngine = func(tunDevice tun.Device) *device.Device {
			engine, bind := newWireGuardDeviceWithSharedBind(tunDevice)
			session.sharedBind = bind
			return engine
		}
	} else {
		session.createEngine = createEngine
	}
	return session
}

// newProductionTunnelSession is used only by the LocalSystem service host.
// The unprivileged portable user-session host intentionally keeps a nil TUN
// factory and cannot create adapters or mutate host networking.
func newProductionTunnelSession(peers *peerManager, network networkProvider, store *networkTransactionStore) *tunnelSession {
	session := newTunnelSession(peers, nil, nil)
	var relayConfig *relaySettings
	var coordinatorConfig *coordinatorSettings
	createEngine := session.createEngine
	session.createEngine = func(tunDevice tun.Device) *device.Device {
		engine := createEngine(tunDevice)
		session.sharedBind.ipv4EgressIndex = windowsWiredEgressIndex
		session.sharedBind.relaySettings = relayConfig
		session.sharedBind.coordinatorSettings = coordinatorConfig
		return engine
	}
	session.transactionFactory = func() (*tunnelTransactionRunner, error) {
		if network == nil {
			return nil, errors.New("LocalNet network manager is unavailable")
		}
		if store == nil {
			return nil, errors.New("LocalNet protected transaction journal is unavailable")
		}
		networkData, exists := network.Get()
		if !exists {
			return nil, errors.New("create or join a LocalNet network before starting the tunnel")
		}
		localOverlay, err := netip.ParseAddr(networkData.LocalOverlayIPv4)
		if err != nil || !localOverlay.Is4() || !isRFC1918(localOverlay) || !isUsableCandidate(localOverlay) {
			return nil, errors.New("LocalNet network has an invalid local overlay IPv4 address")
		}
		var configErr error
		relayConfig, configErr = loadRelaySettings()
		if configErr != nil {
			return nil, configErr
		}
		coordinatorConfig, configErr = loadCoordinatorSettings()
		if configErr != nil {
			return nil, configErr
		}
		session.localOverlayIPv4 = localOverlay
		return newTunnelTransactionRunner(store, networkData, newWindowsWintunFactory(), newWindowsNetworkResources())
	}
	return session
}

func (session *tunnelSession) SetQREnrollmentHandler(handler func([]byte) ([]byte, bool, error)) error {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.engine != nil {
		return errors.New("QR enrollment handler must be installed before the tunnel starts")
	}
	session.qrEnrollmentHandler = handler
	return nil
}

func (session *tunnelSession) installQREnrollmentHandlerLocked() error {
	if session.qrEnrollmentHandler == nil || session.sharedBind == nil {
		return nil
	}
	return session.sharedBind.SetQREnrollmentHandler(session.qrEnrollmentHandler)
}

// Start is an explicit lifecycle operation. The portable management host passes
// no TUN factory, so it cannot create/reuse a Wintun adapter as a side effect.
func (session *tunnelSession) Start(identity *localIdentity) error {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.engine != nil {
		return errTunnelAlreadyRunning
	}
	if session.transaction != nil && session.transaction.tx.Phase != transactionRolledBack {
		session.state = "failed"
		session.lastError = "previous tunnel transaction still requires recovery"
		return errors.New(session.lastError)
	}
	if session.transactionFactory == nil && session.createTUN == nil {
		session.state = "unavailable"
		session.lastError = errTunnelBackendMissing.Error()
		return errTunnelBackendMissing
	}
	if session.peers == nil {
		session.state = "failed"
		session.lastError = errTunnelPeerStoreMissing.Error()
		return errTunnelPeerStoreMissing
	}
	session.peers.dataPlaneMu.Lock()
	dataPlaneLocked := true
	defer func() {
		if dataPlaneLocked {
			session.peers.dataPlaneMu.Unlock()
		}
	}()
	configuration, configuredPeers, err := buildWireGuardDeviceConfig(identity, session.peers.TunnelPeers())
	if err != nil {
		session.state = "failed"
		session.lastError = err.Error()
		return err
	}
	if session.transactionFactory != nil {
		err := session.startTransactionalLocked(identity, configuration, configuredPeers)
		session.peers.dataPlaneMu.Unlock()
		dataPlaneLocked = false
		if err != nil {
			return err
		}
		session.rememberPeerConfigurationLocked()
		session.markApprovedPeersForPunchLocked()
		if err := session.sendPendingPeerPunchesLocked(time.Now()); err != nil {
			session.lastError = "initial peer handshake probes will retry: " + err.Error()
		}
		return nil
	}

	session.state = "starting"
	session.lastError = ""
	tunDevice, err := session.createTUN(localNetTunnelName, localNetTunnelMTU)
	if err != nil {
		session.state = "failed"
		session.lastError = "create TUN device: " + err.Error()
		return fmt.Errorf("create LocalNet TUN device: %w", err)
	}
	if tunDevice == nil {
		session.state = "failed"
		session.lastError = "TUN factory returned nil without an error"
		return errors.New(session.lastError)
	}
	engine := session.createEngine(tunDevice)
	if engine == nil {
		_ = tunDevice.Close()
		session.state = "failed"
		session.lastError = "WireGuard engine factory returned nil"
		return errors.New(session.lastError)
	}
	if err := session.installQREnrollmentHandlerLocked(); err != nil {
		engine.Close()
		session.sharedBind = nil
		session.state = "failed"
		session.lastError = "install QR enrollment handler: " + err.Error()
		return err
	}
	if err := engine.IpcSet(configuration); err != nil {
		engine.Close()
		session.sharedBind = nil
		session.state = "failed"
		session.lastError = "configure WireGuard engine: " + err.Error()
		return fmt.Errorf("configure LocalNet WireGuard engine: %w", err)
	}
	if err := engine.Up(); err != nil {
		engine.Close()
		session.sharedBind = nil
		session.state = "failed"
		session.lastError = "start WireGuard engine: " + err.Error()
		return fmt.Errorf("start LocalNet WireGuard engine: %w", err)
	}

	session.engine = engine
	session.configured = configuredPeers
	session.localPublicKey = hex.EncodeToString(identity.PublicKey[:])
	session.resetEndpointRefreshLocked(time.Now())
	session.state = "running"
	if session.peers != nil {
		session.peers.SetHandshakeSource(newWireGuardHandshakeSource(engine))
	}
	session.peers.dataPlaneMu.Unlock()
	dataPlaneLocked = false
	session.rememberPeerConfigurationLocked()
	session.markApprovedPeersForPunchLocked()
	if err := session.sendPendingPeerPunchesLocked(time.Now()); err != nil {
		session.lastError = "initial peer handshake probes will retry: " + err.Error()
	}
	return nil
}

func (session *tunnelSession) Stop() error {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.transactionFactory != nil {
		if session.transaction == nil {
			session.state = "stopped"
			session.lastError = ""
			session.configured = 0
			return nil
		}
		session.state = "stopping"
		if session.peers != nil {
			session.peers.dataPlaneMu.Lock()
			session.peers.SetHandshakeSource(nil)
		}
		err := session.transaction.rollback(session.engine)
		if session.peers != nil {
			session.peers.dataPlaneMu.Unlock()
		}
		session.engine = nil
		session.sharedBind = nil
		session.configured = 0
		session.lastPeerConfiguration = ""
		session.peerConfigurationApplied = false
		session.localPublicKey = ""
		session.pendingPeerPunches = make(map[string]struct{})
		session.peerPunchLastAttempt = make(map[string]time.Time)
		session.disconnectedPeers = make(map[string]struct{})
		session.resetEndpointRefreshLocked(time.Time{})
		session.tunDevice = nil
		if err != nil {
			session.state = "failed"
			session.lastError = "transactional tunnel rollback: " + err.Error()
			return err
		}
		session.transaction = nil
		session.state = "stopped"
		session.lastError = ""
		return nil
	}
	if session.engine == nil {
		session.state = "stopped"
		session.lastError = ""
		session.configured = 0
		return nil
	}
	session.state = "stopping"
	if session.peers != nil {
		session.peers.dataPlaneMu.Lock()
		session.peers.SetHandshakeSource(nil)
	}
	session.engine.Close()
	if session.peers != nil {
		session.peers.dataPlaneMu.Unlock()
	}
	session.engine = nil
	session.sharedBind = nil
	session.configured = 0
	session.lastPeerConfiguration = ""
	session.peerConfigurationApplied = false
	session.localPublicKey = ""
	session.pendingPeerPunches = make(map[string]struct{})
	session.peerPunchLastAttempt = make(map[string]time.Time)
	session.disconnectedPeers = make(map[string]struct{})
	session.resetEndpointRefreshLocked(time.Time{})
	session.state = "stopped"
	session.lastError = ""
	return nil
}

func (session *tunnelSession) startTransactionalLocked(identity *localIdentity, configuration string, configuredPeers int) error {
	runner, err := session.transactionFactory()
	if err != nil {
		session.state = "failed"
		session.lastError = err.Error()
		return err
	}
	session.transaction = runner
	session.state = "starting"
	session.lastError = ""
	tunDevice, err := runner.prepare()
	if err != nil {
		if errors.Is(err, errNetworkJournalPersist) {
			if runner.tunDevice != nil {
				if closeErr := runner.tunDevice.Close(); closeErr != nil {
					err = errors.Join(err, fmt.Errorf("close Wintun session after journal failure: %w", closeErr))
				} else {
					runner.tunDevice = nil
				}
			}
			session.state = "failed"
			session.lastError = err.Error()
			return err
		}
		rollbackErr := runner.rollback(nil)
		if rollbackErr == nil {
			session.transaction = nil
		} else {
			err = errors.Join(err, fmt.Errorf("rollback partial tunnel setup: %w", rollbackErr))
		}
		session.state = "failed"
		session.lastError = err.Error()
		return err
	}
	session.tunDevice = tunDevice
	engine := session.createEngine(tunDevice)
	if engine == nil {
		err = errors.New("WireGuard engine factory returned nil")
	} else if err = session.installQREnrollmentHandlerLocked(); err == nil {
		err = engine.IpcSet(configuration)
	}
	if err == nil {
		err = engine.Up()
	}
	if err != nil {
		rollbackErr := runner.rollback(engine)
		session.sharedBind = nil
		if rollbackErr == nil {
			session.transaction = nil
			session.tunDevice = nil
		} else {
			err = errors.Join(err, fmt.Errorf("rollback partial tunnel setup: %w", rollbackErr))
		}
		session.state = "failed"
		session.lastError = err.Error()
		return err
	}
	if err := runner.commitWireGuardStarted(); err != nil {
		rollbackErr := runner.rollback(engine)
		session.sharedBind = nil
		if rollbackErr == nil {
			session.transaction = nil
			session.tunDevice = nil
		} else {
			err = errors.Join(err, fmt.Errorf("rollback after journal commit failure: %w", rollbackErr))
		}
		session.state = "failed"
		session.lastError = err.Error()
		return err
	}
	session.engine = engine
	session.configured = configuredPeers
	session.localPublicKey = hex.EncodeToString(identity.PublicKey[:])
	session.resetEndpointRefreshLocked(time.Now())
	session.state = "running"
	session.peers.SetHandshakeSource(newWireGuardHandshakeSource(engine))
	return nil
}

// Reconcile advances approved peers after an authenticated handshake, refreshes
// their observed endpoint, and retries the next candidate when the handshake
// goes stale. Approved peers receive only their assigned /32; pending and
// revoked peers never enter the WireGuard configuration.
func (session *tunnelSession) Reconcile(now time.Time) (int, error) {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.engine == nil || session.peers == nil {
		return 0, errTunnelNotRunning
	}
	promoted, err := session.peers.ReconcileAuthenticatedHandshakes(now)
	if err != nil {
		session.lastError = "reconcile authenticated peer state: " + err.Error()
		return 0, err
	}
	if err := session.refreshPeerEndpointsLocked(now); err != nil {
		session.lastError = "refresh WireGuard peer endpoints: " + err.Error()
		return promoted, err
	}
	if err := session.syncPeersLocked(false); err != nil {
		session.lastError = "synchronize WireGuard peer authorization: " + err.Error()
		return promoted, err
	}
	if err := session.sendPendingPeerPunchesLocked(now); err != nil {
		session.lastError = "peer handshake probes will retry: " + err.Error()
		return promoted, nil
	}
	session.lastError = ""
	return promoted, nil
}

// SyncPeers applies the current owner-approved peer set to a running engine.
// Pending and revoked peers are excluded by peerManager.TunnelPeers.
func (session *tunnelSession) SyncPeers() error {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.engine == nil || session.peers == nil {
		return errTunnelNotRunning
	}
	if err := session.syncPeersLocked(true); err != nil {
		session.lastError = "synchronize WireGuard peers: " + err.Error()
		return err
	}
	session.lastError = ""
	return nil
}

// InitiatePeerHandshakes sends one small UDP packet to each approved peer's
// overlay address. The packet enters the TUN and makes WireGuard initiate its
// authenticated handshake; it never updates an endpoint or opens an outer UDP
// socket. Candidate rotation schedules another packet for the next endpoint.
func (session *tunnelSession) InitiatePeerHandshakes() error {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.engine == nil || session.peers == nil {
		return errTunnelNotRunning
	}
	session.markApprovedPeersForPunchLocked()
	if err := session.sendPendingPeerPunchesLocked(time.Now()); err != nil {
		session.lastError = "peer handshake probes will retry: " + err.Error()
	}
	return nil
}

// ConnectPeer installs one owner-approved peer in the live WireGuard snapshot
// and triggers an overlay-bound packet so WireGuard starts an authenticated
// handshake using that peer's currently selected endpoint candidate.
func (session *tunnelSession) ConnectPeer(deviceID string) error {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.engine == nil || session.peers == nil {
		return errTunnelNotRunning
	}
	var selected *peerRecord
	for _, peer := range session.peers.TunnelPeers() {
		if peer.DeviceID == deviceID {
			copyOfPeer := peer
			selected = &copyOfPeer
			break
		}
	}
	if selected == nil {
		return errTunnelPeerNotApproved
	}
	if len(selected.Candidates) == 0 {
		return errTunnelNoEndpoint
	}
	if !session.localOverlayIPv4.Is4() || session.punchSender == nil {
		return errTunnelPeerPunchMissing
	}
	if session.disconnectedPeers == nil {
		session.disconnectedPeers = make(map[string]struct{})
	}
	_, wasDisconnected := session.disconnectedPeers[selected.PublicKey]
	delete(session.disconnectedPeers, selected.PublicKey)
	if err := session.syncPeersLocked(true); err != nil {
		if wasDisconnected {
			session.disconnectedPeers[selected.PublicKey] = struct{}{}
		}
		rollbackErr := session.syncPeersLocked(true)
		return errors.Join(fmt.Errorf("apply connected peer snapshot: %w", err), wrapTunnelPeerRollbackError(rollbackErr))
	}
	session.ensurePeerPunchMapsLocked()
	session.pendingPeerPunches[selected.PublicKey] = struct{}{}
	session.peerPunchLastAttempt[selected.PublicKey] = time.Time{}
	if err := session.sendPendingPeerPunchesLocked(time.Now()); err != nil {
		session.lastError = "peer handshake probe will retry: " + err.Error()
		return fmt.Errorf("%w: %v", errTunnelPeerPunchFailed, err)
	}
	session.lastError = ""
	return nil
}

// DisconnectPeer removes one peer from the active WireGuard configuration
// without revoking its owner approval or deleting its pairing record. The
// disconnection is session-local and resets when the tunnel is stopped.
func (session *tunnelSession) DisconnectPeer(deviceID string) error {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.engine == nil || session.peers == nil {
		return errTunnelNotRunning
	}
	var publicKey string
	for _, peer := range session.peers.TunnelPeers() {
		if peer.DeviceID == deviceID {
			publicKey = peer.PublicKey
			break
		}
	}
	if publicKey == "" {
		return errTunnelPeerNotApproved
	}
	if session.disconnectedPeers == nil {
		session.disconnectedPeers = make(map[string]struct{})
	}
	if _, alreadyDisconnected := session.disconnectedPeers[publicKey]; alreadyDisconnected {
		return nil
	}
	session.disconnectedPeers[publicKey] = struct{}{}
	if err := session.syncPeersLocked(true); err != nil {
		// Keep the fail-closed marker even when IpcSet fails. A second attempt
		// may complete the requested disconnect; if it also fails, periodic
		// reconciliation will keep retrying without re-authorizing this peer.
		if retryErr := session.syncPeersLocked(true); retryErr == nil {
			session.lastError = ""
			return nil
		} else {
			session.lastError = "peer disconnect remains pending: " + retryErr.Error()
			return errors.Join(fmt.Errorf("apply disconnected peer snapshot: %w", err), wrapTunnelPeerRollbackError(retryErr))
		}
	}
	delete(session.pendingPeerPunches, publicKey)
	delete(session.peerPunchLastAttempt, publicKey)
	session.lastError = ""
	return nil
}

func wrapTunnelPeerRollbackError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("restore previous WireGuard peer snapshot: %w", err)
}

func (session *tunnelSession) ensurePeerPunchMapsLocked() {
	if session.pendingPeerPunches == nil {
		session.pendingPeerPunches = make(map[string]struct{})
	}
	if session.peerPunchLastAttempt == nil {
		session.peerPunchLastAttempt = make(map[string]time.Time)
	}
}

func (session *tunnelSession) markApprovedPeersForPunchLocked() {
	session.ensurePeerPunchMapsLocked()
	if session.peers == nil {
		return
	}
	for _, peer := range session.peers.TunnelPeers() {
		if _, disconnected := session.disconnectedPeers[peer.PublicKey]; disconnected {
			continue
		}
		if len(peer.Candidates) == 0 {
			continue
		}
		session.pendingPeerPunches[peer.PublicKey] = struct{}{}
		session.peerPunchLastAttempt[peer.PublicKey] = time.Time{}
	}
}

func (session *tunnelSession) sendPendingPeerPunchesLocked(now time.Time) error {
	if session.peers == nil || session.punchSender == nil || !session.localOverlayIPv4.Is4() || now.IsZero() {
		return nil
	}
	session.peers.dataPlaneMu.Lock()
	defer session.peers.dataPlaneMu.Unlock()
	peers := session.peers.TunnelPeers()
	byKey := make(map[string]peerRecord, len(peers))
	for _, peer := range peers {
		byKey[peer.PublicKey] = peer
	}
	var result error
	for publicKey := range session.pendingPeerPunches {
		if _, disconnected := session.disconnectedPeers[publicKey]; disconnected {
			delete(session.pendingPeerPunches, publicKey)
			delete(session.peerPunchLastAttempt, publicKey)
			continue
		}
		peer, exists := byKey[publicKey]
		if !exists || len(peer.Candidates) == 0 {
			delete(session.pendingPeerPunches, publicKey)
			delete(session.peerPunchLastAttempt, publicKey)
			continue
		}
		lastAttempt := session.peerPunchLastAttempt[publicKey]
		if !lastAttempt.IsZero() && (now.Before(lastAttempt) || now.Sub(lastAttempt) < peerEndpointRefreshInterval) {
			continue
		}
		remoteOverlay, err := netip.ParseAddr(peer.OverlayIPv4)
		if err != nil || !remoteOverlay.Is4() || !isRFC1918(remoteOverlay) || !isUsableCandidate(remoteOverlay) || remoteOverlay == session.localOverlayIPv4 {
			delete(session.pendingPeerPunches, publicKey)
			delete(session.peerPunchLastAttempt, publicKey)
			result = errors.Join(result, fmt.Errorf("peer %s has an invalid overlay address for handshake initiation", peer.DeviceID))
			continue
		}
		session.peerPunchLastAttempt[publicKey] = now
		if err := session.punchSender.Send(session.localOverlayIPv4, remoteOverlay); err != nil {
			result = errors.Join(result, fmt.Errorf("initiate WireGuard handshake with peer %s: %w", peer.DeviceID, err))
			continue
		}
		delete(session.pendingPeerPunches, publicKey)
		delete(session.peerPunchLastAttempt, publicKey)
	}
	return result
}

func (session *tunnelSession) syncPeersLocked(force bool) error {
	select {
	case <-session.engine.Wait():
		return errTunnelNotRunning
	default:
	}
	configuration, count, err := session.desiredPeerConfigurationLocked()
	if err != nil {
		return err
	}
	apply := configuration
	if session.peerConfigurationApplied {
		if !force && configuration == session.lastPeerConfiguration {
			session.configured = count
			return nil
		}
		apply = wireGuardPeerConfigDelta(session.lastPeerConfiguration, configuration)
	}
	if apply != "" {
		var applyErr error
		if session.applyPeerConfig != nil {
			applyErr = session.applyPeerConfig(session.engine, apply)
		} else {
			applyErr = session.engine.IpcSet(apply)
		}
		if applyErr != nil {
			// IpcSet is not transactional. Recover from a potentially partial
			// update by reconciling the full approved set next time.
			session.peerConfigurationApplied = false
			return applyErr
		}
	}
	session.lastPeerConfiguration = configuration
	session.peerConfigurationApplied = true
	session.configured = count
	return nil
}

func (session *tunnelSession) desiredPeerConfigurationLocked() (string, int, error) {
	session.peers.dataPlaneMu.Lock()
	defer session.peers.dataPlaneMu.Unlock()
	peers := session.peers.TunnelPeers()
	if len(session.disconnectedPeers) > 0 {
		connected := make([]peerRecord, 0, len(peers))
		for _, peer := range peers {
			if _, disconnected := session.disconnectedPeers[peer.PublicKey]; !disconnected {
				connected = append(connected, peer)
			}
		}
		peers = connected
	}
	configuration, count, err := buildWireGuardPeerConfigWithSelections(peers, session.localPublicKey, session.endpointSelections)
	if err != nil {
		return "", 0, err
	}
	return "replace_peers=true\n" + configuration, count, nil
}

// wireGuardPeerConfigDelta compares snapshots generated by the local config
// builder. Never touch an unchanged peer: WireGuard may have learned its
// authenticated relay endpoint and keypair since that snapshot was installed.
func wireGuardPeerConfigDelta(previous, desired string) string {
	type snapshot struct {
		order []string
		peers map[string]string
	}
	parse := func(config string) snapshot {
		result := snapshot{peers: make(map[string]string)}
		stanzas := strings.Split(config, "public_key=")
		for _, stanza := range stanzas[1:] {
			key, _, _ := strings.Cut(stanza, "\n")
			result.order = append(result.order, key)
			result.peers[key] = "public_key=" + stanza
		}
		return result
	}
	old, next := parse(previous), parse(desired)
	var delta strings.Builder
	// Remove peers first so reassigned AllowedIPs cannot be removed by a later
	// stanza for the former owner. Recreate only a peer whose endpoint is now
	// explicitly absent; the WireGuard UAPI cannot clear it in-place.
	for _, key := range old.order {
		before := old.peers[key]
		after, exists := next.peers[key]
		if !exists || strings.Contains(before, "\nendpoint=") && !strings.Contains(after, "\nendpoint=") {
			delta.WriteString("public_key=" + key + "\nremove=true\n")
		}
	}
	for _, key := range next.order {
		if after := next.peers[key]; after != old.peers[key] {
			delta.WriteString(after)
		}
	}
	return delta.String()
}

// rememberPeerConfigurationLocked records the exact approved-peer snapshot
// already installed by Start. The snapshot is used to apply deltas without
// destroying authenticated state for untouched peers.
func (session *tunnelSession) rememberPeerConfigurationLocked() {
	configuration, _, err := session.desiredPeerConfigurationLocked()
	if err != nil {
		session.lastPeerConfiguration = ""
		session.peerConfigurationApplied = false
		return
	}
	session.lastPeerConfiguration = configuration
	session.peerConfigurationApplied = true
}

func (session *tunnelSession) resetEndpointRefreshLocked(now time.Time) {
	session.endpointSelections = make(map[string]int)
	session.endpointLastAttempt = make(map[string]time.Time)
	if now.IsZero() || session.peers == nil {
		return
	}
	for _, peer := range session.peers.TunnelPeers() {
		if len(peer.Candidates) == 0 {
			continue
		}
		session.endpointSelections[peer.PublicKey] = 0
		session.endpointLastAttempt[peer.PublicKey] = now
	}
}

// refreshPeerEndpointsLocked rotates through invitation candidates while the
// last authenticated handshake is stale. Each rotation schedules a small
// overlay packet so WireGuard initiates a fresh handshake at the newly selected
// endpoint; the packet never supplies or updates endpoint state.
func (session *tunnelSession) refreshPeerEndpointsLocked(now time.Time) error {
	if session.engine == nil || session.peers == nil {
		return errTunnelNotRunning
	}
	session.ensurePeerPunchMapsLocked()
	changed := false
	for _, peer := range session.peers.TunnelPeers() {
		if _, disconnected := session.disconnectedPeers[peer.PublicKey]; disconnected {
			continue
		}
		count := len(peer.Candidates)
		if count < 2 {
			continue
		}
		handshakeAt, handshaken, err := newWireGuardHandshakeSource(session.engine).LatestAuthenticatedHandshake(peer.PublicKey)
		if err != nil {
			return err
		}
		if handshaken && !handshakeAt.IsZero() && !handshakeAt.After(now) && now.Sub(handshakeAt) <= peerHandshakeFreshFor {
			if session.endpointSelections[peer.PublicKey] != 0 {
				session.endpointSelections[peer.PublicKey] = 0
				changed = true
			}
			session.endpointLastAttempt[peer.PublicKey] = now
			delete(session.pendingPeerPunches, peer.PublicKey)
			delete(session.peerPunchLastAttempt, peer.PublicKey)
			continue
		}
		lastAttempt, exists := session.endpointLastAttempt[peer.PublicKey]
		if !exists {
			lastAttempt = now
			session.endpointLastAttempt[peer.PublicKey] = now
		}
		if now.Before(lastAttempt) || now.Sub(lastAttempt) < peerEndpointRefreshInterval {
			continue
		}
		current := session.endpointSelections[peer.PublicKey]
		session.endpointSelections[peer.PublicKey] = (current + 1) % count
		session.endpointLastAttempt[peer.PublicKey] = now
		session.pendingPeerPunches[peer.PublicKey] = struct{}{}
		session.peerPunchLastAttempt[peer.PublicKey] = time.Time{}
		changed = true
	}
	if !changed {
		return nil
	}
	return nil
}

func (session *tunnelSession) Status() (state string, configuredPeers int, lastError string) {
	session.mu.Lock()
	defer session.mu.Unlock()
	return session.state, session.configured, session.lastError
}

// PairingCandidates snapshots local IPv4 endpoints using the actual UDP port
// opened by the running WireGuard bind. It never opens a second socket.
func (session *tunnelSession) PairingCandidates() ([]pairingInvitationCandidate, error) {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.engine == nil {
		return nil, nil
	}
	port, err := wireGuardListenPort(session.engine)
	if err != nil {
		return nil, fmt.Errorf("read active WireGuard UDP listen port: %w", err)
	}
	return discoverLocalIPv4Candidates(port)
}

// PairingCandidatesWithSTUN adds a server-reflexive candidate discovered over
// the exact UDP Bind already owned by WireGuard. It is called only when the
// user explicitly supplies a numeric STUN server to invitation creation.
func (session *tunnelSession) PairingCandidatesWithSTUN(ctx context.Context, server string) ([]pairingInvitationCandidate, error) {
	candidates, err := session.PairingCandidates()
	if err != nil {
		return nil, err
	}
	session.mu.Lock()
	bind := session.sharedBind
	session.mu.Unlock()
	if bind == nil {
		return nil, errSTUNBindNotOpen
	}
	if ctx == nil {
		ctx = context.Background()
	}
	mapped, err := bind.ExchangeSTUNBinding(ctx, server)
	if err != nil {
		return nil, err
	}
	return appendServerReflexiveCandidate(candidates, mapped)
}

func appendServerReflexiveCandidate(candidates []pairingInvitationCandidate, mapped netip.AddrPort) ([]pairingInvitationCandidate, error) {
	if !mapped.IsValid() || !mapped.Addr().Is4() || mapped.Port() == 0 || !isUsableCandidate(mapped.Addr()) {
		return nil, errSTUNResponseInvalid
	}
	for _, candidate := range candidates {
		if candidate.Endpoint == mapped {
			return append([]pairingInvitationCandidate(nil), candidates...), nil
		}
	}
	result := make([]pairingInvitationCandidate, 0, maxPairingCandidates)
	for _, candidate := range candidates {
		if len(result) >= maxPairingCandidates-1 {
			break
		}
		result = append(result, candidate)
	}
	result = append(result, pairingInvitationCandidate{Kind: pairingCandidateServerReflexiveIPv4, Endpoint: mapped})
	return result, nil
}

// ExchangeSTUNBinding performs STUN through the active WireGuard bind. The
// bind pointer is copied under the session lock; Close safely interrupts an
// in-flight exchange after Stop releases the session lock.
func (session *tunnelSession) ExchangeSTUNBinding(ctx context.Context, server string) (netip.AddrPort, error) {
	session.mu.Lock()
	bind := session.sharedBind
	running := session.engine != nil
	session.mu.Unlock()
	if !running || bind == nil {
		return netip.AddrPort{}, errTunnelNotRunning
	}
	return bind.ExchangeSTUNBinding(ctx, server)
}

func buildWireGuardDeviceConfig(identity *localIdentity, peers []peerRecord) (string, int, error) {
	if identity == nil || identity.PrivateKey.IsZero() || allZero(identity.PublicKey[:]) {
		return "", 0, errors.New("LocalNet WireGuard identity is unavailable or invalid")
	}
	derivedPublicKey, err := deriveWireGuardPublicKey(identity.PrivateKey)
	if err != nil || derivedPublicKey != identity.PublicKey {
		return "", 0, errors.New("LocalNet WireGuard identity public key does not match its private key")
	}
	var builder strings.Builder
	builder.Grow(256 + len(peers)*160)
	builder.WriteString("private_key=")
	builder.WriteString(hex.EncodeToString(identity.PrivateKey[:]))
	builder.WriteString("\nlisten_port=0\nreplace_peers=true\n")
	peerConfiguration, configured, err := buildWireGuardPeerConfig(peers, hex.EncodeToString(identity.PublicKey[:]))
	if err != nil {
		return "", 0, err
	}
	builder.WriteString(peerConfiguration)
	return builder.String(), configured, nil
}

func buildWireGuardPeerConfig(peers []peerRecord, localPublicKey string) (string, int, error) {
	return buildWireGuardPeerConfigWithSelections(peers, localPublicKey, nil)
}

func buildWireGuardPeerConfigWithSelections(peers []peerRecord, localPublicKey string, selections map[string]int) (string, int, error) {
	if !validHex(localPublicKey, 64) {
		return "", 0, errors.New("LocalNet WireGuard local public key is invalid")
	}
	var builder strings.Builder
	builder.Grow(len(peers) * 160)
	configured := 0
	seenKeys := make(map[string]struct{}, len(peers))
	seenAddresses := make(map[string]struct{}, len(peers))
	for _, peer := range peers {
		if peer.State != peerStateOffline && peer.State != peerStateEnrolled {
			continue
		}
		if !validHex(peer.PublicKey, 64) || peer.PublicKey == localPublicKey {
			return "", 0, errors.New("approved peer has an invalid or self public key")
		}
		if _, exists := seenKeys[peer.PublicKey]; exists {
			return "", 0, errors.New("approved peer list contains duplicate public keys")
		}
		seenKeys[peer.PublicKey] = struct{}{}
		address, err := netip.ParseAddr(peer.OverlayIPv4)
		if err != nil || !isRFC1918(address) || !isUsableCandidate(address) {
			return "", 0, errors.New("approved peer has an invalid overlay IPv4 address")
		}
		if _, exists := seenAddresses[peer.OverlayIPv4]; exists {
			return "", 0, errors.New("approved peer list contains duplicate overlay addresses")
		}
		seenAddresses[peer.OverlayIPv4] = struct{}{}
		if len(peer.Candidates) == 0 && !peer.QREnrollment {
			continue
		}
		builder.WriteString("public_key=")
		builder.WriteString(peer.PublicKey)
		builder.WriteString("\nprotocol_version=1\n")
		if len(peer.Candidates) > 0 {
			candidateIndex := 0
			if selected, ok := selections[peer.PublicKey]; ok && selected >= 0 && selected < len(peer.Candidates) {
				candidateIndex = selected
			}
			endpoint, err := netip.ParseAddrPort(peer.Candidates[candidateIndex].Endpoint)
			if err != nil || !endpoint.Addr().Is4() || !isUsableCandidate(endpoint.Addr()) || endpoint.Port() == 0 {
				return "", 0, errors.New("approved peer has an invalid UDP endpoint candidate")
			}
			builder.WriteString("endpoint=")
			builder.WriteString(endpoint.String())
			builder.WriteString("\npersistent_keepalive_interval=25\n")
		}
		builder.WriteString("replace_allowed_ips=true\n")
		// Approval is the authorization gate. Installing the exact /32 for an
		// approved-but-offline peer is required to trigger the first WireGuard
		// handshake and symmetric NAT punching; WireGuard still authenticates
		// the peer key before accepting any inner packet.
		builder.WriteString("allowed_ip=")
		builder.WriteString(netip.PrefixFrom(address, 32).String())
		builder.WriteByte('\n')
		configured++
	}
	if configured == 0 {
		return "", 0, nil
	}
	return builder.String(), configured, nil
}
