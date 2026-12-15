//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const serviceName = "LocalNet"

const tunnelReconcileInterval = time.Second

type tunnelReconcileTarget interface {
	Status() (state string, configuredPeers int, lastError string)
	Reconcile(now time.Time) (int, error)
}

// runTunnelReconcileLoop keeps authenticated peer enrollment and endpoint
// candidate failover progressing even when the control pipe is idle.
func runTunnelReconcileLoop(ctx context.Context, tunnel tunnelReconcileTarget, interval time.Duration) {
	if ctx == nil || tunnel == nil || interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			state, _, _ := tunnel.Status()
			if state != "running" {
				continue
			}
			_, _ = tunnel.Reconcile(now)
		}
	}
}

type localNetWindowsService struct{}

func isWindowsService() (bool, error) {
	return svc.IsWindowsService()
}

func runWindowsService() error {
	return svc.Run(serviceName, localNetWindowsService{})
}

func verifyLocalSystemServiceIdentity() error {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return fmt.Errorf("open LocalNet service process token: %w", err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("read LocalNet service process SID: %w", err)
	}
	if user.User.Sid == nil || user.User.Sid.String() != identitySystemSID {
		return errors.New("LocalNet SCM service must run as LocalSystem (S-1-5-18)")
	}
	return nil
}

func (localNetWindowsService) Execute(_ []string, requests <-chan svc.ChangeRequest, statuses chan<- svc.Status) (bool, uint32) {
	diagnostics := openServiceDiagnostics()
	defer diagnostics.close()
	diagnostics.info(1000, "Service Execute entered")
	currentStatus := svc.Status{State: svc.StartPending, WaitHint: 10_000}
	statuses <- currentStatus

	if err := verifyLocalSystemServiceIdentity(); err != nil {
		diagnostics.failure(1101, "LocalSystem identity verification failed: %v", err)
		statuses <- svc.Status{State: svc.Stopped, Win32ExitCode: uint32(windows.ERROR_ACCESS_DENIED)}
		return true, uint32(windows.ERROR_ACCESS_DENIED)
	}
	diagnostics.info(1001, "LocalSystem process identity verified")

	// The LocalSystem host owns the protected journal and performs conservative
	// rollback before exposing Start. A writable store is required here: recovery
	// must persist every rollback intent/result before changing Windows resources.
	// Portable user-session mode never reaches this path.
	transactionStore, transactionStoreErr := loadNetworkTransactionStore()
	if transactionStoreErr != nil {
		diagnostics.failure(1102, "Read-only network transaction store load failed: %v", transactionStoreErr)
	} else {
		diagnostics.info(1002, "Protected network transaction journal loaded with write-ahead recovery enabled")
	}
	recoveryResources := newWindowsNetworkResources()
	recoveryGate := recoverNetworkTransactionForServiceStartup(transactionStore, transactionStoreErr, recoveryResources)
	diagnostics.info(1003, "Startup recovery gate: state=%s message=%s", recoveryGate.state, recoveryGate.message)
	if recoveryGate.state != networkRecoveryClean && transactionStore != nil {
		if transaction, exists := transactionStore.Current(); exists {
			observations, observationErr := windowsNetworkRecoveryObservations()
			if observationErr != nil {
				recoveryGate.message += "; read-only adapter/address inspection failed"
				decision := planNetworkTransactionRecovery(transaction, networkResourceFinding{Adapter: "ambiguous", Address: "ambiguous"})
				recoveryGate.message += "; " + decision.summary()
				recoveryGate.message += "; metadata_candidate=unavailable (resource observations failed)"
			} else {
				finding := assessNetworkTransactionResources(transaction, observations)
				recoveryGate.message += fmt.Sprintf(" (adapter=%s, address=%s, interface_index_changed=%t)", finding.Adapter, finding.Address, finding.InterfaceIndexChanged)
				decision := planNetworkTransactionRecovery(transaction, finding)
				recoveryGate.message += "; " + decision.summary()
				candidate := transaction
				complete := false
				var reconcileErr error
				for step := 0; step < 8; step++ {
					previous := candidate
					candidate, complete, reconcileErr = reconcileNetworkTransactionObservation(candidate, finding)
					if reconcileErr != nil || complete || candidate == previous {
						break
					}
				}
				if reconcileErr != nil {
					recoveryGate.message += "; metadata_candidate=manual_review"
				} else {
					recoveryGate.message += fmt.Sprintf("; metadata_candidate_phase=%s metadata_candidate_complete=%t (not persisted)", candidate.Phase, complete)
				}
			}
		}
	}

	identity, identityErr := loadOrCreateIdentity()
	if identityErr != nil {
		diagnostics.failure(1103, "LocalSystem identity store load/create failed: %v", identityErr)
		statuses <- svc.Status{State: svc.Stopped, Win32ExitCode: uint32(windows.ERROR_INVALID_DATA)}
		return true, uint32(windows.ERROR_INVALID_DATA)
	}
	diagnostics.info(1004, "LocalSystem DPAPI identity loaded")
	defer identity.zeroPrivateKey()
	identityView := identity.controlView()
	network, networkErr := loadNetworkManager()
	if networkErr != nil {
		diagnostics.failure(1104, "Network state load failed: %v", networkErr)
		statuses <- svc.Status{State: svc.Stopped, Win32ExitCode: uint32(windows.ERROR_INVALID_DATA)}
		return true, uint32(windows.ERROR_INVALID_DATA)
	}
	diagnostics.info(1005, "Network state loaded")
	peers, peerErr := loadPeerManager()
	if peerErr != nil {
		diagnostics.failure(1105, "Peer state load failed: %v", peerErr)
		statuses <- svc.Status{State: svc.Stopped, Win32ExitCode: uint32(windows.ERROR_INVALID_DATA)}
		return true, uint32(windows.ERROR_INVALID_DATA)
	}
	if err := peers.PruneExpiredQREnrollmentOffers(uint64(time.Now().Unix())); err != nil {
		diagnostics.failure(1107, "QR enrollment offer cleanup failed: %v", err)
	}
	diagnostics.info(1006, "Peer state loaded")
	tunnel := newProductionTunnelSession(peers, network, transactionStore)
	if err := tunnel.SetQREnrollmentHandler(func(packet []byte) ([]byte, bool, error) {
		return peers.HandleQREnrollmentDatagram(packet, uint64(time.Now().Unix()), identity.PublicKey)
	}); err != nil {
		diagnostics.failure(1106, "QR enrollment handler setup failed: %v", err)
		statuses <- svc.Status{State: svc.Stopped, Win32ExitCode: uint32(windows.ERROR_INVALID_DATA)}
		return true, uint32(windows.ERROR_INVALID_DATA)
	}

	serviceContext, cancelService := context.WithCancel(context.Background())
	defer cancelService()
	go runTunnelReconcileLoop(serviceContext, tunnel, tunnelReconcileInterval)
	pipeRetryTicker := time.NewTicker(5 * time.Second)
	defer pipeRetryTicker.Stop()
	qrOfferCleanupTicker := time.NewTicker(time.Hour)
	defer qrOfferCleanupTicker.Stop()

	var pipeListener net.Listener
	var pipeIdentity pipeIdentity
	var pipeCancel context.CancelFunc
	var pipeDone chan error
	var lastPipeUnavailable string

	stopPipe := func() {
		if pipeCancel != nil {
			pipeCancel()
		}
		if pipeDone != nil {
			<-pipeDone
		}
		pipeListener = nil
		pipeDone = nil
		pipeCancel = nil
	}

	startPipe := func() {
		activeIdentity, err := controlSessionIdentity()
		if err != nil {
			if lastPipeUnavailable != err.Error() {
				diagnostics.info(1010, "Control pipe unavailable: no authorized session: %v", err)
				lastPipeUnavailable = err.Error()
			}
			stopPipe()
			return
		}
		lastPipeUnavailable = ""
		if pipeListener != nil && pipeIdentity == activeIdentity {
			return
		}
		stopPipe()
		listener, err := createControlPipe(activeIdentity)
		if err != nil {
			diagnostics.failure(1110, "Control pipe creation failed: %v", err)
			return
		}
		pipeListener = listener
		pipeIdentity = activeIdentity
		pipeContext, cancelPipe := context.WithCancel(serviceContext)
		pipeCancel = cancelPipe
		pipeDone = make(chan error, 1)
		handler := serviceControlHandler{
			status: controlServiceStatus{
				State:            "ready",
				Adapter:          "not_created",
				ConnectedPeers:   0,
				PendingApprovals: 0,
			},
			identity:      &identityView,
			localIdentity: &identity,
			network:       network,
			peers:         peers,
			tunnel:        tunnel,
			recovery:      recoveryGate,
		}
		go func(done chan<- error) {
			done <- serveControlPipe(pipeContext, listener, activeIdentity, handler)
		}(pipeDone)
		diagnostics.info(1012, "Control pipe listener started for authorized interactive session")
	}

	// The service may start before logon. In that case it remains available to
	// the SCM and creates the user-scoped pipe when the console session appears.
	startPipe()
	currentStatus = svc.Status{
		State:   svc.Running,
		Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange,
	}
	statuses <- currentStatus
	diagnostics.info(1020, "Service reported RUNNING; recovery_gate=%s", recoveryGate.state)

	for {
		select {
		case request, ok := <-requests:
			if !ok {
				diagnostics.failure(1120, "SCM request channel closed; service will exit")
				stopPipe()
				return false, 0
			}
			diagnostics.info(1021, "Received SCM control request: command=%d event_type=%d", request.Cmd, request.EventType)
			switch request.Cmd {
			case svc.Interrogate:
				statuses <- currentStatus
			case svc.Stop, svc.Shutdown, svc.PreShutdown:
				currentStatus = svc.Status{State: svc.StopPending, WaitHint: 30_000, CheckPoint: 1}
				statuses <- currentStatus
				stopResult := make(chan error, 1)
				go func() {
					stopPipe()
					stopResult <- tunnel.Stop()
				}()
				stopTicker := time.NewTicker(time.Second)
				var stopErr error
				stopping := true
				for stopping {
					select {
					case stopErr = <-stopResult:
						stopping = false
					case <-stopTicker.C:
						currentStatus.CheckPoint++
						currentStatus.WaitHint = 30_000
						statuses <- currentStatus
					}
				}
				stopTicker.Stop()
				if stopErr != nil {
					diagnostics.failure(1121, "Service stop cleanup failed: %v", stopErr)
					cancelService()
					statuses <- svc.Status{State: svc.Stopped, Win32ExitCode: uint32(windows.ERROR_GEN_FAILURE)}
					return true, uint32(windows.ERROR_GEN_FAILURE)
				}
				cancelService()
				diagnostics.info(1022, "Service stop completed successfully after SCM control request")
				statuses <- svc.Status{State: svc.Stopped}
				return false, 0
			case svc.SessionChange:
				if shouldRefreshControlPipe(request.EventType) {
					startPipe()
				}
			}
		case pipeErr := <-pipeDone:
			if pipeErr != nil {
				diagnostics.failure(1111, "Control pipe server exited with error: %v", pipeErr)
			} else {
				diagnostics.info(1013, "Control pipe server exited")
			}
			// Clear the failed listener. The retry ticker below also covers
			// transient listener/identity failures while the session is stable.
			pipeListener = nil
			pipeCancel = nil
			pipeDone = nil
		case <-pipeRetryTicker.C:
			if transactionStoreErr == nil {
				previousGate := recoveryGate
				recoveryGate, _ = retryPendingNetworkRecovery(transactionStore, recoveryResources, recoveryGate)
				if shouldRestartControlPipeAfterRecovery(previousGate, recoveryGate, pipeListener != nil) {
					// The existing handler captured the blocked gate by value.
					// Recreate the pipe so new clients observe the clean gate.
					stopPipe()
				}
			}
			startPipe()
		case <-qrOfferCleanupTicker.C:
			if err := peers.PruneExpiredQREnrollmentOffers(uint64(time.Now().Unix())); err != nil {
				diagnostics.failure(1108, "Periodic QR enrollment offer cleanup failed: %v", err)
			}
		}
	}
}

func recoverNetworkTransactionForServiceStartup(store *networkTransactionStore, storeErr error, resources tunnelNetworkResourceBackend) networkRecoveryGate {
	return recoverNetworkTransactionForServiceStartupWithObserver(store, storeErr, resources, observeTransactionAdapter)
}

func recoverNetworkTransactionForServiceStartupWithObserver(
	store *networkTransactionStore,
	storeErr error,
	resources tunnelNetworkResourceBackend,
	observeAdapter func(networkTransaction) (networkResourceFinding, error),
) networkRecoveryGate {
	gate := evaluateNetworkRecovery(store, storeErr)
	if storeErr != nil || store == nil {
		return gate
	}
	if recoveryErr := recoverPendingTunnelTransactionWithObserver(store, resources, observeAdapter); recoveryErr != nil {
		gate = evaluateNetworkRecovery(store, nil)
		gate.message += "; automatic conservative rollback did not complete: " + recoveryErr.Error()
		return gate
	}
	return evaluateNetworkRecovery(store, nil)
}

func retryPendingNetworkRecovery(store *networkTransactionStore, resources tunnelNetworkResourceBackend, currentGate networkRecoveryGate) (networkRecoveryGate, bool) {
	return retryPendingNetworkRecoveryWithObserver(store, resources, currentGate, observeTransactionAdapter)
}

func retryPendingNetworkRecoveryWithObserver(
	store *networkTransactionStore,
	resources tunnelNetworkResourceBackend,
	currentGate networkRecoveryGate,
	observeAdapter func(networkTransaction) (networkResourceFinding, error),
) (networkRecoveryGate, bool) {
	if currentGate.state == networkRecoveryClean || !networkTransactionRecoveryRetryable(store) {
		return currentGate, false
	}
	if err := recoverPendingTunnelTransactionWithObserver(store, resources, observeAdapter); err != nil {
		return currentGate, false
	}
	nextGate := evaluateNetworkRecovery(store, nil)
	return nextGate, nextGate.state == networkRecoveryClean
}

func shouldRestartControlPipeAfterRecovery(previousGate, nextGate networkRecoveryGate, listenerPresent bool) bool {
	return listenerPresent && previousGate.state != networkRecoveryClean && nextGate.state == networkRecoveryClean
}

func shouldRefreshControlPipe(eventType uint32) bool {
	switch eventType {
	case windows.WTS_SESSION_LOGON,
		windows.WTS_SESSION_LOGOFF,
		windows.WTS_CONSOLE_CONNECT,
		windows.WTS_CONSOLE_DISCONNECT,
		windows.WTS_REMOTE_CONNECT,
		windows.WTS_REMOTE_DISCONNECT,
		windows.WTS_SESSION_UNLOCK:
		return true
	default:
		return false
	}
}
