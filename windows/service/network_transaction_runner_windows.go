//go:build windows

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"golang.zx2c4.com/wireguard/device"
)

var errNetworkJournalPersist = errors.New("LocalNet transaction journal persistence failed")

type networkTransactionJournal interface {
	Current() (networkTransaction, bool)
	Save(networkTransaction) error
}

type tunnelNetworkResourceBackend interface {
	ObserveAddress(uint64, uint32, netip.Addr, netip.Prefix) (networkResourcePresence, error)
	VerifyAddressReady(uint64, uint32, netip.Addr, netip.Prefix) error
	AddAddress(uint64, uint32, netip.Addr, netip.Prefix) error
	RemoveAddress(uint64, uint32, netip.Addr, netip.Prefix) error
	ObserveRoute(uint64, uint32, netip.Prefix) (networkResourcePresence, networkRouteObservation, error)
}

type tunnelTransactionRunner struct {
	store          networkTransactionJournal
	network        controlNetworkData
	createTUN      windowsWintunFactory
	resources      tunnelNetworkResourceBackend
	observeAdapter func(networkTransaction) (networkResourceFinding, error)
	tx             networkTransaction
	tunDevice      *windowsWintunDevice
}

func newTunnelTransactionRunner(store networkTransactionJournal, network controlNetworkData, createTUN windowsWintunFactory, resources tunnelNetworkResourceBackend) (*tunnelTransactionRunner, error) {
	if store == nil || createTUN == nil || resources == nil {
		return nil, errors.New("transactional tunnel dependencies are incomplete")
	}
	if !validHex(network.NetworkID, 32) || len(network.OverlayPrefix) > 18 || len(network.LocalOverlayIPv4) > 15 {
		return nil, errors.New("LocalNet network identity is unavailable or invalid")
	}
	if current, exists := store.Current(); exists && current.Phase != transactionRolledBack {
		return nil, errors.New("an earlier LocalNet tunnel transaction still requires recovery")
	}
	transactionID, err := randomTransactionHex()
	if err != nil {
		return nil, err
	}
	adapterGUID, err := stableAdapterGUIDHex(network.NetworkID)
	if err != nil {
		return nil, err
	}
	tx, err := newNetworkTransaction(transactionID, network.NetworkID, network.OverlayPrefix, network.LocalOverlayIPv4, adapterGUID)
	if err != nil {
		return nil, fmt.Errorf("create LocalNet tunnel transaction: %w", err)
	}
	tx.RouteRequired = true
	if err := tx.Validate(); err != nil {
		return nil, err
	}
	return &tunnelTransactionRunner{
		store: store, network: network, createTUN: createTUN, resources: resources, tx: tx,
		observeAdapter: observeTransactionAdapter,
	}, nil
}

// newTunnelTransactionRecoveryRunner resumes an existing journal solely to
// perform conservative rollback. It never creates or opens a TUN device.
func newTunnelTransactionRecoveryRunner(store networkTransactionJournal, resources tunnelNetworkResourceBackend) (*tunnelTransactionRunner, bool, error) {
	if store == nil || resources == nil {
		return nil, false, errors.New("transaction recovery dependencies are incomplete")
	}
	tx, exists := store.Current()
	if !exists || tx.Phase == transactionRolledBack {
		return nil, false, nil
	}
	if err := tx.Validate(); err != nil {
		return nil, false, fmt.Errorf("validate pending LocalNet tunnel transaction: %w", err)
	}
	return &tunnelTransactionRunner{
		store: store, resources: resources, tx: tx,
		observeAdapter: observeTransactionAdapter,
	}, true, nil
}

func recoverPendingTunnelTransaction(store networkTransactionJournal, resources tunnelNetworkResourceBackend) error {
	return recoverPendingTunnelTransactionWithObserver(store, resources, observeTransactionAdapter)
}

func networkTransactionRecoveryRetryable(store networkTransactionJournal) bool {
	if store == nil {
		return false
	}
	tx, exists := store.Current()
	if !exists || tx.Phase == transactionRolledBack {
		return false
	}
	if tx.Phase != transactionNeedsRecovery {
		return true
	}
	switch tx.RecoveryCode {
	case "address_remove_failed", "route_remove_failed":
		return true
	default:
		return false
	}
}

func recoverPendingTunnelTransactionWithObserver(store networkTransactionJournal, resources tunnelNetworkResourceBackend, observeAdapter func(networkTransaction) (networkResourceFinding, error)) error {
	runner, pending, err := newTunnelTransactionRecoveryRunner(store, resources)
	if err != nil || !pending {
		return err
	}
	if observeAdapter != nil {
		runner.observeAdapter = observeAdapter
	}
	if err := runner.rollback(nil); err != nil {
		return fmt.Errorf("recover interrupted LocalNet tunnel transaction: %w", err)
	}
	return nil
}

func (runner *tunnelTransactionRunner) persist() error {
	if err := runner.store.Save(runner.tx); err != nil {
		return fmt.Errorf("%w: %v", errNetworkJournalPersist, err)
	}
	return nil
}

func (runner *tunnelTransactionRunner) prepare() (*windowsWintunDevice, error) {
	if err := runner.persist(); err != nil {
		return nil, err
	}
	if err := runner.tx.RecordAdapterCreateIntent(); err != nil {
		return nil, err
	}
	if err := runner.persist(); err != nil {
		return nil, err
	}
	device, err := runner.createTUN(localNetTunnelName, runner.tx.AdapterGUID, localNetTunnelMTU)
	if err != nil {
		return nil, fmt.Errorf("create LocalNet Wintun session: %w", err)
	}
	if device == nil || device.Device == nil || device.AdapterGUID != runner.tx.AdapterGUID || !validHex(device.AdapterLUID, 16) || device.InterfaceIndex == 0 {
		if device != nil && device.Device != nil {
			_ = device.Close()
		}
		return nil, errors.New("Wintun factory returned an incomplete or mismatched adapter identity")
	}
	runner.tunDevice = device
	if err := runner.tx.RecordAdapterReady(device.AdapterLUID, device.InterfaceIndex, device.CreatedByLocalNet, true); err != nil {
		return nil, err
	}
	if err := runner.persist(); err != nil {
		return nil, err
	}
	if err := runner.tx.RecordTUNSessionStarted(); err != nil {
		return nil, err
	}
	if err := runner.persist(); err != nil {
		return nil, err
	}
	if err := runner.configureRoutePreflight(); err != nil {
		return nil, err
	}
	if err := runner.configureAddress(); err != nil {
		return nil, err
	}
	return device, nil
}

func (runner *tunnelTransactionRunner) configureAddress() error {
	luid, err := parseWindowsLUID(runner.tx.AdapterLUID)
	if err != nil {
		return err
	}
	address := netip.MustParseAddr(runner.tx.LocalOverlayIPv4)
	prefix := netip.MustParsePrefix(runner.tx.OverlayPrefix)
	presence, err := runner.resources.ObserveAddress(luid, runner.tx.InterfaceIndex, address, prefix)
	if err != nil || presence == networkResourceAmbiguous {
		return fmt.Errorf("preflight exact LocalNet IPv4 address: %w", errors.Join(err, errNetworkResourceOwnershipAmbiguous))
	}
	preexisting := presence == networkResourcePresent
	if preexisting && !runner.tx.RouteWasPreexisting {
		return errors.New("pre-existing overlay address has no matching connected route in the preflight snapshot")
	}
	if preexisting {
		if err := runner.resources.VerifyAddressReady(luid, runner.tx.InterfaceIndex, address, prefix); err != nil {
			return fmt.Errorf("verify pre-existing LocalNet IPv4 address DAD state: %w", err)
		}
	}
	if err := runner.tx.RecordAddressIntent(preexisting); err != nil {
		return err
	}
	if err := runner.persist(); err != nil {
		return err
	}
	if !preexisting {
		if err := runner.resources.AddAddress(luid, runner.tx.InterfaceIndex, address, prefix); err != nil {
			var mutationErr *networkResourceMutationError
			if errors.As(err, &mutationErr) && mutationErr.Created {
				if recordErr := runner.tx.RecordAddressPresent(true); recordErr != nil {
					return errors.Join(err, recordErr)
				}
				if persistErr := runner.persist(); persistErr != nil {
					return persistErr
				}
			}
			return fmt.Errorf("assign LocalNet IPv4 address: %w", err)
		}
	}
	if err := runner.tx.RecordAddressPresent(!preexisting); err != nil {
		return err
	}
	if err := runner.persist(); err != nil {
		return err
	}
	return runner.verifyConnectedRoute()
}

func (runner *tunnelTransactionRunner) configureRoutePreflight() error {
	luid, err := parseWindowsLUID(runner.tx.AdapterLUID)
	if err != nil {
		return err
	}
	prefix := netip.MustParsePrefix(runner.tx.OverlayPrefix)
	presence, route, err := runner.resources.ObserveRoute(luid, runner.tx.InterfaceIndex, prefix)
	if err != nil || presence == networkResourceAmbiguous {
		return fmt.Errorf("preflight exact LocalNet overlay route: %w", errors.Join(err, errNetworkResourceOwnershipAmbiguous))
	}
	preexisting := presence == networkResourcePresent
	if err := runner.tx.RecordRouteObservation(preexisting, route.Metric, route.Protocol, route.Origin); err != nil {
		return err
	}
	return runner.persist()
}

func (runner *tunnelTransactionRunner) verifyConnectedRoute() error {
	luid, err := parseWindowsLUID(runner.tx.AdapterLUID)
	if err != nil {
		return err
	}
	presence, route, err := runner.resources.ObserveRoute(luid, runner.tx.InterfaceIndex, netip.MustParsePrefix(runner.tx.OverlayPrefix))
	if err != nil || presence != networkResourcePresent {
		return fmt.Errorf("verify Windows connected overlay route after IPv4 assignment: %w", errors.Join(err, errNetworkResourceOwnershipAmbiguous))
	}
	owned := !runner.tx.RouteWasPreexisting && runner.tx.AddressOwned
	if owned && (route.Protocol != localNetConnectedRouteProtocol || route.Origin != localNetConnectedRouteOrigin) {
		return errors.New("route created after address assignment is not the Windows local connected route; ownership is ambiguous")
	}
	if err := runner.tx.RecordRoutePresent(owned, route.Metric, route.Protocol, route.Origin); err != nil {
		return err
	}
	return runner.persist()
}

func (runner *tunnelTransactionRunner) commitWireGuardStarted() error {
	if err := runner.tx.RecordWireGuardStarted(); err != nil {
		return err
	}
	if err := runner.persist(); err != nil {
		return err
	}
	if err := runner.tx.Commit(); err != nil {
		return err
	}
	return runner.persist()
}

func (runner *tunnelTransactionRunner) rollback(engine *device.Device) error {
	if runner.tx.Phase == transactionRolledBack {
		return nil
	}
	postCrashRecovery := engine == nil && runner.tunDevice == nil
	if runner.tx.Phase == transactionNeedsRecovery {
		if runner.tx.RecoveryCode != "address_remove_failed" && runner.tx.RecoveryCode != "route_remove_failed" && runner.tx.RecoveryCode != "tun_stop_failed" {
			return fmt.Errorf("transaction requires manual recovery (%s)", runner.tx.RecoveryCode)
		}
		previous := runner.tx
		if err := runner.tx.ResumeRecovery(); err != nil {
			return err
		}
		if err := runner.persist(); err != nil {
			runner.tx = previous
			return errors.Join(err, runner.closeRuntimeForRollback(engine))
		}
	} else if runner.tx.Phase != transactionRollbackPending {
		previous := runner.tx
		if err := runner.tx.BeginRollback(); err != nil {
			return err
		}
		if err := runner.persist(); err != nil {
			runner.tx = previous
			return errors.Join(err, runner.closeRuntimeForRollback(engine))
		}
	} else if err := runner.persist(); err != nil {
		// A prior rollback attempt may have changed the in-memory phase before
		// its journal write failed. Re-persist rollback_pending before any OS
		// resource cleanup, even when the caller retries in the same process.
		return errors.Join(err, runner.closeRuntimeForRollback(engine))
	}

	if err := runner.closeRuntimeForRollback(engine); err != nil {
		return runner.requireRecovery("tun_stop_failed", fmt.Errorf("close WireGuard/Wintun runtime during rollback: %w", err))
	}
	if runner.tx.WireGuardStarted {
		if err := runner.tx.RecordWireGuardStopped(); err != nil {
			return err
		}
		if err := runner.persist(); err != nil {
			return err
		}
	}

	adapterStillPresent := runner.tx.AdapterLUID != ""
	var adapterFinding networkResourceFinding
	if runner.tx.AdapterCreatePending || (postCrashRecovery && runner.tx.AdapterLUID != "") {
		if runner.observeAdapter == nil {
			return runner.requireRecovery("adapter_identity_ambiguous", errors.New("adapter observer is unavailable during rollback"))
		}
		finding, err := runner.observeAdapter(runner.tx)
		if err != nil {
			return runner.requireRecovery("adapter_identity_ambiguous", fmt.Errorf("observe adapter after interrupted create: %w", err))
		}
		adapterFinding = finding
		switch finding.Adapter {
		case "absent":
			adapterStillPresent = false
		case "found":
			if !stringsEqualFold(finding.AdapterGUID, runner.tx.AdapterGUID) || !validHex(finding.AdapterLUID, 16) || finding.InterfaceIndex == 0 {
				return runner.requireRecovery("adapter_identity_ambiguous", errors.New("adapter GUID/LUID identity does not match the transaction during rollback"))
			}
			adapterStillPresent = true
			if runner.tx.AdapterLUID != "" && !stringsEqualFold(finding.AdapterLUID, runner.tx.AdapterLUID) {
				return runner.requireRecovery("adapter_identity_ambiguous", errors.New("adapter LUID changed during rollback"))
			}
			if runner.tx.AdapterLUID != "" && runner.tx.InterfaceIndex != finding.InterfaceIndex {
				runner.tx.InterfaceIndex = finding.InterfaceIndex
				if err := runner.persist(); err != nil {
					return err
				}
			}
		default:
			return runner.requireRecovery("adapter_identity_ambiguous", errors.New("adapter identity is ambiguous during rollback"))
		}
	}

	if runner.tx.AdapterCreatePending {
		finding := adapterFinding
		switch finding.Adapter {
		case "absent":
			if err := runner.tx.ResolveAdapterCreateAbsent(); err != nil {
				return err
			}
		case "found":
			if !stringsEqualFold(finding.AdapterGUID, runner.tx.AdapterGUID) {
				return runner.requireRecovery("adapter_identity_ambiguous", errors.New("adapter GUID does not match pending transaction"))
			}
			if err := runner.tx.ResolveAdapterCreateFound(finding.AdapterLUID, finding.InterfaceIndex, true); err != nil {
				return err
			}
		}
		if err := runner.persist(); err != nil {
			return err
		}
	}

	if runner.tx.AddressCreatePending {
		presence, err := runner.observeAddress()
		if err != nil {
			return runner.requireRecovery("address_ownership_ambiguous", err)
		}
		switch presence {
		case networkResourceAbsent:
			if err := runner.tx.ResolveAddressIntentAbsent(); err != nil {
				return err
			}
		case networkResourcePresent:
			if !runner.tx.AddressWasPreexisting {
				return runner.requireRecovery("address_ownership_ambiguous", errors.New("address appeared after unresolved create intent; preserving it"))
			}
			if err := runner.tx.ResolveAddressIntentFound(false); err != nil {
				return err
			}
		default:
			return runner.requireRecovery("address_ownership_ambiguous", errNetworkResourceOwnershipAmbiguous)
		}
		if err := runner.persist(); err != nil {
			return err
		}
	}
	if runner.tx.AddressPresent && runner.tx.AddressOwned {
		presence, err := runner.observeAddress()
		if err != nil || presence == networkResourceAmbiguous {
			return runner.requireRecovery("address_ownership_ambiguous", errors.Join(err, errNetworkResourceOwnershipAmbiguous))
		}
		if presence == networkResourcePresent {
			if err := runner.removeAddress(); err != nil {
				return runner.requireRecovery("address_remove_failed", err)
			}
		}
		if err := runner.tx.ConfirmAddressRollback(true); err != nil {
			return err
		}
		if err := runner.persist(); err != nil {
			return err
		}
	}
	if runner.tx.RoutePresent && runner.tx.RouteOwned {
		presence, _, err := runner.observeRoute()
		if err != nil || presence == networkResourceAmbiguous {
			return runner.requireRecovery("route_remove_failed", errors.Join(err, errNetworkResourceOwnershipAmbiguous))
		}
		if presence == networkResourcePresent {
			return runner.requireRecovery("route_remove_failed", errors.New("Windows retained the LocalNet connected route after its owned address was removed; preserving the route for manual recovery"))
		}
		if err := runner.tx.ConfirmRouteRollback(true); err != nil {
			return err
		}
		if err := runner.persist(); err != nil {
			return err
		}
	} else if runner.tx.RouteObserved && !runner.tx.RoutePresent && !runner.tx.RouteWasPreexisting {
		presence, route, err := runner.observeRoute()
		if err != nil || presence == networkResourceAmbiguous {
			return runner.requireRecovery("route_ownership_ambiguous", errors.Join(err, errNetworkResourceOwnershipAmbiguous))
		}
		if presence == networkResourcePresent {
			if !runner.tx.AddressOwned || route.Protocol != localNetConnectedRouteProtocol || route.Origin != localNetConnectedRouteOrigin {
				return runner.requireRecovery("route_ownership_ambiguous", errors.New("connected route remains after address rollback but its ownership cannot be proven"))
			}
			if err := runner.tx.ResolveConnectedRouteFromOwnedAddress(route.Metric, route.Protocol, route.Origin); err != nil {
				return runner.requireRecovery("route_ownership_ambiguous", err)
			}
			if err := runner.persist(); err != nil {
				return err
			}
			return runner.requireRecovery("route_remove_failed", errors.New("connected route remains after rollback of the LocalNet-owned address; preserving it for manual recovery"))
		}
	}
	if runner.tx.AddressOwned && !runner.tx.AddressPresent {
		if err := runner.tx.ReleaseAddressOwnershipAfterRollback(); err != nil {
			return err
		}
		if err := runner.persist(); err != nil {
			return err
		}
	}

	if runner.tunDevice != nil {
		if err := runner.tunDevice.Close(); err != nil {
			return runner.requireRecovery("tun_stop_failed", fmt.Errorf("close Wintun session during rollback: %w", err))
		}
		runner.tunDevice = nil
	}
	if runner.tx.TUNSessionOpen {
		if err := runner.tx.RecordTUNSessionStopped(); err != nil {
			return err
		}
		if err := runner.persist(); err != nil {
			return err
		}
	}
	if err := runner.tx.FinishRollback(adapterStillPresent); err != nil {
		return err
	}
	return runner.persist()
}

func (runner *tunnelTransactionRunner) closeRuntimeForRollback(engine *device.Device) error {
	if engine != nil {
		engine.Close()
		runner.tunDevice = nil // WireGuard Device.Close owns and closes its TUN.
		return nil
	}
	if runner.tunDevice != nil {
		if err := runner.tunDevice.Close(); err != nil {
			return err
		}
		runner.tunDevice = nil
	}
	return nil
}

func (runner *tunnelTransactionRunner) requireRecovery(code string, cause error) error {
	if runner.tunDevice != nil {
		if err := runner.tunDevice.Close(); err != nil {
			code = "tun_stop_failed"
			cause = errors.Join(cause, fmt.Errorf("close Wintun session while entering recovery: %w", err))
		} else {
			runner.tunDevice = nil
		}
	}
	if runner.tx.Phase == transactionRollbackPending {
		if err := runner.tx.MarkNeedsRecovery(code); err != nil {
			return errors.Join(cause, err)
		}
		if err := runner.persist(); err != nil {
			cause = errors.Join(cause, err)
		}
	}
	return cause
}

func observeTransactionAdapter(tx networkTransaction) (networkResourceFinding, error) {
	observations, err := windowsNetworkRecoveryObservations()
	if err != nil {
		return networkResourceFinding{}, err
	}
	return assessNetworkTransactionResources(tx, observations), nil
}

func (runner *tunnelTransactionRunner) observeAddress() (networkResourcePresence, error) {
	luid, err := parseWindowsLUID(runner.tx.AdapterLUID)
	if err != nil {
		return networkResourceAmbiguous, err
	}
	return runner.resources.ObserveAddress(luid, runner.tx.InterfaceIndex, netip.MustParseAddr(runner.tx.LocalOverlayIPv4), netip.MustParsePrefix(runner.tx.OverlayPrefix))
}

func (runner *tunnelTransactionRunner) observeRoute() (networkResourcePresence, networkRouteObservation, error) {
	luid, err := parseWindowsLUID(runner.tx.AdapterLUID)
	if err != nil {
		return networkResourceAmbiguous, networkRouteObservation{}, err
	}
	return runner.resources.ObserveRoute(luid, runner.tx.InterfaceIndex, netip.MustParsePrefix(runner.tx.OverlayPrefix))
}

func (runner *tunnelTransactionRunner) removeAddress() error {
	luid, err := parseWindowsLUID(runner.tx.AdapterLUID)
	if err != nil {
		return err
	}
	return runner.resources.RemoveAddress(luid, runner.tx.InterfaceIndex, netip.MustParseAddr(runner.tx.LocalOverlayIPv4), netip.MustParsePrefix(runner.tx.OverlayPrefix))
}

func randomTransactionHex() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", fmt.Errorf("generate LocalNet transaction ID: %w", err)
	}
	return hex.EncodeToString(value[:]), nil
}

func stableAdapterGUIDHex(networkID string) (string, error) {
	if !validHex(networkID, 32) {
		return "", errors.New("cannot derive LocalNet Wintun adapter GUID from an invalid network ID")
	}
	// A stable, domain-separated identifier makes repeated start/stop cycles
	// reopen the same Wintun adapter instead of leaving a new adapter behind
	// for every transaction. It is an identifier, not an authentication secret.
	material := "LocalNet/WintunAdapter/v1:" + strings.ToLower(networkID)
	digest := sha256.Sum256([]byte(material))
	value := digest[:16]
	value[6] = (value[6] & 0x0f) | 0x50
	value[8] = (value[8] & 0x3f) | 0x80
	return hex.EncodeToString(value), nil
}

func stringsEqualFold(left, right string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		a, b := left[i], right[i]
		if a >= 'A' && a <= 'Z' {
			a += 'a' - 'A'
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}
