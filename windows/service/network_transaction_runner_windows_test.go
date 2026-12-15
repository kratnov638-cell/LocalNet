//go:build windows

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"testing"

	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

type runnerMemoryJournal struct {
	current *networkTransaction
	writes  int
	failAt  int
	failed  bool
}

func (journal *runnerMemoryJournal) Current() (networkTransaction, bool) {
	if journal.current == nil {
		return networkTransaction{}, false
	}
	return *journal.current, true
}

func (journal *runnerMemoryJournal) Save(next networkTransaction) error {
	journal.writes++
	if journal.failAt != 0 && journal.writes == journal.failAt && !journal.failed {
		journal.failed = true
		return errors.New("injected transaction journal write failure")
	}
	if err := next.Validate(); err != nil {
		return err
	}
	if journal.current != nil {
		previous := *journal.current
		if previous.TransactionID != next.TransactionID || !validPersistedTransactionTransition(previous.Phase, next.Phase) {
			return errors.New("fake journal rejected transaction identity or phase transition")
		}
		if err := validatePersistedTransactionUpdate(previous, next); err != nil {
			return err
		}
	}
	copyOfNext := next
	journal.current = &copyOfNext
	return nil
}

type fakeTunnelNetworkResources struct {
	addressPresent               bool
	routePresent                 bool
	routeOwnedByAddress          bool
	keepRouteAfterAddressRemoval bool
	addressAddAfterError         bool
	addressAddOwnedError         bool
	addressAddError              error
	addressRemoveError           error
	addressAdds                  int
	addressRemoves               int
}

func (resources *fakeTunnelNetworkResources) ObserveAddress(_ uint64, _ uint32, _ netip.Addr, _ netip.Prefix) (networkResourcePresence, error) {
	if resources.addressPresent {
		return networkResourcePresent, nil
	}
	return networkResourceAbsent, nil
}

func (resources *fakeTunnelNetworkResources) VerifyAddressReady(_ uint64, _ uint32, _ netip.Addr, _ netip.Prefix) error {
	if !resources.addressPresent {
		return errors.New("fake pre-existing address is absent")
	}
	return nil
}

func (resources *fakeTunnelNetworkResources) AddAddress(_ uint64, _ uint32, _ netip.Addr, _ netip.Prefix) error {
	resources.addressAdds++
	if resources.addressAddError != nil {
		if resources.addressAddAfterError {
			resources.addressPresent = true
			if !resources.routePresent {
				resources.routePresent = true
				resources.routeOwnedByAddress = true
			}
		}
		if resources.addressAddOwnedError {
			return &networkResourceMutationError{Created: true, Cause: resources.addressAddError}
		}
		return resources.addressAddError
	}
	resources.addressPresent = true
	if !resources.routePresent {
		resources.routePresent = true
		resources.routeOwnedByAddress = true
	}
	return nil
}

func (resources *fakeTunnelNetworkResources) RemoveAddress(_ uint64, _ uint32, _ netip.Addr, _ netip.Prefix) error {
	resources.addressRemoves++
	if resources.addressRemoveError != nil {
		return resources.addressRemoveError
	}
	resources.addressPresent = false
	if resources.routeOwnedByAddress && !resources.keepRouteAfterAddressRemoval {
		resources.routePresent = false
		resources.routeOwnedByAddress = false
	}
	return nil
}

func (resources *fakeTunnelNetworkResources) ObserveRoute(luid uint64, index uint32, prefix netip.Prefix) (networkResourcePresence, networkRouteObservation, error) {
	if resources.routePresent {
		return networkResourcePresent, networkRouteObservation{
			Prefix: prefix, InterfaceLUID: fmt.Sprintf("%016x", luid), InterfaceIndex: index,
			NextHop: netip.IPv4Unspecified(), Metric: 17, Protocol: 2, Origin: 0,
		}, nil
	}
	return networkResourceAbsent, networkRouteObservation{}, nil
}

func newTestTunnelTransactionRunner(t *testing.T, journal networkTransactionJournal, resources *fakeTunnelNetworkResources) *tunnelTransactionRunner {
	t.Helper()
	if journal == nil {
		journal = &runnerMemoryJournal{}
	}
	if resources == nil {
		resources = &fakeTunnelNetworkResources{}
	}
	factory := func(_ string, guid string, _ int) (*windowsWintunDevice, error) {
		channel := tuntest.NewChannelTUN()
		return &windowsWintunDevice{
			Device: channel.TUN(), AdapterGUID: guid, AdapterLUID: "0000000000001234",
			InterfaceIndex: 42, CreatedByLocalNet: false,
		}, nil
	}
	runner, err := newTunnelTransactionRunner(journal, controlNetworkData{
		NetworkID: "22222222222222222222222222222222", OverlayPrefix: "10.77.0.0/24", LocalOverlayIPv4: "10.77.0.1",
	}, factory, resources)
	if err != nil {
		t.Fatal(err)
	}
	runner.observeAdapter = func(tx networkTransaction) (networkResourceFinding, error) {
		if tx.AdapterLUID == "" {
			return networkResourceFinding{Adapter: "absent", Address: "not_applicable", Route: "not_applicable"}, nil
		}
		return networkResourceFinding{
			Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID,
			InterfaceIndex: tx.InterfaceIndex, Address: "not_applicable", Route: "not_applicable",
		}, nil
	}
	return runner
}

func TestTunnelTransactionRunnerCompletesAndRollsBackFullLifecycleInMemory(t *testing.T) {
	journal := &runnerMemoryJournal{}
	resources := &fakeTunnelNetworkResources{}
	runner := newTestTunnelTransactionRunner(t, journal, resources)
	device, err := runner.prepare()
	if err != nil {
		t.Fatalf("prepare transaction: %v", err)
	}
	if device == nil || runner.tx.Phase != transactionRouteReady || !runner.tx.AddressOwned || !runner.tx.RouteOwned {
		t.Fatalf("unexpected prepared transaction: %#v", runner.tx)
	}
	if err := runner.commitWireGuardStarted(); err != nil {
		t.Fatalf("commit transaction: %v", err)
	}
	if runner.tx.Phase != transactionCommitted || !runner.tx.WireGuardStarted {
		t.Fatalf("transaction did not commit: %#v", runner.tx)
	}
	if err := runner.rollback(nil); err != nil {
		t.Fatalf("rollback committed transaction: %v", err)
	}
	if runner.tx.Phase != transactionRolledBack || resources.addressPresent || resources.routePresent ||
		resources.addressRemoves != 1 || runner.tunDevice != nil {
		t.Fatalf("rollback did not clean only LocalNet-owned resources: tx=%#v resources=%#v", runner.tx, resources)
	}
	if err := runner.rollback(nil); err != nil {
		t.Fatalf("idempotent second rollback: %v", err)
	}
}

func TestStableAdapterGUIDIsDeterministicAndNetworkScoped(t *testing.T) {
	first, err := stableAdapterGUIDHex("22222222222222222222222222222222")
	if err != nil {
		t.Fatal(err)
	}
	second, err := stableAdapterGUIDHex("22222222222222222222222222222222")
	if err != nil {
		t.Fatal(err)
	}
	other, err := stableAdapterGUIDHex("33333333333333333333333333333333")
	if err != nil {
		t.Fatal(err)
	}
	if first != second || first == other {
		t.Fatalf("adapter GUID derivation is not deterministic/network-scoped: first=%s second=%s other=%s", first, second, other)
	}
	if len(first) != 32 || first[12] != '5' || (first[16] != '8' && first[16] != '9' && first[16] != 'a' && first[16] != 'b') {
		t.Fatalf("derived adapter GUID does not have RFC 4122 version/variant bits: %s", first)
	}
	if _, err := stableAdapterGUIDHex("not-a-network-id"); err == nil {
		t.Fatal("invalid network ID unexpectedly produced an adapter GUID")
	}
}

func TestTunnelTransactionRunnerPreservesPreexistingAddressAndRoute(t *testing.T) {
	journal := &runnerMemoryJournal{}
	resources := &fakeTunnelNetworkResources{addressPresent: true, routePresent: true}
	runner := newTestTunnelTransactionRunner(t, journal, resources)
	if _, err := runner.prepare(); err != nil {
		t.Fatal(err)
	}
	if !runner.tx.AddressWasPreexisting || runner.tx.AddressOwned || !runner.tx.RouteWasPreexisting || runner.tx.RouteOwned {
		t.Fatalf("pre-existing resources were claimed: %#v", runner.tx)
	}
	if err := runner.commitWireGuardStarted(); err != nil {
		t.Fatal(err)
	}
	if err := runner.rollback(nil); err != nil {
		t.Fatal(err)
	}
	if !resources.addressPresent || !resources.routePresent || resources.addressRemoves != 0 {
		t.Fatalf("rollback changed pre-existing resources: %#v", resources)
	}
}

func TestTunnelTransactionRunnerRetriesRollbackAfterJournalWriteFailure(t *testing.T) {
	journal := &runnerMemoryJournal{failAt: 7}
	resources := &fakeTunnelNetworkResources{}
	runner := newTestTunnelTransactionRunner(t, journal, resources)
	if _, err := runner.prepare(); !errors.Is(err, errNetworkJournalPersist) {
		t.Fatalf("prepare error = %v, want journal persistence failure", err)
	}
	if !resources.addressPresent {
		t.Fatal("injected failure did not occur after the address mutation")
	}
	if err := runner.rollback(nil); err != nil {
		t.Fatalf("retry write-ahead rollback after transient journal failure: %v", err)
	}
	if runner.tx.Phase != transactionRolledBack || resources.addressPresent || resources.routePresent {
		t.Fatalf("rollback did not recover after persistence retry: tx=%#v resources=%#v", runner.tx, resources)
	}
}

func TestTunnelTransactionRunnerPersistsRollbackIntentBeforeRetryCleanup(t *testing.T) {
	journal := &runnerMemoryJournal{}
	resources := &fakeTunnelNetworkResources{}
	runner := newTestTunnelTransactionRunner(t, journal, resources)
	if _, err := runner.prepare(); err != nil {
		t.Fatal(err)
	}
	if runner.tx.Phase != transactionRouteReady || !resources.addressPresent || !resources.routePresent {
		t.Fatalf("unexpected pre-rollback state: tx=%#v resources=%#v", runner.tx, resources)
	}
	journal.failAt = journal.writes + 1
	if err := runner.rollback(nil); !errors.Is(err, errNetworkJournalPersist) {
		t.Fatalf("first rollback should fail its write-ahead journal save: %v", err)
	}
	if runner.tx.Phase != transactionRouteReady || journal.current.Phase != transactionRouteReady || !resources.addressPresent || !resources.routePresent {
		t.Fatalf("failed write-ahead transition changed transaction or OS resources: tx=%#v persisted=%#v resources=%#v", runner.tx, journal.current, resources)
	}
	if err := runner.rollback(nil); err != nil {
		t.Fatalf("retry rollback after write-ahead failure: %v", err)
	}
	if runner.tx.Phase != transactionRolledBack || journal.current.Phase != transactionRolledBack || resources.addressPresent || resources.routePresent {
		t.Fatalf("retry did not persist rollback intent before completing cleanup: tx=%#v persisted=%#v resources=%#v", runner.tx, journal.current, resources)
	}
}

func TestTunnelTransactionRunnerPersistsRecoveryResumeBeforeRetryCleanup(t *testing.T) {
	journal := &runnerMemoryJournal{}
	resources := &fakeTunnelNetworkResources{}
	runner := newTestTunnelTransactionRunner(t, journal, resources)
	if _, err := runner.prepare(); err != nil {
		t.Fatal(err)
	}
	if err := runner.tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	if err := runner.persist(); err != nil {
		t.Fatal(err)
	}
	if err := runner.requireRecovery("address_remove_failed", errors.New("simulated prior cleanup failure")); err == nil {
		t.Fatal("expected the recovery marker to return its cause")
	}
	if runner.tx.Phase != transactionNeedsRecovery || journal.current.Phase != transactionNeedsRecovery {
		t.Fatalf("transaction did not enter durable recovery state: tx=%#v persisted=%#v", runner.tx, journal.current)
	}
	journal.failAt = journal.writes + 1
	if err := runner.rollback(nil); !errors.Is(err, errNetworkJournalPersist) {
		t.Fatalf("resume recovery should fail its write-ahead save: %v", err)
	}
	if runner.tx.Phase != transactionNeedsRecovery || journal.current.Phase != transactionNeedsRecovery || !resources.addressPresent || !resources.routePresent {
		t.Fatalf("failed recovery resume changed transaction or OS resources: tx=%#v persisted=%#v resources=%#v", runner.tx, journal.current, resources)
	}
	if err := runner.rollback(nil); err != nil {
		t.Fatalf("retry recovery resume: %v", err)
	}
	if runner.tx.Phase != transactionRolledBack || journal.current.Phase != transactionRolledBack || resources.addressPresent || resources.routePresent {
		t.Fatalf("recovery retry did not persist resume before cleanup: tx=%#v persisted=%#v resources=%#v", runner.tx, journal.current, resources)
	}
}

func TestTunnelTransactionRunnerClosesEngineOwnedTUNWhenRollbackIntentSaveFails(t *testing.T) {
	journal := &runnerMemoryJournal{}
	resources := &fakeTunnelNetworkResources{}
	runner := newTestTunnelTransactionRunner(t, journal, resources)
	if _, err := runner.prepare(); err != nil {
		t.Fatal(err)
	}
	tunDevice := runner.tunDevice.Device
	engine := device.NewDevice(tunDevice, bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
	if err := engine.Up(); err != nil {
		t.Fatalf("start in-memory WireGuard engine: %v", err)
	}
	if err := runner.tx.RecordWireGuardStarted(); err != nil {
		t.Fatal(err)
	}
	if err := runner.persist(); err != nil {
		t.Fatal(err)
	}
	journal.failAt = journal.writes + 1
	if err := runner.rollback(engine); !errors.Is(err, errNetworkJournalPersist) {
		t.Fatalf("rollback should stop after its write-ahead save fails: %v", err)
	}
	if runner.tunDevice != nil {
		t.Fatal("WireGuard Device.Close did not release its owned TUN handle")
	}
	if _, err := tunDevice.Read([][]byte{make([]byte, 1500)}, make([]int, 1), 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("WireGuard Device.Close did not close its owned TUN: %v", err)
	}
	if runner.tx.Phase != transactionWireGuardStarted || !resources.addressPresent || !resources.routePresent || journal.current.Phase != transactionWireGuardStarted {
		t.Fatalf("failed write-ahead save mutated transaction or resources: tx=%#v persisted=%#v resources=%#v", runner.tx, journal.current, resources)
	}
	if err := runner.rollback(nil); err != nil {
		t.Fatalf("retry rollback after runtime close: %v", err)
	}
	if runner.tx.Phase != transactionRolledBack || resources.addressPresent || resources.routePresent {
		t.Fatalf("retry did not complete rollback after runtime was closed: tx=%#v resources=%#v", runner.tx, resources)
	}
}

func TestTunnelTransactionRunnerFailsClosedWhenRouteAppearsAfterFailedCreate(t *testing.T) {
	journal := &runnerMemoryJournal{}
	resources := &fakeTunnelNetworkResources{
		addressAddError: errors.New("injected address create failure after OS mutation"), addressAddAfterError: true,
	}
	runner := newTestTunnelTransactionRunner(t, journal, resources)
	if _, err := runner.prepare(); err == nil {
		t.Fatal("prepare ignored the address create failure")
	}
	err := runner.rollback(nil)
	if err == nil || runner.tx.Phase != transactionNeedsRecovery || runner.tx.RecoveryCode != "address_ownership_ambiguous" {
		t.Fatalf("ambiguous post-intent address was not retained for manual recovery: tx=%#v err=%v", runner.tx, err)
	}
	if !resources.addressPresent || !resources.routePresent || resources.addressRemoves != 0 || runner.tunDevice != nil {
		t.Fatalf("ambiguous address/connected route was deleted or tunnel handle left open: resources=%#v tun=%v", resources, runner.tunDevice)
	}
}

func TestTunnelTransactionRunnerJournalsAddressCreatedBeforeDADFailureForRollback(t *testing.T) {
	journal := &runnerMemoryJournal{}
	resources := &fakeTunnelNetworkResources{
		addressAddError:      errors.New("injected DAD failure after successful CreateUnicastIpAddressEntry"),
		addressAddAfterError: true, addressAddOwnedError: true,
	}
	runner := newTestTunnelTransactionRunner(t, journal, resources)
	if _, err := runner.prepare(); err == nil {
		t.Fatal("prepare ignored the DAD failure")
	}
	if !runner.tx.AddressPresent || !runner.tx.AddressOwned || runner.tx.AddressCreatePending {
		t.Fatalf("successful address create was not durably recorded as owned before rollback: %#v", runner.tx)
	}
	if err := runner.rollback(nil); err != nil {
		t.Fatalf("rollback after DAD failure: %v", err)
	}
	if runner.tx.Phase != transactionRolledBack || resources.addressPresent || resources.routePresent || resources.addressRemoves != 1 {
		t.Fatalf("DAD failure did not roll back the created address and connected route: tx=%#v resources=%#v", runner.tx, resources)
	}
}

func TestTunnelTransactionRunnerResolvesAdapterIntentWhenWintunOpenFails(t *testing.T) {
	journal := &runnerMemoryJournal{}
	factory := func(string, string, int) (*windowsWintunDevice, error) {
		return nil, errors.New("injected Wintun open failure")
	}
	runner, err := newTunnelTransactionRunner(journal, controlNetworkData{
		NetworkID: "22222222222222222222222222222222", OverlayPrefix: "10.77.0.0/24", LocalOverlayIPv4: "10.77.0.1",
	}, factory, &fakeTunnelNetworkResources{})
	if err != nil {
		t.Fatal(err)
	}
	runner.observeAdapter = func(networkTransaction) (networkResourceFinding, error) {
		return networkResourceFinding{Adapter: "absent"}, nil
	}
	if _, err := runner.prepare(); err == nil {
		t.Fatal("prepare ignored Wintun open failure")
	}
	if err := runner.rollback(nil); err != nil {
		t.Fatal(err)
	}
	if runner.tx.Phase != transactionRolledBack || runner.tx.AdapterCreatePending || runner.tx.AdapterLUID != "" {
		t.Fatalf("absent adapter intent did not resolve cleanly: %#v", runner.tx)
	}
}

func TestRecoverPendingTunnelTransactionRefreshesVerifiedInterfaceIndex(t *testing.T) {
	journal := &runnerMemoryJournal{}
	resources := &fakeTunnelNetworkResources{}
	runner := newTestTunnelTransactionRunner(t, journal, resources)
	if _, err := runner.prepare(); err != nil {
		t.Fatal(err)
	}
	if err := runner.commitWireGuardStarted(); err != nil {
		t.Fatal(err)
	}
	journal.current.InterfaceIndex = 41 // persisted index from the interrupted process
	observe := func(tx networkTransaction) (networkResourceFinding, error) {
		return networkResourceFinding{
			Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID,
			InterfaceIndex: 42, Address: "present", Route: "present",
		}, nil
	}
	if err := recoverPendingTunnelTransactionWithObserver(journal, resources, observe); err != nil {
		t.Fatalf("recover interrupted transaction: %v", err)
	}
	if journal.current == nil || journal.current.Phase != transactionRolledBack || journal.current.InterfaceIndex != 42 {
		t.Fatalf("recovery did not persist the verified current interface index and rollback: %#v", journal.current)
	}
	if resources.addressPresent || resources.routePresent || resources.addressRemoves != 1 {
		t.Fatalf("recovery did not remove only the transaction-owned address: %#v", resources)
	}
}

func TestRecoverPendingTunnelTransactionPreservesResourcesOnAdapterIdentityMismatch(t *testing.T) {
	journal := &runnerMemoryJournal{}
	resources := &fakeTunnelNetworkResources{}
	runner := newTestTunnelTransactionRunner(t, journal, resources)
	if _, err := runner.prepare(); err != nil {
		t.Fatal(err)
	}
	if err := runner.commitWireGuardStarted(); err != nil {
		t.Fatal(err)
	}
	observe := func(tx networkTransaction) (networkResourceFinding, error) {
		return networkResourceFinding{
			Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: "00000000000000ff",
			InterfaceIndex: tx.InterfaceIndex + 1, Address: "present", Route: "present",
		}, nil
	}
	if err := recoverPendingTunnelTransactionWithObserver(journal, resources, observe); err == nil {
		t.Fatal("recovery accepted an adapter with a different LUID")
	}
	if journal.current == nil || journal.current.Phase != transactionNeedsRecovery || journal.current.RecoveryCode != "adapter_identity_ambiguous" {
		t.Fatalf("adapter mismatch did not persist a fail-closed recovery state: %#v", journal.current)
	}
	if !resources.addressPresent || !resources.routePresent || resources.addressRemoves != 0 {
		t.Fatalf("adapter mismatch changed network resources: %#v", resources)
	}
}

func TestRecoverPendingTunnelTransactionIsNoOpWithoutPendingJournal(t *testing.T) {
	journal := &runnerMemoryJournal{}
	resources := &fakeTunnelNetworkResources{}
	if err := recoverPendingTunnelTransaction(journal, resources); err != nil {
		t.Fatalf("recovery with no journal: %v", err)
	}
	if journal.writes != 0 || resources.addressRemoves != 0 {
		t.Fatalf("empty journal caused recovery side effects: journal=%#v resources=%#v", journal, resources)
	}
}

func TestNetworkTransactionRecoveryRetryableOnlyForSafePendingStates(t *testing.T) {
	journal := &runnerMemoryJournal{}
	if networkTransactionRecoveryRetryable(journal) {
		t.Fatal("empty journal must not request recovery retries")
	}
	tx := testNetworkTransaction(t)
	if err := tx.MarkNeedsRecovery("route_remove_failed"); err != nil {
		t.Fatal(err)
	}
	journal.current = &tx
	if !networkTransactionRecoveryRetryable(journal) {
		t.Fatal("route-only recovery must be retryable")
	}
	if err := tx.MarkNeedsRecovery("address_remove_failed"); err != nil {
		t.Fatal(err)
	}
	journal.current = &tx
	if !networkTransactionRecoveryRetryable(journal) {
		t.Fatal("owned-address cleanup failure must be retryable")
	}
	if err := tx.MarkNeedsRecovery("adapter_identity_ambiguous"); err != nil {
		t.Fatal(err)
	}
	journal.current = &tx
	if networkTransactionRecoveryRetryable(journal) {
		t.Fatal("ambiguous adapter identity must not be retried automatically")
	}
	if err := tx.MarkNeedsRecovery("tun_stop_failed"); err != nil {
		t.Fatal(err)
	}
	journal.current = &tx
	if networkTransactionRecoveryRetryable(journal) {
		t.Fatal("a failed in-process TUN close must not be retried with a recovery runner that has no handle")
	}
	tx.Phase = transactionRolledBack
	tx.RecoveryCode = ""
	journal.current = &tx
	if networkTransactionRecoveryRetryable(journal) {
		t.Fatal("rolled-back transaction must not request recovery retries")
	}
}

func TestRecoverPendingTunnelTransactionRetriesDerivedRouteObservation(t *testing.T) {
	journal := &runnerMemoryJournal{}
	resources := &fakeTunnelNetworkResources{keepRouteAfterAddressRemoval: true}
	runner := newTestTunnelTransactionRunner(t, journal, resources)
	if _, err := runner.prepare(); err != nil {
		t.Fatal(err)
	}
	if err := runner.commitWireGuardStarted(); err != nil {
		t.Fatal(err)
	}
	observe := func(tx networkTransaction) (networkResourceFinding, error) {
		return networkResourceFinding{
			Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID,
			InterfaceIndex: tx.InterfaceIndex, Address: "absent", Route: "present",
		}, nil
	}
	if err := recoverPendingTunnelTransactionWithObserver(journal, resources, observe); err == nil {
		t.Fatal("recovery must not finish while Windows still reports the derived connected route")
	}
	if journal.current == nil || journal.current.Phase != transactionNeedsRecovery || journal.current.RecoveryCode != "route_remove_failed" || resources.addressPresent || !resources.routePresent {
		t.Fatalf("first recovery attempt did not retain the route-only recovery state: tx=%#v resources=%#v", journal.current, resources)
	}
	resources.routePresent = false // Windows has now removed the route as a side effect of address deletion.
	if err := recoverPendingTunnelTransactionWithObserver(journal, resources, observe); err != nil {
		t.Fatalf("retry route observation after Windows convergence: %v", err)
	}
	if journal.current.Phase != transactionRolledBack || resources.addressPresent || resources.routePresent {
		t.Fatalf("retry did not complete rollback after route disappearance: tx=%#v resources=%#v", journal.current, resources)
	}
}
