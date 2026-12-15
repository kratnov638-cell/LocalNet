//go:build windows

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type memoryTransactionJournal struct {
	data      []byte
	failWrite bool
}

func TestReadOnlyNetworkTransactionStoreDoesNotCreateProgramDataDirectory(t *testing.T) {
	programData := t.TempDir()
	localNetDirectory := filepath.Join(programData, "LocalNet")
	t.Setenv("ProgramData", programData)

	store, err := loadNetworkTransactionStoreReadOnly()
	if err != nil {
		t.Fatalf("load read-only network transaction store: %v", err)
	}
	if store == nil {
		t.Fatal("read-only network transaction store is nil")
	}
	if _, err := os.Stat(localNetDirectory); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only startup created or unexpectedly found ProgramData directory: %v", err)
	}
}

func (memory *memoryTransactionJournal) read(_ string) ([]byte, error) {
	if len(memory.data) == 0 {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), memory.data...), nil
}

func (memory *memoryTransactionJournal) write(_ string, data []byte) error {
	if memory.failWrite {
		return errors.New("injected journal write failure")
	}
	memory.data = append([]byte(nil), data...)
	return nil
}

func newTestNetworkTransactionStore(t *testing.T, memory *memoryTransactionJournal) *networkTransactionStore {
	t.Helper()
	store, err := newNetworkTransactionStoreAt(
		"memory://LocalNet/tunnel-transaction.dpapi",
		memory.read,
		memory.write,
		dpapiProtectWithEntropy,
		dpapiUnprotectWithEntropy,
	)
	if err != nil {
		t.Fatalf("newNetworkTransactionStoreAt: %v", err)
	}
	return store
}

func TestProtectedNetworkTransactionEnvelopeRoundTripsWithDPAPI(t *testing.T) {
	tx := testNetworkTransaction(t)
	envelope, err := encodeProtectedNetworkTransaction(tx, dpapiProtectWithEntropy)
	if err != nil {
		t.Fatal(err)
	}
	if len(envelope) <= networkTransactionEnvelopeSize || string(envelope[:4]) != "LNTX" {
		t.Fatalf("protected journal envelope is malformed: %x", envelope[:min(len(envelope), 16)])
	}
	if bytes.Contains(envelope, []byte(tx.OverlayPrefix)) || bytes.Contains(envelope, []byte(tx.LocalOverlayIPv4)) {
		t.Fatal("protected journal envelope contains plaintext network metadata")
	}
	decoded, err := decodeProtectedNetworkTransaction(envelope, dpapiUnprotectWithEntropy)
	if err != nil || decoded != tx {
		t.Fatalf("DPAPI journal round trip failed: %#v, %v", decoded, err)
	}
	corrupt := append([]byte(nil), envelope...)
	corrupt[len(corrupt)-1] ^= 0x80
	if _, err := decodeProtectedNetworkTransaction(corrupt, dpapiUnprotectWithEntropy); err == nil {
		t.Fatal("corrupted DPAPI journal was accepted")
	}
}

func TestNetworkTransactionStoreSavesAndReloadsProtectedJournal(t *testing.T) {
	memory := &memoryTransactionJournal{}
	store := newTestNetworkTransactionStore(t, memory)
	tx := testNetworkTransaction(t)
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if len(memory.data) == 0 || bytes.Contains(memory.data, []byte(tx.OverlayPrefix)) {
		t.Fatal("journal store did not persist a protected envelope")
	}
	reloadedStore := newTestNetworkTransactionStore(t, memory)
	reloaded, ok := reloadedStore.Current()
	if !ok || reloaded != tx {
		t.Fatalf("protected transaction did not reload: %#v, %v", reloaded, ok)
	}
}

func TestNetworkTransactionStoreBlocksNewTransactionUntilRollback(t *testing.T) {
	memory := &memoryTransactionJournal{}
	store := newTestNetworkTransactionStore(t, memory)
	first := testNetworkTransaction(t)
	if err := store.Save(first); err != nil {
		t.Fatal(err)
	}
	second, err := newNetworkTransaction(
		"44444444444444444444444444444444",
		first.NetworkID,
		first.OverlayPrefix,
		first.LocalOverlayIPv4,
		"55555555555555555555555555555555",
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(second); err == nil {
		t.Fatal("store replaced an active transaction")
	}
	if err := first.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(first); err != nil {
		t.Fatal(err)
	}
	if err := first.FinishRollback(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(first); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(second); err != nil {
		t.Fatalf("store did not accept a new transaction after rollback: %v", err)
	}
}

func TestNetworkTransactionStoreWriteFailureDoesNotAdvanceCurrentState(t *testing.T) {
	memory := &memoryTransactionJournal{failWrite: true}
	store := newTestNetworkTransactionStore(t, memory)
	tx := testNetworkTransaction(t)
	if err := store.Save(tx); err == nil {
		t.Fatal("store ignored an injected persistence failure")
	}
	if _, ok := store.Current(); ok {
		t.Fatal("store advanced its in-memory state after persistence failed")
	}
}

func TestNetworkTransactionStoreRejectsJournalPhaseRegression(t *testing.T) {
	memory := &memoryTransactionJournal{}
	store := newTestNetworkTransactionStore(t, memory)
	tx := testNetworkTransaction(t)
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	changedNetwork := tx
	changedNetwork.NetworkID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := store.Save(changedNetwork); err == nil {
		t.Fatal("store accepted a changed network identity inside one transaction")
	}
	unverifiedAdapter := tx
	unverifiedAdapter.AdapterLUID = "0000000000000019"
	unverifiedAdapter.InterfaceIndex = 19
	unverifiedAdapter.AdapterCreatedByLocalNet = true
	unverifiedAdapter.Phase = transactionAdapterReady
	if err := store.Save(unverifiedAdapter); err == nil {
		t.Fatal("store accepted an adapter as newly owned without a persisted create intent")
	}
	if err := tx.RecordAdapterCreateIntent(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	regressed := tx
	regressed.Phase = transactionPlanned
	regressed.AdapterCreatePending = false
	if err := store.Save(regressed); err == nil {
		t.Fatal("store accepted a journal phase regression")
	}
}

func TestNetworkTransactionStoreAllowsCrashFoundAdapterToRemainUnowned(t *testing.T) {
	memory := &memoryTransactionJournal{}
	store := newTestNetworkTransactionStore(t, memory)
	tx := testNetworkTransaction(t)
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAdapterCreateIntent(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.ResolveAdapterCreateFound("000000000000001b", 27, true); err != nil {
		t.Fatal(err)
	}
	if tx.AdapterCreatedByLocalNet {
		t.Fatal("post-crash adapter discovery claimed creation ownership")
	}
	if err := store.Save(tx); err != nil {
		t.Fatalf("store rejected conservative unowned adapter resolution: %v", err)
	}
	if err := tx.FinishRollback(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
}

func TestNetworkTransactionStorePersistsRouteWriteAheadLifecycle(t *testing.T) {
	memory := &memoryTransactionJournal{}
	store := newTestNetworkTransactionStore(t, memory)
	tx := testNetworkTransaction(t)
	tx.RouteRequired = true
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAdapterCreateIntent(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAdapterReady("0000000000000023", 35, false, true); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStarted(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordRouteObservation(false, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressIntent(false); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressPresent(true); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordRoutePresent(true, 23, localNetConnectedRouteProtocol, localNetConnectedRouteOrigin); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	reloaded := newTestNetworkTransactionStore(t, memory)
	persisted, ok := reloaded.Current()
	if !ok || persisted != tx || persisted.Phase != transactionRouteReady || !persisted.RouteOwned {
		t.Fatalf("route-ready transaction did not survive protected-store reload: %#v, %v", persisted, ok)
	}
	changedOwnership := persisted
	changedOwnership.RouteOwned = false
	changedOwnership.RouteWasPreexisting = true
	if err := reloaded.Save(changedOwnership); err == nil {
		t.Fatal("store accepted weakening of route ownership evidence")
	}
}

func TestNetworkTransactionStorePreservesPreexistingAddressEvidenceWhenIntentResolvesAbsent(t *testing.T) {
	memory := &memoryTransactionJournal{}
	store := newTestNetworkTransactionStore(t, memory)
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterReady("000000000000001c", 28, false, true); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStarted(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressIntent(true); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.ResolveAddressIntentAbsent(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatalf("store rejected address-absent resolution that preserves prior evidence: %v", err)
	}
	if !tx.AddressWasPreexisting {
		t.Fatal("pre-existing address evidence was lost during recovery")
	}
}

func TestNetworkRecoveryReducerPersistsEachJournalStepOnlyToMemoryStore(t *testing.T) {
	memory := &memoryTransactionJournal{}
	store := newTestNetworkTransactionStore(t, memory)
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterCreateIntent(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAdapterReady("000000000000001d", 29, true, true); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStarted(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressIntent(false); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressPresent(true); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordWireGuardStarted(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}

	finding := networkResourceFinding{Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID, InterfaceIndex: tx.InterfaceIndex, Address: "present"}
	current := tx
	for step := 0; step < 8; step++ {
		next, complete, err := reconcileNetworkTransactionObservation(current, finding)
		if err != nil {
			t.Fatalf("recovery reduction step %d: %v", step, err)
		}
		changed := next != current
		if changed {
			if err := store.Save(next); err != nil {
				t.Fatalf("persist in-memory recovery candidate step %d: %v", step, err)
			}
			current = next
		}
		if complete || !changed {
			break
		}
	}
	if current.Phase != transactionRollbackPending || !current.AddressOwned || !current.AddressPresent || current.WireGuardStarted || !current.TUNSessionOpen {
		t.Fatalf("unexpected in-memory recovery checkpoint after owned-address absence: %#v", current)
	}
	reloaded := newTestNetworkTransactionStore(t, memory)
	if persisted, ok := reloaded.Current(); !ok || persisted != current {
		t.Fatalf("memory DPAPI journal did not reload the intermediate recovery checkpoint: %#v, %v", persisted, ok)
	}

	absent := finding
	absent.Address = "absent"
	var finished networkTransaction
	complete := false
	var err error
	for step := 0; step < 4; step++ {
		finished, complete, err = reconcileNetworkTransactionObservation(current, absent)
		if err != nil {
			t.Fatalf("final recovery step %d: %v", step, err)
		}
		changed := finished != current
		if changed {
			if err := store.Save(finished); err != nil {
				t.Fatalf("persist completed in-memory recovery step %d: %v", step, err)
			}
			current = finished
		}
		if complete || !changed {
			break
		}
	}
	if !complete {
		t.Fatalf("recovery did not reach rolled-back state: %#v", current)
	}
	reloaded = newTestNetworkTransactionStore(t, memory)
	persisted, ok := reloaded.Current()
	if !ok || persisted.Phase != transactionRolledBack || !persisted.AdapterOrphaned || persisted.AddressOwned {
		t.Fatalf("completed recovery journal did not reload safely: %#v, %v", persisted, ok)
	}
}
