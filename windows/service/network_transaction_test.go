package main

import "testing"

func testNetworkTransaction(t *testing.T) networkTransaction {
	t.Helper()
	tx, err := newNetworkTransaction(
		"11111111111111111111111111111111",
		"22222222222222222222222222222222",
		"10.77.0.0/24",
		"10.77.0.1",
		"33333333333333333333333333333333",
	)
	if err != nil {
		t.Fatalf("newNetworkTransaction: %v", err)
	}
	return tx
}

func TestNetworkTransactionCompletesAndRollsBackOwnedResources(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterCreateIntent(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAdapterReady("0000000000000012", 12, true, true); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStarted(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressIntent(false); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressPresent(true); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordWireGuardStarted(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	encoded, err := encodeNetworkTransaction(tx)
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := decodeNetworkTransaction(encoded)
	if err != nil || reloaded != tx {
		t.Fatalf("journal round trip failed: %#v, %v", reloaded, err)
	}

	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordWireGuardStopped(); err != nil {
		t.Fatal(err)
	}
	if err := tx.ConfirmAddressRollback(true); err != nil {
		t.Fatal(err)
	}
	if err := tx.ReleaseAddressOwnershipAfterRollback(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStopped(); err != nil {
		t.Fatal(err)
	}
	if err := tx.FinishRollback(); err != nil {
		t.Fatal(err)
	}
	if tx.Phase != transactionRolledBack || !tx.AdapterOrphaned || tx.AddressPresent || tx.AddressOwned || tx.TUNSessionOpen || tx.WireGuardStarted {
		t.Fatalf("rollback did not leave only an unconfigured owned adapter: %#v", tx)
	}
}

func TestNetworkTransactionRequiresAndRollsBackOwnedOverlayRoute(t *testing.T) {
	tx := testNetworkTransaction(t)
	tx.RouteRequired = true
	if err := tx.RecordAdapterCreateIntent(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAdapterReady("0000000000000021", 33, false, true); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStarted(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordRouteObservation(false, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressIntent(false); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressPresent(true); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordWireGuardStarted(); err == nil {
		t.Fatal("WireGuard started before the connected overlay route was verified")
	}
	if err := tx.RecordRoutePresent(true, 23, localNetConnectedRouteProtocol, localNetConnectedRouteOrigin); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordWireGuardStarted(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordWireGuardStopped(); err != nil {
		t.Fatal(err)
	}
	if err := tx.ConfirmAddressRollback(true); err != nil {
		t.Fatal(err)
	}
	if err := tx.ReleaseAddressOwnershipAfterRollback(); err == nil {
		t.Fatal("address ownership was released before the dependent connected route was verified")
	}
	if err := tx.ConfirmRouteRollback(true); err != nil {
		t.Fatal(err)
	}
	if err := tx.ReleaseAddressOwnershipAfterRollback(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Validate(); err != nil {
		t.Fatalf("transaction invalid before TUN stop: %#v: %v", tx, err)
	}
	if err := tx.RecordTUNSessionStopped(); err != nil {
		t.Fatal(err)
	}
	if err := tx.FinishRollback(); err != nil {
		t.Fatal(err)
	}
	if tx.RoutePresent || tx.RouteOwned || tx.AddressPresent || tx.AddressOwned {
		t.Fatalf("rollback left transaction-owned overlay resources present: %#v", tx)
	}
}

func TestNetworkTransactionPreservesPreexistingOverlayRoute(t *testing.T) {
	tx := testNetworkTransaction(t)
	tx.RouteRequired = true
	if err := tx.RecordAdapterReady("0000000000000022", 34, false, true); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStarted(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordRouteObservation(true, 11, 2, 0); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressIntent(true); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressPresent(false); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordRoutePresent(false, 11, 2, 0); err != nil {
		t.Fatal(err)
	}
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	if err := tx.ConfirmRouteRollback(false); err != nil {
		t.Fatal(err)
	}
	if err := tx.ConfirmAddressRollback(false); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStopped(); err != nil {
		t.Fatal(err)
	}
	if err := tx.FinishRollback(); err != nil {
		t.Fatal(err)
	}
	if !tx.RoutePresent || tx.RouteOwned || !tx.RouteWasPreexisting {
		t.Fatalf("rollback did not preserve the pre-existing route: %#v", tx)
	}
}

func TestNetworkTransactionNeverRemovesPreexistingAddressOrAdapter(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterReady("0000000000000013", 13, false, true); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStarted(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressIntent(true); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressPresent(false); err != nil {
		t.Fatal(err)
	}
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordWireGuardStopped(); err != nil {
		t.Fatal(err)
	}
	if err := tx.ConfirmAddressRollback(false); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStopped(); err != nil {
		t.Fatal(err)
	}
	if err := tx.FinishRollback(); err != nil {
		t.Fatal(err)
	}
	if tx.AdapterOrphaned || !tx.AddressPresent || tx.AddressOwned {
		t.Fatalf("rollback changed pre-existing resources: %#v", tx)
	}
}

func TestNetworkTransactionCanOpenWintunAdapterWithoutClaimingCreationOwnership(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterCreateIntent(); err != nil {
		t.Fatal(err)
	}
	// Wintun CreateAdapter can reuse an existing adapter and exposes no
	// created/reused result. A successful open therefore cannot establish
	// deletion ownership, even when the adapter was absent in a prior scan.
	if err := tx.RecordAdapterReady("0000000000000019", 25, false, true); err != nil {
		t.Fatalf("record verified but unowned adapter: %v", err)
	}
	if tx.AdapterCreatedByLocalNet || tx.AdapterCreatePending || tx.AdapterLUID != "0000000000000019" {
		t.Fatalf("adapter ownership was inferred from CreateAdapter success: %#v", tx)
	}
	if err := tx.RecordTUNSessionStarted(); err != nil {
		t.Fatal(err)
	}
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStopped(); err != nil {
		t.Fatal(err)
	}
	if err := tx.FinishRollback(); err != nil {
		t.Fatal(err)
	}
	if tx.AdapterOrphaned || tx.AdapterCreatedByLocalNet {
		t.Fatalf("rollback treated an unowned adapter as a LocalNet orphan: %#v", tx)
	}
}

func TestNetworkTransactionRecoveryBlocksCommitUntilResumed(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterCreateIntent(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAdapterReady("0000000000000014", 14, true, true); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStarted(); err != nil {
		t.Fatal(err)
	}
	if err := tx.MarkNeedsRecovery("tun_stop_failed"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err == nil {
		t.Fatal("transaction committed while recovery was required")
	}
	encoded, err := encodeNetworkTransaction(tx)
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := decodeNetworkTransaction(encoded)
	if err != nil || reloaded.Phase != transactionNeedsRecovery || reloaded.RecoveryCode != "tun_stop_failed" {
		t.Fatalf("recovery journal did not survive reload: %#v, %v", reloaded, err)
	}
	if err := reloaded.ResumeRecovery(); err != nil {
		t.Fatal(err)
	}
	if reloaded.Phase != transactionRollbackPending || reloaded.RecoveryCode != "" {
		t.Fatalf("recovery did not resume into rollback: %#v", reloaded)
	}
}

func TestNetworkTransactionRecoveryPreservesAdapterOwnershipAmbiguityAfterCreateIntent(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterCreateIntent(); err != nil {
		t.Fatal(err)
	}
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	if err := tx.FinishRollback(); err == nil {
		t.Fatal("rollback ignored an unresolved adapter-create intent")
	}
	if err := tx.ResolveAdapterCreateFound("0000000000000016", 16, true); err != nil {
		t.Fatal(err)
	}
	if err := tx.FinishRollback(); err != nil {
		t.Fatal(err)
	}
	if tx.AdapterOrphaned || tx.AdapterCreatedByLocalNet || tx.AdapterLUID != "0000000000000016" {
		t.Fatalf("recovery incorrectly claimed ownership of an adapter found after a crash: %#v", tx)
	}
}

func TestNetworkTransactionRecoveryCanConfirmAdapterWasNotCreated(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterCreateIntent(); err != nil {
		t.Fatal(err)
	}
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	if err := tx.ResolveAdapterCreateAbsent(); err != nil {
		t.Fatal(err)
	}
	if err := tx.FinishRollback(); err != nil {
		t.Fatal(err)
	}
	if tx.AdapterOrphaned || tx.AdapterLUID != "" {
		t.Fatalf("recovery recorded an adapter that was not created: %#v", tx)
	}
}

func TestNetworkTransactionRecoveryResolvesCrashAfterAddressIntent(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterReady("0000000000000017", 17, false, true); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStarted(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressIntent(false); err != nil {
		t.Fatal(err)
	}
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	if err := tx.FinishRollback(); err == nil {
		t.Fatal("rollback ignored an unresolved address-create intent")
	}
	if err := tx.ResolveAddressIntentFound(true); err != nil {
		t.Fatal(err)
	}
	if err := tx.ConfirmAddressRollback(true); err != nil {
		t.Fatal(err)
	}
	if err := tx.ReleaseAddressOwnershipAfterRollback(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStopped(); err != nil {
		t.Fatal(err)
	}
	if err := tx.FinishRollback(); err != nil {
		t.Fatal(err)
	}
	if tx.AddressPresent || tx.AddressOwned {
		t.Fatalf("recovery left the transaction-owned address present: %#v", tx)
	}
}

func TestNetworkTransactionRecoveryCanConfirmAddressWasNotAdded(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterReady("0000000000000018", 18, false, true); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStarted(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressIntent(false); err != nil {
		t.Fatal(err)
	}
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	if err := tx.ResolveAddressIntentAbsent(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStopped(); err != nil {
		t.Fatal(err)
	}
	if err := tx.FinishRollback(); err != nil {
		t.Fatal(err)
	}
	if tx.AddressPresent || tx.AddressOwned || tx.AddressCreatePending {
		t.Fatalf("recovery recorded an address that was not added: %#v", tx)
	}
}

func TestNetworkTransactionRecoveryPreservesPreexistingAddressEvidenceWhenAddressIsAbsent(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterReady("000000000000001a", 26, false, true); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStarted(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressIntent(true); err != nil {
		t.Fatal(err)
	}
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	if err := tx.ResolveAddressIntentAbsent(); err != nil {
		t.Fatal(err)
	}
	if !tx.AddressWasPreexisting || tx.AddressPresent || tx.AddressOwned {
		t.Fatalf("recovery weakened pre-existing address evidence: %#v", tx)
	}
}

func TestNetworkTransactionJournalRejectsUnknownFieldsAndInvalidIdentity(t *testing.T) {
	tx := testNetworkTransaction(t)
	encoded, err := encodeNetworkTransaction(tx)
	if err != nil {
		t.Fatal(err)
	}
	withUnknown := append(append([]byte(nil), encoded[:len(encoded)-1]...), []byte(",\"unexpected\":true}")...)
	if _, err := decodeNetworkTransaction(withUnknown); err == nil {
		t.Fatal("journal decoder accepted an unknown field")
	}
	if _, err := decodeNetworkTransaction(make([]byte, maxNetworkJournalSize+1)); err == nil {
		t.Fatal("journal decoder accepted an oversized record")
	}
	if _, err := newNetworkTransaction(
		"11111111111111111111111111111111",
		"22222222222222222222222222222222",
		"10.77.0.1/24",
		"10.77.0.1",
		"33333333333333333333333333333333",
	); err == nil {
		t.Fatal("transaction accepted a non-canonical overlay prefix")
	}
}

func TestNetworkTransactionRejectsUnsafeRollbackClaims(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterReady("0000000000000015", 15, false, true); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStarted(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressIntent(true); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressPresent(false); err != nil {
		t.Fatal(err)
	}
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	if err := tx.ConfirmAddressRollback(true); err == nil {
		t.Fatal("rollback allowed deletion of a pre-existing address")
	}
	if err := tx.FinishRollback(); err == nil {
		t.Fatal("rollback finished while the TUN session was still open")
	}
}
