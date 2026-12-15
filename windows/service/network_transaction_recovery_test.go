package main

import (
	"errors"
	"net/netip"
	"testing"
)

func recoveryTestStore(t *testing.T, phase networkTransactionPhase) *networkTransactionStore {
	t.Helper()
	tx := networkTransaction{Phase: phase}
	store := &networkTransactionStore{current: &tx}
	return store
}

func TestEvaluateNetworkRecoveryStates(t *testing.T) {
	tests := []struct {
		name  string
		store *networkTransactionStore
		err   error
		want  networkRecoveryState
	}{
		{name: "missing journal", store: &networkTransactionStore{}, want: networkRecoveryClean},
		{name: "planned journal", store: recoveryTestStore(t, transactionPlanned), want: networkRecoveryRequired},
		{name: "rolled back journal", store: recoveryTestStore(t, transactionRolledBack), want: networkRecoveryClean},
		{name: "committed journal", store: recoveryTestStore(t, transactionCommitted), want: networkRecoveryCommitted},
		{name: "interrupted adapter intent", store: recoveryTestStore(t, transactionAdapterCreateIntent), want: networkRecoveryRequired},
		{name: "interrupted address intent", store: recoveryTestStore(t, transactionAddressIntent), want: networkRecoveryRequired},
		{name: "rollback pending", store: recoveryTestStore(t, transactionRollbackPending), want: networkRecoveryRequired},
		{name: "needs recovery", store: recoveryTestStore(t, transactionNeedsRecovery), want: networkRecoveryRequired},
		{name: "corrupt envelope or journal", store: nil, err: errors.New("decode failed"), want: networkRecoveryCorrupt},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gate := evaluateNetworkRecovery(test.store, test.err)
			if gate.state != test.want {
				t.Fatalf("state = %q, want %q", gate.state, test.want)
			}
			blocked := gate.startBlockReason() != nil
			if blocked != (test.want != networkRecoveryClean) {
				t.Fatalf("Start blocked = %v for state %q", blocked, test.want)
			}
		})
	}
}

func TestZeroValueRecoveryGateFailsClosed(t *testing.T) {
	if err := (networkRecoveryGate{}).startBlockReason(); err == nil {
		t.Fatal("unevaluated zero-value recovery gate allowed Start")
	}
}

func TestAssessNetworkTransactionResourcesUsesGUIDLUIDAndExactAddressTuple(t *testing.T) {
	transaction := networkTransaction{
		AdapterGUID:      "03030303030303030303030303030303",
		AdapterLUID:      "000000000000000c",
		InterfaceIndex:   12,
		OverlayPrefix:    "10.77.0.0/24",
		LocalOverlayIPv4: "10.77.0.1",
		AddressPresent:   true,
	}
	matching := networkAdapterObservation{
		GUID:           transaction.AdapterGUID,
		LUID:           transaction.AdapterLUID,
		InterfaceIndex: transaction.InterfaceIndex,
		IPv4:           []netip.Prefix{netip.MustParsePrefix("10.77.0.1/24")},
	}
	tests := []struct {
		name         string
		adapters     []networkAdapterObservation
		wantDevice   string
		wantIP       string
		indexChanged bool
	}{
		{name: "exact identity and address", adapters: []networkAdapterObservation{matching}, wantDevice: "found", wantIP: "present"},
		{name: "adapter absent", adapters: nil, wantDevice: "absent", wantIP: "absent"},
		{name: "GUID reused with different LUID", adapters: []networkAdapterObservation{{GUID: matching.GUID, LUID: "000000000000000d", InterfaceIndex: 13}}, wantDevice: "identity_mismatch", wantIP: "absent"},
		{name: "LUID reused by different GUID", adapters: []networkAdapterObservation{{GUID: "04040404040404040404040404040404", LUID: matching.LUID, InterfaceIndex: matching.InterfaceIndex, IPv4: matching.IPv4}}, wantDevice: "identity_mismatch", wantIP: "ambiguous"},
		{name: "duplicate GUID observation", adapters: []networkAdapterObservation{matching, matching}, wantDevice: "ambiguous", wantIP: "ambiguous"},
		{name: "same GUID and LUID with changed volatile index", adapters: []networkAdapterObservation{{GUID: matching.GUID, LUID: matching.LUID, InterfaceIndex: 44, IPv4: matching.IPv4}}, wantDevice: "found", wantIP: "present", indexChanged: true},
		{name: "same address on another LUID", adapters: []networkAdapterObservation{{GUID: matching.GUID, LUID: "000000000000000d", InterfaceIndex: 13, IPv4: matching.IPv4}}, wantDevice: "identity_mismatch", wantIP: "ambiguous"},
		{name: "same address with different prefix", adapters: []networkAdapterObservation{{GUID: matching.GUID, LUID: matching.LUID, InterfaceIndex: matching.InterfaceIndex, IPv4: []netip.Prefix{netip.MustParsePrefix("10.77.0.1/25")}}}, wantDevice: "found", wantIP: "ambiguous"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			finding := assessNetworkTransactionResources(transaction, test.adapters)
			if finding.Adapter != test.wantDevice || finding.Address != test.wantIP || finding.InterfaceIndexChanged != test.indexChanged {
				t.Fatalf("finding = %#v, want adapter=%q address=%q", finding, test.wantDevice, test.wantIP)
			}
		})
	}
}

func TestRecoveryRefreshesVolatileInterfaceIndexOnlyForVerifiedGUIDAndLUID(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterReady("0000000000000035", 17, false, true); err != nil {
		t.Fatal(err)
	}
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	finding := networkResourceFinding{
		Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID,
		InterfaceIndex: 99, InterfaceIndexChanged: true,
	}
	decision := planNetworkTransactionRecovery(tx, finding)
	refreshActionFound := false
	for _, action := range decision.Actions {
		if action == recoveryActionRefreshInterfaceIndex {
			refreshActionFound = true
		}
	}
	if !refreshActionFound {
		t.Fatalf("recovery plan omitted verified interface-index refresh: %#v", decision)
	}
	updated, _, err := reconcileNetworkTransactionObservation(tx, finding)
	if err != nil || updated.InterfaceIndex != 99 || updated.AdapterLUID != tx.AdapterLUID || updated.AdapterGUID != tx.AdapterGUID {
		t.Fatalf("recovery did not refresh only the volatile index for the verified adapter identity: tx=%#v err=%v", updated, err)
	}
}

func TestAssessInterruptedAdapterCreateIntent(t *testing.T) {
	transaction := networkTransaction{
		AdapterGUID:          "03030303030303030303030303030303",
		AdapterCreatePending: true,
		OverlayPrefix:        "10.77.0.0/24",
		LocalOverlayIPv4:     "10.77.0.1",
	}
	observed := networkAdapterObservation{GUID: transaction.AdapterGUID, LUID: "000000000000000c", InterfaceIndex: 12}
	if finding := assessNetworkTransactionResources(transaction, []networkAdapterObservation{observed}); finding.Adapter != "found" {
		t.Fatalf("adapter-create intent with matching GUID was not found: %#v", finding)
	}
	if finding := assessNetworkTransactionResources(transaction, nil); finding.Adapter != "absent" {
		t.Fatalf("adapter-create intent without matching GUID was not absent: %#v", finding)
	}
}

func TestAssessNetworkTransactionUsesExactOverlayRouteTuple(t *testing.T) {
	tx := testNetworkTransaction(t)
	tx.RouteRequired = true
	if err := tx.RecordAdapterReady("0000000000000031", 49, false, true); err != nil {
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
	if err := tx.RecordRoutePresent(true, 17, 2, 0); err != nil {
		t.Fatal(err)
	}
	adapter := networkAdapterObservation{
		GUID: tx.AdapterGUID, LUID: tx.AdapterLUID, InterfaceIndex: tx.InterfaceIndex,
		IPv4: []netip.Prefix{netip.MustParsePrefix("10.77.0.1/24")},
		Routes: []networkRouteObservation{{
			Prefix: netip.MustParsePrefix("10.77.0.0/24"), InterfaceLUID: tx.AdapterLUID,
			InterfaceIndex: tx.InterfaceIndex, NextHop: netip.IPv4Unspecified(),
			Metric: 17, Protocol: 2, Origin: 0,
		}},
	}
	finding := assessNetworkTransactionResources(tx, []networkAdapterObservation{adapter})
	if finding.Adapter != "found" || finding.Address != "present" || finding.Route != "present" {
		t.Fatalf("exact overlay resource tuple was not found: %#v", finding)
	}
	adapter.InterfaceIndex = 77
	adapter.Routes[0].InterfaceIndex = 77
	finding = assessNetworkTransactionResources(tx, []networkAdapterObservation{adapter})
	if finding.Route != "present" || !finding.InterfaceIndexChanged {
		t.Fatalf("verified GUID/LUID with a refreshed volatile interface index was rejected: %#v", finding)
	}
	adapter.InterfaceIndex = tx.InterfaceIndex
	adapter.Routes[0].InterfaceIndex = tx.InterfaceIndex
	adapter.Routes[0].NextHop = netip.MustParseAddr("10.77.0.254")
	finding = assessNetworkTransactionResources(tx, []networkAdapterObservation{adapter})
	if finding.Route != "ambiguous" {
		t.Fatalf("route with a mismatched next hop was not treated as ambiguous: %#v", finding)
	}
	adapter.Routes[0].NextHop = netip.IPv4Unspecified()
	adapter.Routes[0].Protocol = 3
	finding = assessNetworkTransactionResources(tx, []networkAdapterObservation{adapter})
	if finding.Route != "ambiguous" {
		t.Fatalf("route with a mismatched persisted protocol was not treated as ambiguous: %#v", finding)
	}
	adapter.Routes[0].Protocol = localNetConnectedRouteProtocol
	adapter.Routes = append(adapter.Routes, networkRouteObservation{
		Prefix: netip.MustParsePrefix("10.77.0.128/25"), InterfaceLUID: "0000000000009999",
		InterfaceIndex: 99, NextHop: netip.IPv4Unspecified(),
	})
	finding = assessNetworkTransactionResources(tx, []networkAdapterObservation{adapter})
	if finding.Route != "ambiguous" {
		t.Fatalf("more-specific route inside overlay prefix on another interface was not treated as ambiguous: %#v", finding)
	}
}

func TestRecoveryAttributesUnrecordedConnectedRouteOnlyToPersistedOwnedAddress(t *testing.T) {
	tx := testNetworkTransaction(t)
	tx.RouteRequired = true
	if err := tx.RecordAdapterReady("0000000000000033", 51, false, true); err != nil {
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
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	finding := networkResourceFinding{
		Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID,
		InterfaceIndex: tx.InterfaceIndex, Address: "present", Route: "present",
		RouteDetails: networkRouteObservation{Metric: 27, Protocol: localNetConnectedRouteProtocol, Origin: localNetConnectedRouteOrigin},
	}
	resolved, _, err := reconcileNetworkTransactionObservation(tx, finding)
	if err != nil || !resolved.RoutePresent || !resolved.RouteOwned || resolved.RouteMetric != 27 {
		t.Fatalf("recovery did not attribute the OS connected route to the persisted owned address: tx=%#v err=%v", resolved, err)
	}
	addressAbsent := finding
	addressAbsent.Address = "absent"
	resolved, _, err = reconcileNetworkTransactionObservation(resolved, addressAbsent)
	if err != nil || resolved.AddressPresent || !resolved.AddressOwned || !resolved.RouteOwned {
		t.Fatalf("recovery discarded address ownership before checking its connected route: tx=%#v err=%v", resolved, err)
	}
	blocked, _, err := reconcileNetworkTransactionObservation(resolved, addressAbsent)
	if err != nil || blocked != resolved || !blocked.RouteOwned || !blocked.AddressOwned {
		t.Fatalf("recovery must retain both ownership records while the derived route remains: tx=%#v err=%v", blocked, err)
	}

	preexistingAddress := tx
	preexistingAddress.AddressOwned = false
	preexistingAddress.AddressWasPreexisting = true
	if err := preexistingAddress.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := reconcileNetworkTransactionObservation(preexistingAddress, finding); err == nil {
		t.Fatal("recovery attributed a route to an address that LocalNet did not own")
	}
}

func TestPlanNetworkTransactionRecoveryIsTypedAndFailClosed(t *testing.T) {
	newIntent := func(t *testing.T) networkTransaction {
		t.Helper()
		tx := testNetworkTransaction(t)
		if err := tx.RecordAdapterCreateIntent(); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	tests := []struct {
		name        string
		tx          func(*testing.T) networkTransaction
		finding     networkResourceFinding
		want        networkRecoveryDisposition
		wantActions []networkRecoveryAction
	}{
		{
			name: "adapter create intent absent is safely resolvable",
			tx:   newIntent, finding: networkResourceFinding{Adapter: "absent", Address: "not_applicable"},
			want:        recoveryDispositionRollback,
			wantActions: []networkRecoveryAction{recoveryActionBeginRollback, recoveryActionResolveAdapterAbsent, recoveryActionFinishRollback},
		},
		{
			name: "adapter create intent found is retained unowned",
			tx:   newIntent, finding: networkResourceFinding{Adapter: "found", AdapterGUID: "33333333333333333333333333333333", AdapterLUID: "000000000000000c", InterfaceIndex: 12, Address: "not_applicable"},
			want:        recoveryDispositionRollback,
			wantActions: []networkRecoveryAction{recoveryActionBeginRollback, recoveryActionResolveAdapterFoundUnowned, recoveryActionRetainAdapter, recoveryActionFinishRollback},
		},
		{
			name: "ambiguous adapter identity requires review",
			tx:   newIntent, finding: networkResourceFinding{Adapter: "ambiguous", Address: "not_applicable"},
			want:        recoveryDispositionManualReview,
			wantActions: []networkRecoveryAction{recoveryActionBeginRollback, recoveryActionManualAdapter},
		},
		{
			name:    "invalid journal is corrupt",
			tx:      func(t *testing.T) networkTransaction { tx := testNetworkTransaction(t); tx.Version++; return tx },
			finding: networkResourceFinding{}, want: recoveryDispositionCorrupt,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			decision := planNetworkTransactionRecovery(test.tx(t), test.finding)
			if decision.Disposition != test.want || decision.StartAllowed {
				t.Fatalf("decision = %#v, want disposition=%q and Start blocked", decision, test.want)
			}
			if len(decision.Actions) != len(test.wantActions) {
				t.Fatalf("actions = %v, want %v", decision.Actions, test.wantActions)
			}
			for index := range test.wantActions {
				if decision.Actions[index] != test.wantActions[index] {
					t.Fatalf("actions = %v, want %v", decision.Actions, test.wantActions)
				}
			}
		})
	}
}

func TestPlanAddressIntentNeverClaimsOwnershipFromPostCrashPresence(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterReady("000000000000000c", 12, false, true); err != nil {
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
	decision := planNetworkTransactionRecovery(tx, networkResourceFinding{Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID, InterfaceIndex: tx.InterfaceIndex, Address: "present"})
	if decision.Disposition != recoveryDispositionManualReview || decision.StartAllowed {
		t.Fatalf("unresolved address ownership was not blocked: %#v", decision)
	}
	for _, action := range decision.Actions {
		if action == recoveryActionRemoveOwnedAddress || action == recoveryActionResolveAddressAbsent {
			t.Fatalf("planner proposed unsafe action for ambiguous address ownership: %v", decision.Actions)
		}
	}
}

func TestPlanAddressIntentPreservesRecordedPreexistingAddress(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterReady("000000000000000c", 12, false, true); err != nil {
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
	decision := planNetworkTransactionRecovery(tx, networkResourceFinding{Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID, InterfaceIndex: tx.InterfaceIndex, Address: "present"})
	if decision.Disposition != recoveryDispositionRollback || decision.StartAllowed {
		t.Fatalf("pre-existing address did not produce a blocked conservative rollback plan: %#v", decision)
	}
	if !containsRecoveryAction(decision.Actions, recoveryActionResolveAddressPreexisting) ||
		!containsRecoveryAction(decision.Actions, recoveryActionPreserveAddress) ||
		containsRecoveryAction(decision.Actions, recoveryActionRemoveOwnedAddress) {
		t.Fatalf("recovery plan did not preserve the pre-existing address: %#v", decision)
	}
}

func TestPlanFailsClosedWhenConnectedRouteAppearsWithoutOwnedAddressRecord(t *testing.T) {
	tx := testNetworkTransaction(t)
	tx.RouteRequired = true
	if err := tx.RecordAdapterReady("0000000000000032", 50, false, true); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordTUNSessionStarted(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordRouteObservation(false, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAddressIntent(true); err != nil {
		t.Fatal(err)
	}
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	finding := networkResourceFinding{Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID, InterfaceIndex: tx.InterfaceIndex, Address: "present", Route: "present"}
	decision := planNetworkTransactionRecovery(tx, finding)
	if decision.Disposition != recoveryDispositionManualReview || decision.StartAllowed || !containsRecoveryAction(decision.Actions, recoveryActionManualRoute) {
		t.Fatalf("unresolved route ownership did not fail closed: %#v", decision)
	}
}

func TestRecoveryPlanOrdersDerivedRouteResolutionBeforeAddressRemoval(t *testing.T) {
	tx := testNetworkTransaction(t)
	tx.RouteRequired = true
	if err := tx.RecordAdapterReady("0000000000000034", 52, false, true); err != nil {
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
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	finding := networkResourceFinding{
		Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID,
		InterfaceIndex: tx.InterfaceIndex, Address: "present", Route: "present",
		RouteDetails: networkRouteObservation{Metric: 31, Protocol: localNetConnectedRouteProtocol, Origin: localNetConnectedRouteOrigin},
	}
	decision := planNetworkTransactionRecovery(tx, finding)
	if decision.Disposition != recoveryDispositionRollback {
		t.Fatalf("recovery plan unexpectedly requires manual review: %#v", decision)
	}
	index := func(action networkRecoveryAction) int {
		for i, candidate := range decision.Actions {
			if candidate == action {
				return i
			}
		}
		return -1
	}
	if !(index(recoveryActionResolveRouteFromOwnedAddress) >= 0 &&
		index(recoveryActionResolveRouteFromOwnedAddress) < index(recoveryActionRemoveOwnedAddress) &&
		index(recoveryActionRemoveOwnedAddress) < index(recoveryActionVerifyConnectedRouteGone) &&
		index(recoveryActionVerifyConnectedRouteGone) < index(recoveryActionReleaseAddressOwnership) &&
		index(recoveryActionReleaseAddressOwnership) < index(recoveryActionCloseTUN)) {
		t.Fatalf("recovery plan does not preserve address→connected-route ownership ordering: %#v", decision.Actions)
	}
}

func TestRecoveryPlanRetriesObservationForOwnedConnectedRouteAfterAddressRemoval(t *testing.T) {
	tx := testNetworkTransaction(t)
	tx.RouteRequired = true
	if err := tx.RecordAdapterReady("0000000000000034", 52, false, true); err != nil {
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
	if err := tx.RecordRoutePresent(true, 17, localNetConnectedRouteProtocol, localNetConnectedRouteOrigin); err != nil {
		t.Fatal(err)
	}
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	if err := tx.ConfirmAddressRollback(true); err != nil {
		t.Fatal(err)
	}
	if err := tx.MarkNeedsRecovery("route_remove_failed"); err != nil {
		t.Fatal(err)
	}
	finding := networkResourceFinding{
		Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID,
		InterfaceIndex: tx.InterfaceIndex, Address: "absent", Route: "present",
	}
	decision := planNetworkTransactionRecovery(tx, finding)
	if decision.Disposition != recoveryDispositionRollback || decision.StartAllowed ||
		!containsRecoveryAction(decision.Actions, recoveryActionResumeRollback) ||
		!containsRecoveryAction(decision.Actions, recoveryActionVerifyConnectedRouteGone) ||
		containsRecoveryAction(decision.Actions, recoveryActionManualRoute) {
		t.Fatalf("route-only recovery did not request a safe read-only retry: %#v", decision)
	}
}

func TestPlanCommittedTransactionRemovesOnlyRecordedOwnedAddress(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterCreateIntent(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAdapterReady("000000000000000c", 12, true, true); err != nil {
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
	finding := networkResourceFinding{Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID, InterfaceIndex: tx.InterfaceIndex, Address: "present"}
	decision := planNetworkTransactionRecovery(tx, finding)
	if decision.Disposition != recoveryDispositionRollback || decision.StartAllowed {
		t.Fatalf("committed transaction was incorrectly considered startable: %#v", decision)
	}
	if !containsRecoveryAction(decision.Actions, recoveryActionRemoveOwnedAddress) ||
		!containsRecoveryAction(decision.Actions, recoveryActionRetainAdapter) ||
		!containsRecoveryAction(decision.Actions, recoveryActionStopWireGuard) ||
		!containsRecoveryAction(decision.Actions, recoveryActionCloseTUN) {
		t.Fatalf("committed recovery plan omitted a required conservative action: %#v", decision)
	}
}

func containsRecoveryAction(actions []networkRecoveryAction, wanted networkRecoveryAction) bool {
	for _, action := range actions {
		if action == wanted {
			return true
		}
	}
	return false
}

func TestReconcileNetworkTransactionObservationResolvesAdapterIntentWithoutClaimingOwnership(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterCreateIntent(); err != nil {
		t.Fatal(err)
	}
	if err := tx.BeginRollback(); err != nil {
		t.Fatal(err)
	}
	finding := networkResourceFinding{Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: "000000000000000c", InterfaceIndex: 12, Address: "not_applicable"}
	next, complete, err := reduceRecoveryObservationForTest(tx, finding)
	if err != nil || !complete {
		t.Fatalf("conservative adapter recovery failed: complete=%v tx=%#v err=%v", complete, next, err)
	}
	if next.Phase != transactionRolledBack || next.AdapterLUID != finding.AdapterLUID || next.AdapterCreatedByLocalNet || next.AdapterOrphaned {
		t.Fatalf("adapter recovery claimed ownership or failed to roll back: %#v", next)
	}
}

func TestReconcileNetworkTransactionObservationWaitsForOwnedAddressRemoval(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterCreateIntent(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAdapterReady("000000000000000c", 12, true, true); err != nil {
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
	finding := networkResourceFinding{Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID, InterfaceIndex: tx.InterfaceIndex, Address: "present"}
	next, complete, err := reduceRecoveryObservationForTest(tx, finding)
	if err != nil || complete {
		t.Fatalf("recovery should wait for exact owned address removal: complete=%v tx=%#v err=%v", complete, next, err)
	}
	if next.Phase != transactionRollbackPending || next.AddressOwned != true || next.WireGuardStarted || !next.TUNSessionOpen {
		t.Fatalf("recovery candidate did not stop dead sessions while retaining owned address: %#v", next)
	}
	absent := finding
	absent.Address = "absent"
	finished, complete, err := reduceRecoveryObservationForTest(next, absent)
	if err != nil || !complete || finished.Phase != transactionRolledBack || finished.AddressOwned || finished.AdapterOrphaned != true {
		t.Fatalf("recovery did not finish after address absence was observed: complete=%v tx=%#v err=%v", complete, finished, err)
	}
}

func TestReconcileNetworkTransactionVerifiesConnectedRouteAfterAddressRemoval(t *testing.T) {
	tx := testNetworkTransaction(t)
	tx.RouteRequired = true
	if err := tx.RecordAdapterCreateIntent(); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordAdapterReady("0000000000000041", 65, false, true); err != nil {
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
	if err := tx.RecordRoutePresent(true, 17, 2, 0); err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordWireGuardStarted(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	finding := networkResourceFinding{Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID, InterfaceIndex: tx.InterfaceIndex, Address: "present", Route: "present"}
	current, _, err := reconcileNetworkTransactionObservation(tx, finding)
	if err != nil || current.Phase != transactionRollbackPending {
		t.Fatalf("begin rollback: tx=%#v err=%v", current, err)
	}
	current, _, err = reconcileNetworkTransactionObservation(current, finding)
	if err != nil || current.WireGuardStarted || !current.RouteOwned {
		t.Fatalf("stop WireGuard before connected-route verification: tx=%#v err=%v", current, err)
	}
	blocked, _, err := reconcileNetworkTransactionObservation(current, finding)
	if err != nil || blocked != current || !blocked.AddressOwned || !blocked.TUNSessionOpen {
		t.Fatalf("recovery advanced before owned address removal: tx=%#v err=%v", blocked, err)
	}
	addressAbsent := finding
	addressAbsent.Address = "absent"
	current, _, err = reconcileNetworkTransactionObservation(current, addressAbsent)
	if err != nil || !current.AddressOwned || !current.RouteOwned || !current.TUNSessionOpen {
		t.Fatalf("record address removal before connected-route verification: tx=%#v err=%v", current, err)
	}
	blocked, _, err = reconcileNetworkTransactionObservation(current, addressAbsent)
	if err != nil || blocked != current {
		t.Fatalf("recovery must retain the route ownership record and wait while the derived route remains: tx=%#v err=%v", blocked, err)
	}
	routeAbsent := addressAbsent
	routeAbsent.Route = "absent"
	current, _, err = reconcileNetworkTransactionObservation(current, routeAbsent)
	if err != nil || current.RouteOwned || !current.AddressOwned || !current.TUNSessionOpen {
		t.Fatalf("record connected route disappearance after address removal: tx=%#v err=%v", current, err)
	}
	current, _, err = reconcileNetworkTransactionObservation(current, routeAbsent)
	if err != nil || current.AddressOwned || !current.TUNSessionOpen {
		t.Fatalf("release address ownership only after connected-route cleanup: tx=%#v err=%v", current, err)
	}
	current, _, err = reconcileNetworkTransactionObservation(current, routeAbsent)
	if err != nil || current.TUNSessionOpen {
		t.Fatalf("close TUN only after address and connected-route cleanup: tx=%#v err=%v", current, err)
	}
}

func TestReconcileNetworkTransactionObservationPreservesPreexistingAddress(t *testing.T) {
	tx := testNetworkTransaction(t)
	if err := tx.RecordAdapterReady("000000000000000c", 12, false, true); err != nil {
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
	finding := networkResourceFinding{Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID, InterfaceIndex: tx.InterfaceIndex, Address: "present"}
	next, complete, err := reduceRecoveryObservationForTest(tx, finding)
	if err != nil || !complete || next.Phase != transactionRolledBack || !next.AddressPresent || next.AddressOwned || !next.AddressWasPreexisting {
		t.Fatalf("recovery did not preserve the pre-existing address: complete=%v tx=%#v err=%v", complete, next, err)
	}
}

func reduceRecoveryObservationForTest(tx networkTransaction, finding networkResourceFinding) (networkTransaction, bool, error) {
	current := tx
	for step := 0; step < 8; step++ {
		next, complete, err := reconcileNetworkTransactionObservation(current, finding)
		if err != nil || complete || next == current {
			return next, complete, err
		}
		current = next
	}
	return current, false, nil
}
