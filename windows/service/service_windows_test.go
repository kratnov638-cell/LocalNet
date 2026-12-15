//go:build windows

package main

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

func TestLocalSystemServiceIdentityCheckMatchesCurrentToken(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	err = verifyLocalSystemServiceIdentity()
	if user.User.Sid.String() == identitySystemSID && err != nil {
		t.Fatalf("LocalSystem token was rejected: %v", err)
	}
	if user.User.Sid.String() != identitySystemSID && err == nil {
		t.Fatal("non-LocalSystem process token was accepted as the SCM service identity")
	}
}

func TestServiceStartupRecoveryCompletesPendingRollbackBeforeControlPipe(t *testing.T) {
	journal := newTestNetworkTransactionStore(t, &memoryTransactionJournal{})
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
			Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID,
			InterfaceIndex: tx.InterfaceIndex, Address: "present", Route: "present",
		}, nil
	}
	gate := recoverNetworkTransactionForServiceStartupWithObserver(journal, nil, resources, observe)
	if gate.state != networkRecoveryClean {
		t.Fatalf("startup recovery did not produce a clean gate: %#v", gate)
	}
	transaction, exists := journal.Current()
	if !exists || transaction.Phase != transactionRolledBack {
		t.Fatalf("startup recovery did not persist rollback completion: %#v", transaction)
	}
	if resources.addressPresent || resources.routePresent {
		t.Fatalf("startup recovery left owned network resources behind: %#v", resources)
	}
}

func TestServiceStartupRecoveryKeepsGateBlockedOnAdapterIdentityMismatch(t *testing.T) {
	journal := newTestNetworkTransactionStore(t, &memoryTransactionJournal{})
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
	gate := recoverNetworkTransactionForServiceStartupWithObserver(journal, nil, resources, observe)
	if gate.state != networkRecoveryRequired || gate.state == networkRecoveryClean {
		t.Fatalf("adapter identity mismatch must keep Start blocked: %#v", gate)
	}
	transaction, exists := journal.Current()
	if !exists || transaction.Phase != transactionNeedsRecovery || transaction.RecoveryCode != "adapter_identity_ambiguous" {
		t.Fatalf("startup did not persist the fail-closed recovery state: %#v", transaction)
	}
	if !resources.addressPresent || !resources.routePresent || resources.addressRemoves != 0 {
		t.Fatalf("startup recovery changed resources after adapter identity mismatch: %#v", resources)
	}
}

func TestServiceStartupRecoveryFailsClosedWhenJournalCannotBeLoaded(t *testing.T) {
	gate := recoverNetworkTransactionForServiceStartupWithObserver(nil, errors.New("DPAPI failure"), nil, nil)
	if gate.state != networkRecoveryCorrupt || gate.state == networkRecoveryClean {
		t.Fatalf("journal load failure must fail closed: %#v", gate)
	}
}

func TestServiceRecoveryRetryRecreatesControlPipeWhenGateBecomesClean(t *testing.T) {
	journal := newTestNetworkTransactionStore(t, &memoryTransactionJournal{})
	resources := &fakeTunnelNetworkResources{}
	runner := newTestTunnelTransactionRunner(t, journal, resources)
	if _, err := runner.prepare(); err != nil {
		t.Fatal(err)
	}
	if err := runner.commitWireGuardStarted(); err != nil {
		t.Fatal(err)
	}
	previousGate := evaluateNetworkRecovery(journal, nil)
	if previousGate.state == networkRecoveryClean {
		t.Fatal("committed interrupted transaction must block Start before retry")
	}
	observe := func(tx networkTransaction) (networkResourceFinding, error) {
		return networkResourceFinding{
			Adapter: "found", AdapterGUID: tx.AdapterGUID, AdapterLUID: tx.AdapterLUID,
			InterfaceIndex: tx.InterfaceIndex, Address: "present", Route: "present",
		}, nil
	}
	nextGate, recovered := retryPendingNetworkRecoveryWithObserver(journal, resources, previousGate, observe)
	if !recovered || nextGate.state != networkRecoveryClean {
		t.Fatalf("safe recovery retry did not clear the gate: recovered=%v gate=%#v", recovered, nextGate)
	}
	if !shouldRestartControlPipeAfterRecovery(previousGate, nextGate, true) {
		t.Fatal("an existing pipe handler must be recreated after its captured recovery gate clears")
	}
	if shouldRestartControlPipeAfterRecovery(previousGate, nextGate, false) {
		t.Fatal("a missing listener does not need to be stopped before it is recreated")
	}
}
