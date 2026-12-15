package main

import (
	"fmt"
	"strings"
)

type networkRecoveryDisposition string

const (
	recoveryDispositionClean        networkRecoveryDisposition = "clean"
	recoveryDispositionRollback     networkRecoveryDisposition = "rollback_plan"
	recoveryDispositionManualReview networkRecoveryDisposition = "manual_review"
	recoveryDispositionCorrupt      networkRecoveryDisposition = "corrupt"
)

type networkRecoveryAction string

const (
	recoveryActionBeginRollback                networkRecoveryAction = "begin_rollback"
	recoveryActionResumeRollback               networkRecoveryAction = "resume_rollback"
	recoveryActionResolveAdapterAbsent         networkRecoveryAction = "resolve_adapter_intent_absent"
	recoveryActionResolveAdapterFoundUnowned   networkRecoveryAction = "resolve_adapter_intent_found_preserve_unowned"
	recoveryActionResolveAddressAbsent         networkRecoveryAction = "resolve_address_intent_absent"
	recoveryActionResolveAddressPreexisting    networkRecoveryAction = "resolve_address_intent_found_preserve_preexisting"
	recoveryActionStopWireGuard                networkRecoveryAction = "stop_dead_wireguard_session"
	recoveryActionPreserveAddress              networkRecoveryAction = "preserve_non_owned_address"
	recoveryActionRemoveOwnedAddress           networkRecoveryAction = "remove_exact_owned_address"
	recoveryActionRecordOwnedAddressAbsent     networkRecoveryAction = "record_owned_address_already_absent"
	recoveryActionPreserveRoute                networkRecoveryAction = "preserve_preexisting_connected_route"
	recoveryActionVerifyConnectedRouteGone     networkRecoveryAction = "verify_connected_route_removed_with_owned_address"
	recoveryActionRecordOwnedRouteAbsent       networkRecoveryAction = "record_connected_route_removed_with_owned_address"
	recoveryActionResolveRouteFromOwnedAddress networkRecoveryAction = "resolve_connected_route_from_owned_address"
	recoveryActionReleaseAddressOwnership      networkRecoveryAction = "release_address_ownership_after_route_check"
	recoveryActionRefreshInterfaceIndex        networkRecoveryAction = "refresh_interface_index_for_verified_luid"
	recoveryActionCloseTUN                     networkRecoveryAction = "close_dead_tun_session"
	recoveryActionRetainAdapter                networkRecoveryAction = "retain_adapter_unconfigured"
	recoveryActionFinishRollback               networkRecoveryAction = "finish_rollback"
	recoveryActionManualAdapter                networkRecoveryAction = "manual_review_adapter_identity"
	recoveryActionManualAddress                networkRecoveryAction = "manual_review_address_ownership"
	recoveryActionManualRoute                  networkRecoveryAction = "manual_review_route_ownership"
	recoveryActionManualResources              networkRecoveryAction = "manual_review_resource_observation"
)

// networkRecoveryDecision is a pure, non-executable recovery proposal. The
// actions are descriptive only: this planner never calls Windows APIs, writes
// the journal, closes handles, or changes network configuration.
type networkRecoveryDecision struct {
	Disposition  networkRecoveryDisposition
	StartAllowed bool
	Actions      []networkRecoveryAction
	Reason       string
}

func planNetworkTransactionRecovery(tx networkTransaction, finding networkResourceFinding) networkRecoveryDecision {
	decision := networkRecoveryDecision{
		Disposition: recoveryDispositionManualReview,
		Actions:     make([]networkRecoveryAction, 0, 8),
	}
	if err := tx.Validate(); err != nil {
		decision.Disposition = recoveryDispositionCorrupt
		decision.Actions = nil
		decision.Reason = "transaction journal failed validation"
		return decision
	}
	if tx.Phase == transactionRolledBack {
		decision.Disposition = recoveryDispositionClean
		decision.StartAllowed = true
		decision.Reason = "transaction is fully rolled back"
		return decision
	}
	if tx.Phase == transactionNeedsRecovery && (tx.RecoveryCode == "journal_corrupt" ||
		tx.RecoveryCode == "route_ownership_ambiguous" || tx.RecoveryCode == "address_ownership_ambiguous" || tx.RecoveryCode == "adapter_identity_ambiguous") {
		return manualRecoveryDecision(decision, recoveryActionManualResources, "the journal records an ambiguous or failed resource rollback that this recovery planner cannot safely reconcile")
	}

	decision.Disposition = recoveryDispositionRollback
	routeNeedsPostAddressVerification := false
	if tx.Phase == transactionNeedsRecovery {
		decision.Actions = append(decision.Actions, recoveryActionResumeRollback)
	} else if tx.Phase != transactionRollbackPending {
		decision.Actions = append(decision.Actions, recoveryActionBeginRollback)
	}

	if tx.AdapterCreatePending {
		switch finding.Adapter {
		case "absent":
			decision.Actions = append(decision.Actions, recoveryActionResolveAdapterAbsent)
		case "found":
			// The adapter API may have reused an existing adapter. A post-crash
			// GUID/LUID match cannot establish creation ownership; retain it.
			if !strings.EqualFold(finding.AdapterGUID, tx.AdapterGUID) || !validHex(finding.AdapterLUID, 16) || finding.InterfaceIndex == 0 {
				return manualRecoveryDecision(decision, recoveryActionManualAdapter, "adapter-create observation lacks the exact persisted GUID/LUID identity")
			}
			decision.Actions = append(decision.Actions, recoveryActionResolveAdapterFoundUnowned, recoveryActionRetainAdapter)
		default:
			return manualRecoveryDecision(decision, recoveryActionManualAdapter, "adapter-create intent cannot be resolved from an unambiguous GUID observation")
		}
	} else if tx.AdapterLUID != "" {
		switch finding.Adapter {
		case "found":
			if !strings.EqualFold(finding.AdapterGUID, tx.AdapterGUID) || !strings.EqualFold(finding.AdapterLUID, tx.AdapterLUID) || finding.InterfaceIndex == 0 {
				return manualRecoveryDecision(decision, recoveryActionManualAdapter, "observed adapter identity does not match the persisted GUID/LUID")
			}
		case "absent":
			// The adapter has disappeared. There is no adapter resource to delete.
		case "identity_mismatch", "ambiguous":
			return manualRecoveryDecision(decision, recoveryActionManualAdapter, "persisted adapter GUID/LUID identity does not uniquely match the current Windows snapshot")
		default:
			return manualRecoveryDecision(decision, recoveryActionManualAdapter, "adapter identity was not observed")
		}
	}
	if tx.WireGuardStarted {
		decision.Actions = append(decision.Actions, recoveryActionStopWireGuard)
	}
	if finding.InterfaceIndexChanged && finding.Adapter == "found" {
		decision.Actions = append(decision.Actions, recoveryActionRefreshInterfaceIndex)
	}
	if tx.RouteObserved && !tx.RoutePresent {
		switch finding.Route {
		case "ambiguous":
			return manualRecoveryDecision(decision, recoveryActionManualRoute, "connected route observation does not match the persisted interface/next-hop identity")
		case "present":
			if tx.AddressOwned && !tx.AddressWasPreexisting && finding.RouteDetails.Protocol == localNetConnectedRouteProtocol && finding.RouteDetails.Origin == localNetConnectedRouteOrigin {
				decision.Actions = append(decision.Actions, recoveryActionResolveRouteFromOwnedAddress)
				routeNeedsPostAddressVerification = true
			} else {
				return manualRecoveryDecision(decision, recoveryActionManualRoute, "a connected route appeared after preflight without a proven LocalNet-owned address mutation")
			}
		}
	}

	if tx.AddressCreatePending {
		switch finding.Address {
		case "absent":
			decision.Actions = append(decision.Actions, recoveryActionResolveAddressAbsent)
		case "present":
			if !tx.AddressWasPreexisting {
				return manualRecoveryDecision(decision, recoveryActionManualAddress, "address appeared after an unresolved create intent; ownership cannot be proven after the crash")
			}
			decision.Actions = append(decision.Actions, recoveryActionResolveAddressPreexisting, recoveryActionPreserveAddress)
		default:
			return manualRecoveryDecision(decision, recoveryActionManualAddress, "address-create intent cannot be resolved from an exact adapter/address observation")
		}
	} else if tx.AddressPresent {
		switch finding.Address {
		case "present":
			if tx.AddressOwned {
				if finding.Adapter != "found" {
					return manualRecoveryDecision(decision, recoveryActionManualResources, "owned address is present but its persisted adapter identity is not verified")
				}
				decision.Actions = append(decision.Actions, recoveryActionRemoveOwnedAddress)
			} else {
				decision.Actions = append(decision.Actions, recoveryActionPreserveAddress)
			}
		case "absent":
			if tx.AddressOwned {
				decision.Actions = append(decision.Actions, recoveryActionRecordOwnedAddressAbsent)
			}
		case "ambiguous":
			return manualRecoveryDecision(decision, recoveryActionManualAddress, "the journaled IPv4 address is present in an ambiguous adapter/prefix context")
		default:
			return manualRecoveryDecision(decision, recoveryActionManualAddress, "journaled address state was not observed")
		}
	}
	if routeNeedsPostAddressVerification {
		decision.Actions = append(decision.Actions, recoveryActionVerifyConnectedRouteGone)
	}

	if tx.RoutePresent {
		switch finding.Route {
		case "present":
			if tx.RouteOwned {
				if tx.AddressOwned && (finding.Address == "present" || (!tx.AddressPresent && finding.Address == "absent")) {
					decision.Actions = append(decision.Actions, recoveryActionVerifyConnectedRouteGone)
				} else {
					return manualRecoveryDecision(decision, recoveryActionManualRoute, "the address was removed but its transaction-owned connected route remains; LocalNet will not delete a connected route independently")
				}
			} else {
				decision.Actions = append(decision.Actions, recoveryActionPreserveRoute)
			}
		case "absent":
			if tx.RouteOwned {
				decision.Actions = append(decision.Actions, recoveryActionRecordOwnedRouteAbsent)
			}
		case "ambiguous":
			return manualRecoveryDecision(decision, recoveryActionManualRoute, "the journaled connected route is present in an ambiguous interface/next-hop context")
		default:
			return manualRecoveryDecision(decision, recoveryActionManualRoute, "journaled connected route state was not observed")
		}
	}
	if tx.AddressOwned {
		decision.Actions = append(decision.Actions, recoveryActionReleaseAddressOwnership)
	}

	if tx.TUNSessionOpen {
		decision.Actions = append(decision.Actions, recoveryActionCloseTUN)
	}
	if tx.AdapterCreatedByLocalNet && finding.Adapter == "found" {
		decision.Actions = append(decision.Actions, recoveryActionRetainAdapter)
	}
	decision.Actions = append(decision.Actions, recoveryActionFinishRollback)
	decision.Reason = "observations support a conservative rollback plan; Start remains blocked until each step is executed and persisted"
	return decision
}

func manualRecoveryDecision(decision networkRecoveryDecision, action networkRecoveryAction, reason string) networkRecoveryDecision {
	decision.Disposition = recoveryDispositionManualReview
	decision.StartAllowed = false
	decision.Actions = append(decision.Actions, action)
	decision.Reason = reason
	return decision
}

func (decision networkRecoveryDecision) summary() string {
	return fmt.Sprintf("disposition=%s start_allowed=%t actions=%v", decision.Disposition, decision.StartAllowed, decision.Actions)
}

// reconcileNetworkTransactionObservation applies only journal transitions
// justified by a completed-process snapshot. It returns a candidate record;
// the caller must persist it through the protected store. It never performs
// the external actions listed by the planner (address removal, handle close,
// or any Windows API mutation).
func reconcileNetworkTransactionObservation(tx networkTransaction, finding networkResourceFinding) (networkTransaction, bool, error) {
	next := tx
	if err := next.Validate(); err != nil {
		return networkTransaction{}, false, err
	}
	if next.Phase == transactionRolledBack {
		return next, true, nil
	}
	if next.AdapterLUID != "" && finding.Adapter == "found" &&
		(!strings.EqualFold(finding.AdapterGUID, next.AdapterGUID) || !strings.EqualFold(finding.AdapterLUID, next.AdapterLUID) || finding.InterfaceIndex == 0) {
		return networkTransaction{}, false, fmt.Errorf("observed adapter GUID/LUID does not match the journal")
	}
	if next.AdapterLUID != "" && finding.Adapter != "found" {
		return networkTransaction{}, false, fmt.Errorf("persisted adapter identity is not currently verified; recovery requires manual review")
	}
	if next.Phase == transactionNeedsRecovery {
		if next.RecoveryCode == "journal_corrupt" ||
			next.RecoveryCode == "route_ownership_ambiguous" || next.RecoveryCode == "address_ownership_ambiguous" || next.RecoveryCode == "adapter_identity_ambiguous" {
			return networkTransaction{}, false, fmt.Errorf("recovery code %q requires manual review", next.RecoveryCode)
		}
		if err := next.ResumeRecovery(); err != nil {
			return networkTransaction{}, false, err
		}
		return next, false, nil
	} else if next.Phase != transactionRollbackPending {
		if err := next.BeginRollback(); err != nil {
			return networkTransaction{}, false, err
		}
		return next, false, nil
	}
	if next.AdapterLUID != "" && finding.Adapter == "found" && next.InterfaceIndex != finding.InterfaceIndex {
		next.InterfaceIndex = finding.InterfaceIndex
		return next, false, next.Validate()
	}

	if next.AdapterCreatePending {
		switch finding.Adapter {
		case "absent":
			if err := next.ResolveAdapterCreateAbsent(); err != nil {
				return networkTransaction{}, false, err
			}
			return next, false, nil
		case "found":
			if !strings.EqualFold(finding.AdapterGUID, next.AdapterGUID) || !validHex(finding.AdapterLUID, 16) || finding.InterfaceIndex == 0 {
				return networkTransaction{}, false, fmt.Errorf("adapter observation lacks a verified LUID/interface index")
			}
			if err := next.ResolveAdapterCreateFound(finding.AdapterLUID, finding.InterfaceIndex, true); err != nil {
				return networkTransaction{}, false, err
			}
			return next, false, nil
		default:
			return networkTransaction{}, false, fmt.Errorf("adapter-create intent remains ambiguous")
		}
	}
	if next.WireGuardStarted {
		if err := next.RecordWireGuardStopped(); err != nil {
			return networkTransaction{}, false, err
		}
		return next, false, nil
	}
	if next.AddressCreatePending {
		switch finding.Address {
		case "absent":
			if err := next.ResolveAddressIntentAbsent(); err != nil {
				return networkTransaction{}, false, err
			}
			return next, false, nil
		case "present":
			if !next.AddressWasPreexisting {
				return networkTransaction{}, false, fmt.Errorf("address appeared after an unresolved create intent; ownership is ambiguous")
			}
			if err := next.ResolveAddressIntentFound(false); err != nil {
				return networkTransaction{}, false, err
			}
			return next, false, nil
		default:
			return networkTransaction{}, false, fmt.Errorf("address-create intent remains ambiguous")
		}
	}

	ownedAddressStillPresent := false
	if next.AddressPresent && next.AddressOwned {
		switch finding.Address {
		case "absent":
			if err := next.ConfirmAddressRollback(true); err != nil {
				return networkTransaction{}, false, err
			}
			return next, false, nil
		case "present":
			// The exact owned address still exists. Its removal is an external
			// action and must be separately authorized and verified.
			ownedAddressStillPresent = true
		default:
			return networkTransaction{}, false, fmt.Errorf("owned address observation is ambiguous")
		}
	} else if next.AddressPresent && !next.AddressOwned && finding.Address == "present" {
		if err := next.ConfirmAddressRollback(false); err != nil {
			return networkTransaction{}, false, err
		}
	}

	if next.RouteObserved && !next.RoutePresent && finding.Route == "ambiguous" {
		return networkTransaction{}, false, fmt.Errorf("connected route observation is ambiguous")
	}
	if next.RouteObserved && !next.RoutePresent && finding.Route == "present" {
		if !next.AddressOwned || next.AddressWasPreexisting {
			return networkTransaction{}, false, fmt.Errorf("connected route appeared after preflight without a persisted LocalNet-owned address")
		}
		if err := next.ResolveConnectedRouteFromOwnedAddress(finding.RouteDetails.Metric, finding.RouteDetails.Protocol, finding.RouteDetails.Origin); err != nil {
			return networkTransaction{}, false, err
		}
		return next, false, nil
	}
	if ownedAddressStillPresent || (next.AddressOwned && next.AddressPresent) || next.AddressCreatePending {
		return next, false, nil
	}
	if next.RoutePresent && next.RouteOwned {
		switch finding.Route {
		case "absent":
			if err := next.ConfirmRouteRollback(true); err != nil {
				return networkTransaction{}, false, err
			}
			return next, false, nil
		case "present":
			// The route is derived from the unicast address and is never
			// deleted independently. Keep the write-ahead ownership evidence
			// and let the caller retry the read-only observation later.
			return next, false, nil
		default:
			return networkTransaction{}, false, fmt.Errorf("owned connected route observation is ambiguous")
		}
	}
	if next.AddressOwned && !next.AddressPresent {
		if err := next.ReleaseAddressOwnershipAfterRollback(); err != nil {
			return networkTransaction{}, false, err
		}
		return next, false, nil
	}
	if next.AdapterCreatePending || next.AddressCreatePending {
		return next, false, nil
	}
	if next.TUNSessionOpen {
		if err := next.RecordTUNSessionStopped(); err != nil {
			return networkTransaction{}, false, err
		}
		return next, false, nil
	}
	adapterPresent := finding.Adapter == "found"
	if next.AdapterLUID != "" && finding.Adapter != "found" && finding.Adapter != "absent" {
		return networkTransaction{}, false, fmt.Errorf("adapter observation is ambiguous")
	}
	if err := next.FinishRollback(adapterPresent); err != nil {
		return networkTransaction{}, false, err
	}
	return next, true, nil
}
