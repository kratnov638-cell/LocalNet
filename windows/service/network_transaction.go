package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
)

const (
	networkTransactionVersion uint16 = 2
	maxNetworkJournalSize            = 8 * 1024
)

type networkTransactionPhase string

const (
	transactionPlanned             networkTransactionPhase = "planned"
	transactionAdapterCreateIntent networkTransactionPhase = "adapter_create_intent"
	transactionAdapterReady        networkTransactionPhase = "adapter_ready"
	transactionTUNReady            networkTransactionPhase = "tun_ready"
	transactionAddressIntent       networkTransactionPhase = "address_intent"
	transactionAddressReady        networkTransactionPhase = "address_ready"
	transactionRouteObserved       networkTransactionPhase = "route_observed"
	transactionRouteReady          networkTransactionPhase = "route_ready"
	transactionWireGuardStarted    networkTransactionPhase = "wireguard_started"
	transactionCommitted           networkTransactionPhase = "committed"
	transactionRollbackPending     networkTransactionPhase = "rollback_pending"
	transactionNeedsRecovery       networkTransactionPhase = "needs_recovery"
	transactionRolledBack          networkTransactionPhase = "rolled_back"
)

var errNetworkTransactionState = errors.New("network transaction state transition is invalid")

// networkTransaction is metadata-only write-ahead state. Its encoded bytes
// must be protected by LocalSystem-scoped DPAPI before any persistent write.
// This state machine deliberately performs no Windows API or filesystem calls.
type networkTransaction struct {
	Version                  uint16                  `json:"version"`
	TransactionID            string                  `json:"transaction_id"`
	NetworkID                string                  `json:"network_id"`
	OverlayPrefix            string                  `json:"overlay_prefix"`
	LocalOverlayIPv4         string                  `json:"local_overlay_ipv4"`
	AdapterGUID              string                  `json:"adapter_guid"`
	AdapterLUID              string                  `json:"adapter_luid,omitempty"`
	InterfaceIndex           uint32                  `json:"interface_index,omitempty"`
	Phase                    networkTransactionPhase `json:"phase"`
	AdapterCreatedByLocalNet bool                    `json:"adapter_created_by_localnet"`
	AdapterCreatePending     bool                    `json:"adapter_create_pending"`
	AdapterOrphaned          bool                    `json:"adapter_orphaned"`
	TUNSessionOpen           bool                    `json:"tun_session_open"`
	WireGuardStarted         bool                    `json:"wireguard_started"`
	AddressPresent           bool                    `json:"address_present"`
	AddressOwned             bool                    `json:"address_owned"`
	AddressWasPreexisting    bool                    `json:"address_was_preexisting"`
	AddressCreatePending     bool                    `json:"address_create_pending"`
	RouteRequired            bool                    `json:"route_required,omitempty"`
	RouteObserved            bool                    `json:"route_observed,omitempty"`
	RoutePresent             bool                    `json:"route_present,omitempty"`
	RouteOwned               bool                    `json:"route_owned,omitempty"`
	RouteWasPreexisting      bool                    `json:"route_was_preexisting,omitempty"`
	RouteMetric              uint32                  `json:"route_metric,omitempty"`
	RouteProtocol            uint32                  `json:"route_protocol,omitempty"`
	RouteOrigin              uint32                  `json:"route_origin,omitempty"`
	RecoveryCode             string                  `json:"recovery_code,omitempty"`
}

func newNetworkTransaction(
	transactionID string,
	networkID string,
	overlayPrefix string,
	localOverlayIPv4 string,
	adapterGUID string,
) (networkTransaction, error) {
	tx := networkTransaction{
		Version:          networkTransactionVersion,
		TransactionID:    transactionID,
		NetworkID:        networkID,
		OverlayPrefix:    overlayPrefix,
		LocalOverlayIPv4: localOverlayIPv4,
		AdapterGUID:      adapterGUID,
		Phase:            transactionPlanned,
	}
	if err := tx.Validate(); err != nil {
		return networkTransaction{}, err
	}
	return tx, nil
}

func (tx networkTransaction) Validate() error {
	if tx.Version != networkTransactionVersion || !validHex(tx.TransactionID, 32) ||
		!validHex(tx.NetworkID, 32) || !validHex(tx.AdapterGUID, 32) {
		return errNetworkTransactionState
	}
	prefix, err := netip.ParsePrefix(tx.OverlayPrefix)
	if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() ||
		prefix.Bits() < 8 || prefix.Bits() > 30 || !isRFC1918Prefix(prefix) {
		return errNetworkTransactionState
	}
	localAddress, err := netip.ParseAddr(tx.LocalOverlayIPv4)
	if err != nil || !localAddress.Is4() || !prefix.Contains(localAddress) ||
		!isRFC1918(localAddress) || !isUsableCandidate(localAddress) {
		return errNetworkTransactionState
	}
	if tx.AdapterLUID == "" {
		if tx.InterfaceIndex != 0 || tx.AdapterCreatedByLocalNet || tx.AdapterOrphaned ||
			tx.TUNSessionOpen || tx.WireGuardStarted || tx.AddressPresent || tx.AddressOwned || tx.RoutePresent || tx.RouteOwned {
			return errNetworkTransactionState
		}
	} else if !validHex(tx.AdapterLUID, 16) || tx.InterfaceIndex == 0 {
		return errNetworkTransactionState
	}
	if tx.AddressOwned && !tx.AddressPresent && tx.Phase != transactionRollbackPending && tx.Phase != transactionNeedsRecovery {
		return errNetworkTransactionState
	}
	if tx.RouteOwned && (!tx.RoutePresent || tx.RouteWasPreexisting || !tx.AddressOwned) {
		return errNetworkTransactionState
	}
	if tx.RouteOwned && (tx.RouteProtocol != localNetConnectedRouteProtocol || tx.RouteOrigin != localNetConnectedRouteOrigin) {
		return errNetworkTransactionState
	}
	if tx.RoutePresent && !tx.RouteObserved {
		return errNetworkTransactionState
	}
	if tx.AddressPresent && tx.AddressOwned == tx.AddressWasPreexisting {
		return errNetworkTransactionState
	}
	if tx.RoutePresent && tx.RouteOwned && tx.RouteWasPreexisting {
		return errNetworkTransactionState
	}
	if tx.RoutePresent && tx.Phase != transactionRollbackPending && tx.Phase != transactionNeedsRecovery &&
		tx.RouteOwned != (!tx.RouteWasPreexisting && tx.AddressOwned) {
		return errNetworkTransactionState
	}
	if tx.AddressCreatePending && (tx.AddressPresent || tx.AddressOwned ||
		!tx.TUNSessionOpen || tx.AdapterLUID == "" ||
		(tx.Phase != transactionAddressIntent && tx.Phase != transactionRollbackPending && tx.Phase != transactionNeedsRecovery)) {
		return errNetworkTransactionState
	}
	if tx.RouteObserved && (!tx.RouteRequired || tx.AdapterLUID == "" ||
		(tx.Phase != transactionRouteObserved && tx.Phase != transactionAddressIntent && tx.Phase != transactionAddressReady &&
			tx.Phase != transactionRouteReady && tx.Phase != transactionWireGuardStarted && tx.Phase != transactionCommitted &&
			tx.Phase != transactionRollbackPending && tx.Phase != transactionNeedsRecovery && tx.Phase != transactionRolledBack)) {
		return errNetworkTransactionState
	}
	if tx.AdapterCreatePending && tx.AddressCreatePending {
		return errNetworkTransactionState
	}
	if tx.AdapterCreatePending && (tx.AdapterLUID != "" || tx.AdapterCreatedByLocalNet || tx.AdapterOrphaned ||
		(tx.Phase != transactionAdapterCreateIntent && tx.Phase != transactionRollbackPending && tx.Phase != transactionNeedsRecovery)) {
		return errNetworkTransactionState
	}
	if tx.TUNSessionOpen && tx.AdapterLUID == "" {
		return errNetworkTransactionState
	}
	if tx.WireGuardStarted && (!tx.TUNSessionOpen || !tx.AddressPresent) {
		return errNetworkTransactionState
	}
	if tx.AdapterOrphaned && (!tx.AdapterCreatedByLocalNet || tx.Phase != transactionRolledBack ||
		tx.TUNSessionOpen || tx.WireGuardStarted || tx.AddressOwned) {
		return errNetworkTransactionState
	}
	if tx.Phase == transactionNeedsRecovery {
		if tx.RecoveryCode == "" || len(tx.RecoveryCode) > 64 || !validRecoveryCode(tx.RecoveryCode) {
			return errNetworkTransactionState
		}
	} else if tx.RecoveryCode != "" {
		return errNetworkTransactionState
	}
	switch tx.Phase {
	case transactionPlanned:
		if tx.AdapterLUID != "" || tx.TUNSessionOpen || tx.WireGuardStarted || tx.AddressPresent || tx.AddressOwned {
			return errNetworkTransactionState
		}
	case transactionAdapterCreateIntent:
		if tx.AdapterLUID != "" || !tx.AdapterCreatePending || tx.TUNSessionOpen || tx.WireGuardStarted || tx.AddressPresent || tx.AddressOwned {
			return errNetworkTransactionState
		}
	case transactionAdapterReady:
		if tx.AdapterLUID == "" || tx.TUNSessionOpen || tx.WireGuardStarted || tx.AddressPresent || tx.AddressOwned {
			return errNetworkTransactionState
		}
	case transactionTUNReady:
		if tx.AdapterLUID == "" || !tx.TUNSessionOpen || tx.WireGuardStarted || tx.AddressPresent || tx.AddressOwned {
			return errNetworkTransactionState
		}
	case transactionAddressIntent:
		if !tx.TUNSessionOpen || tx.AddressPresent || tx.AddressOwned || !tx.AddressCreatePending {
			return errNetworkTransactionState
		}
	case transactionAddressReady:
		if !tx.TUNSessionOpen || !tx.AddressPresent || tx.AddressCreatePending || tx.WireGuardStarted {
			return errNetworkTransactionState
		}
		if tx.RouteRequired && (!tx.RouteObserved || (tx.RoutePresent && tx.RouteOwned == tx.RouteWasPreexisting)) {
			return errNetworkTransactionState
		}
	case transactionRouteObserved:
		if !tx.RouteRequired || !tx.RouteObserved || tx.AddressPresent || tx.AddressOwned || tx.AddressCreatePending || tx.WireGuardStarted {
			return errNetworkTransactionState
		}
	case transactionRouteReady:
		if !tx.RouteRequired || !tx.RouteObserved || !tx.AddressPresent || !tx.RoutePresent || tx.WireGuardStarted {
			return errNetworkTransactionState
		}
	case transactionWireGuardStarted, transactionCommitted:
		if !tx.TUNSessionOpen || !tx.AddressPresent || tx.AddressCreatePending || !tx.WireGuardStarted {
			return errNetworkTransactionState
		}
		if tx.RouteRequired && (!tx.RouteObserved || !tx.RoutePresent) {
			return errNetworkTransactionState
		}
	case transactionRollbackPending:
		// Any subset of resources may remain while rollback is in progress.
	case transactionNeedsRecovery:
		// Preserve the exact observed resource flags for later recovery.
	case transactionRolledBack:
		if tx.TUNSessionOpen || tx.WireGuardStarted || tx.AddressOwned || tx.RouteOwned || tx.AdapterCreatePending || tx.AddressCreatePending ||
			(tx.AdapterOrphaned && !tx.AdapterCreatedByLocalNet) {
			return errNetworkTransactionState
		}
	default:
		return errNetworkTransactionState
	}
	return nil
}

func (tx *networkTransaction) RecordAdapterCreateIntent() error {
	if tx.Phase != transactionPlanned {
		return errNetworkTransactionState
	}
	tx.Phase = transactionAdapterCreateIntent
	tx.AdapterCreatePending = true
	return tx.Validate()
}

// RecordAdapterReady must be called only after verifying the persisted adapter
// GUID and matching the observed LUID/index from the read-only IP Helper view.
func (tx *networkTransaction) RecordAdapterReady(luid string, interfaceIndex uint32, createdByLocalNet, identityVerified bool) error {
	if (tx.Phase == transactionPlanned && createdByLocalNet) ||
		(tx.Phase != transactionPlanned && tx.Phase != transactionAdapterCreateIntent) ||
		!identityVerified || !validHex(luid, 16) || interfaceIndex == 0 {
		return errNetworkTransactionState
	}
	tx.AdapterLUID = luid
	tx.InterfaceIndex = interfaceIndex
	tx.AdapterCreatedByLocalNet = createdByLocalNet
	tx.AdapterCreatePending = false
	tx.Phase = transactionAdapterReady
	return tx.Validate()
}

// ResolveAdapterCreateFound is used during recovery after a crash between the
// create intent and recording the resulting interface LUID. The caller must
// have uniquely verified the persisted GUID. Because the adapter API may have
// reused a pre-existing adapter, recovery deliberately does not claim ownership.
func (tx *networkTransaction) ResolveAdapterCreateFound(luid string, interfaceIndex uint32, identityVerified bool) error {
	if tx.Phase != transactionRollbackPending || !tx.AdapterCreatePending ||
		!identityVerified || !validHex(luid, 16) || interfaceIndex == 0 {
		return errNetworkTransactionState
	}
	tx.AdapterLUID = luid
	tx.InterfaceIndex = interfaceIndex
	// After a crash, GUID/LUID identity proves which adapter was observed,
	// not whether CreateTUNWithRequestedGUID created it or reused it.
	// Conservatively preserve it as unowned.
	tx.AdapterCreatedByLocalNet = false
	tx.AdapterCreatePending = false
	return tx.Validate()
}

// ResolveAdapterCreateAbsent records a read-only recovery scan proving that
// the adapter described by the persisted GUID was not created.
func (tx *networkTransaction) ResolveAdapterCreateAbsent() error {
	if tx.Phase != transactionRollbackPending || !tx.AdapterCreatePending {
		return errNetworkTransactionState
	}
	tx.AdapterCreatePending = false
	return tx.Validate()
}

func (tx *networkTransaction) RecordTUNSessionStarted() error {
	if tx.Phase != transactionAdapterReady || tx.AdapterLUID == "" {
		return errNetworkTransactionState
	}
	tx.TUNSessionOpen = true
	tx.Phase = transactionTUNReady
	return tx.Validate()
}

func (tx *networkTransaction) RecordRouteObservation(preexisting bool, metric, protocol, origin uint32) error {
	if !tx.RouteRequired || tx.Phase != transactionTUNReady || tx.RouteObserved {
		return errNetworkTransactionState
	}
	tx.RouteObserved = true
	tx.RouteWasPreexisting = preexisting
	if preexisting {
		tx.RoutePresent = true
		tx.RouteMetric = metric
		tx.RouteProtocol = protocol
		tx.RouteOrigin = origin
	}
	tx.Phase = transactionRouteObserved
	return tx.Validate()
}

func (tx *networkTransaction) RecordAddressIntent(preexisting bool) error {
	if (tx.RouteRequired && tx.Phase != transactionRouteObserved) || (!tx.RouteRequired && tx.Phase != transactionTUNReady) {
		return errNetworkTransactionState
	}
	tx.Phase = transactionAddressIntent
	tx.AddressWasPreexisting = preexisting
	tx.AddressCreatePending = true
	return tx.Validate()
}

// RecordAddressPresent must be called only after verifying the exact address,
// prefix and interface LUID returned by Windows.
func (tx *networkTransaction) RecordAddressPresent(ownedByLocalNet bool) error {
	if tx.Phase != transactionAddressIntent {
		return errNetworkTransactionState
	}
	if ownedByLocalNet == tx.AddressWasPreexisting {
		return errNetworkTransactionState
	}
	tx.AddressPresent = true
	tx.AddressOwned = ownedByLocalNet
	tx.AddressCreatePending = false
	tx.Phase = transactionAddressReady
	return tx.Validate()
}

// RecordRoutePresent records the exact Windows connected route after the
// address assignment. LocalNet never creates or deletes this route separately:
// Windows owns its lifetime as a side effect of the unicast address.
func (tx *networkTransaction) RecordRoutePresent(ownedByLocalNet bool, metric, protocol, origin uint32) error {
	if !tx.RouteRequired || tx.Phase != transactionAddressReady || !tx.RouteObserved ||
		ownedByLocalNet != (!tx.RouteWasPreexisting && tx.AddressOwned) {
		return errNetworkTransactionState
	}
	tx.RoutePresent = true
	tx.RouteOwned = ownedByLocalNet
	tx.RouteMetric = metric
	tx.RouteProtocol = protocol
	tx.RouteOrigin = origin
	tx.Phase = transactionRouteReady
	return tx.Validate()
}

// ResolveConnectedRouteFromOwnedAddress is recovery-only. The Windows IP
// stack creates the connected route as a side effect of assigning an IPv4
// address. If the journal durably proves that LocalNet created the address,
// the exact local/on-link route can be attributed to that operation even if
// the address has already disappeared during rollback.
func (tx *networkTransaction) ResolveConnectedRouteFromOwnedAddress(metric, protocol, origin uint32) error {
	if tx.Phase != transactionRollbackPending || !tx.RouteRequired || !tx.RouteObserved || tx.RouteWasPreexisting ||
		tx.RoutePresent || !tx.AddressOwned || tx.AddressWasPreexisting ||
		protocol != localNetConnectedRouteProtocol || origin != localNetConnectedRouteOrigin {
		return errNetworkTransactionState
	}
	tx.RoutePresent = true
	tx.RouteOwned = true
	tx.RouteMetric = metric
	tx.RouteProtocol = protocol
	tx.RouteOrigin = origin
	return tx.Validate()
}

// ResolveAddressIntentFound is recovery-only. The caller must prove ownership
// from the exact journaled address tuple and OS metadata before passing a
// non-preexisting address as LocalNet-owned.
func (tx *networkTransaction) ResolveAddressIntentFound(ownedByLocalNet bool) error {
	if tx.Phase != transactionRollbackPending || !tx.AddressCreatePending {
		return errNetworkTransactionState
	}
	if ownedByLocalNet == tx.AddressWasPreexisting {
		return errNetworkTransactionState
	}
	tx.AddressPresent = true
	tx.AddressOwned = ownedByLocalNet
	tx.AddressCreatePending = false
	return tx.Validate()
}

func (tx *networkTransaction) ResolveAddressIntentAbsent() error {
	if tx.Phase != transactionRollbackPending || !tx.AddressCreatePending {
		return errNetworkTransactionState
	}
	tx.AddressCreatePending = false
	return tx.Validate()
}

func (tx *networkTransaction) RecordWireGuardStarted() error {
	readyPhase := tx.Phase == transactionAddressReady && !tx.RouteRequired ||
		tx.Phase == transactionRouteReady && tx.RouteRequired && tx.RoutePresent
	if !readyPhase || !tx.TUNSessionOpen || !tx.AddressPresent || tx.AddressCreatePending {
		return errNetworkTransactionState
	}
	tx.WireGuardStarted = true
	tx.Phase = transactionWireGuardStarted
	return tx.Validate()
}

func (tx *networkTransaction) Commit() error {
	if tx.Phase != transactionWireGuardStarted || !tx.WireGuardStarted || !tx.AddressPresent {
		return errNetworkTransactionState
	}
	tx.Phase = transactionCommitted
	return tx.Validate()
}

func (tx *networkTransaction) BeginRollback() error {
	if tx.Phase == transactionRolledBack || tx.Phase == transactionNeedsRecovery || tx.Phase == transactionRollbackPending {
		return errNetworkTransactionState
	}
	tx.Phase = transactionRollbackPending
	return tx.Validate()
}

func (tx *networkTransaction) RecordWireGuardStopped() error {
	if tx.Phase != transactionRollbackPending {
		return errNetworkTransactionState
	}
	tx.WireGuardStarted = false
	return tx.Validate()
}

// ConfirmAddressRollback records the observed result of address cleanup. A
// pre-existing address must never be removed by this transaction. Historical
// ownership remains set until the dependent connected route is verified.
// ConfirmAddressRollback must reflect an OS query of the exact journaled
// address/prefix/interface-LUID tuple; it is not an instruction to delete it.
func (tx *networkTransaction) ConfirmAddressRollback(removed bool) error {
	if tx.Phase != transactionRollbackPending || tx.AddressCreatePending || (!tx.AddressPresent && removed) ||
		(tx.AddressPresent && tx.AddressOwned != removed) {
		return errNetworkTransactionState
	}
	if tx.AddressOwned && removed {
		tx.AddressPresent = false
	}
	return tx.Validate()
}

// ReleaseAddressOwnershipAfterRollback clears historical ownership evidence
// only after the dependent connected route has also been verified absent or
// recorded as pre-existing and preserved.
func (tx *networkTransaction) ReleaseAddressOwnershipAfterRollback() error {
	if tx.Phase != transactionRollbackPending || tx.AddressPresent || !tx.AddressOwned || tx.AddressCreatePending || tx.RouteOwned {
		return errNetworkTransactionState
	}
	tx.AddressOwned = false
	return tx.Validate()
}

func (tx *networkTransaction) ConfirmRouteRollback(removed bool) error {
	if tx.Phase != transactionRollbackPending || (!tx.RoutePresent && removed) ||
		(tx.RoutePresent && tx.RouteOwned != removed) {
		return errNetworkTransactionState
	}
	if tx.RouteOwned && removed {
		tx.RouteOwned = false
		tx.RoutePresent = false
	}
	return tx.Validate()
}

func (tx *networkTransaction) RecordTUNSessionStopped() error {
	if tx.Phase != transactionRollbackPending {
		return errNetworkTransactionState
	}
	tx.TUNSessionOpen = false
	return tx.Validate()
}

func (tx *networkTransaction) FinishRollback(adapterStillPresent ...bool) error {
	if tx.Phase != transactionRollbackPending || tx.WireGuardStarted || tx.TUNSessionOpen || tx.AddressOwned || tx.RouteOwned ||
		tx.AdapterCreatePending || tx.AddressCreatePending || len(adapterStillPresent) > 1 {
		return errNetworkTransactionState
	}
	adapterPresent := tx.AdapterCreatedByLocalNet
	if len(adapterStillPresent) == 1 {
		adapterPresent = adapterStillPresent[0]
	}
	tx.AdapterOrphaned = tx.AdapterCreatedByLocalNet && adapterPresent
	tx.Phase = transactionRolledBack
	return tx.Validate()
}

func (tx *networkTransaction) MarkNeedsRecovery(code string) error {
	if tx.Phase == transactionRolledBack || !validRecoveryCode(code) {
		return errNetworkTransactionState
	}
	tx.Phase = transactionNeedsRecovery
	tx.RecoveryCode = code
	return tx.Validate()
}

func (tx *networkTransaction) ResumeRecovery() error {
	if tx.Phase != transactionNeedsRecovery {
		return errNetworkTransactionState
	}
	tx.Phase = transactionRollbackPending
	tx.RecoveryCode = ""
	return tx.Validate()
}

func encodeNetworkTransaction(tx networkTransaction) ([]byte, error) {
	if err := tx.Validate(); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(tx)
	if err != nil || len(encoded) == 0 || len(encoded) > maxNetworkJournalSize {
		return nil, errNetworkTransactionState
	}
	return encoded, nil
}

func decodeNetworkTransaction(encoded []byte) (networkTransaction, error) {
	var tx networkTransaction
	if len(encoded) == 0 || len(encoded) > maxNetworkJournalSize {
		return tx, errNetworkTransactionState
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&tx); err != nil {
		return networkTransaction{}, errNetworkTransactionState
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return networkTransaction{}, errNetworkTransactionState
	}
	if err := tx.Validate(); err != nil {
		return networkTransaction{}, err
	}
	return tx, nil
}

func validRecoveryCode(value string) bool {
	switch value {
	case "adapter_identity_ambiguous", "address_ownership_ambiguous", "address_remove_failed", "journal_corrupt", "route_ownership_ambiguous", "route_remove_failed", "tun_stop_failed", "wireguard_stop_failed":
		return true
	default:
		return false
	}
}
