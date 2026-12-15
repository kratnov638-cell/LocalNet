//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

const (
	networkTransactionEnvelopeVersion uint16 = 1
	networkTransactionEnvelopeSize           = 10
	networkTransactionDPAPIEntropy           = "LocalNet.NetworkTransaction.v1"
)

type networkTransactionDPAPIFunc func([]byte, string) ([]byte, error)

type networkTransactionStore struct {
	mu         sync.Mutex
	path       string
	current    *networkTransaction
	readState  func(string) ([]byte, error)
	writeState func(string, []byte) error
	protect    networkTransactionDPAPIFunc
	unprotect  networkTransactionDPAPIFunc
}

// loadNetworkTransactionStore is intended for the future LocalSystem service
// only. The existing identity directory/file helpers enforce SYSTEM ownership
// and a SYSTEM-only DACL. The portable user-session host never calls this.
func loadNetworkTransactionStore() (*networkTransactionStore, error) {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		return nil, errors.New("ProgramData environment variable is unavailable")
	}
	directory := filepath.Join(programData, "LocalNet")
	if err := ensureIdentityDirectory(directory); err != nil {
		return nil, err
	}
	path := filepath.Join(directory, "tunnel-transaction.dpapi")
	return newNetworkTransactionStoreAt(
		path,
		func(target string) ([]byte, error) { return readIdentityFileLimit(target, maxIdentityFileSize) },
		replaceIdentityFile,
		dpapiProtectWithEntropy,
		dpapiUnprotectWithEntropy,
	)
}

// loadNetworkTransactionStoreReadOnly is used during SCM startup. Unlike the
// writer-capable loader it never creates the ProgramData directory or journal.
func loadNetworkTransactionStoreReadOnly() (*networkTransactionStore, error) {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		return nil, errors.New("ProgramData environment variable is unavailable")
	}
	directory := filepath.Join(programData, "LocalNet")
	if err := inspectIdentityDirectory(directory); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return newNetworkTransactionStoreAt(
				filepath.Join(directory, "tunnel-transaction.dpapi"),
				func(target string) ([]byte, error) { return readIdentityFileLimit(target, maxIdentityFileSize) },
				func(string, []byte) error { return errors.New("startup recovery journal reader is read-only") },
				dpapiProtectWithEntropy,
				dpapiUnprotectWithEntropy,
			)
		}
		return nil, err
	}
	return newNetworkTransactionStoreAt(
		filepath.Join(directory, "tunnel-transaction.dpapi"),
		func(target string) ([]byte, error) { return readIdentityFileLimit(target, maxIdentityFileSize) },
		func(string, []byte) error { return errors.New("startup recovery journal reader is read-only") },
		dpapiProtectWithEntropy,
		dpapiUnprotectWithEntropy,
	)
}

func newNetworkTransactionStoreAt(
	path string,
	readState func(string) ([]byte, error),
	writeState func(string, []byte) error,
	protect networkTransactionDPAPIFunc,
	unprotect networkTransactionDPAPIFunc,
) (*networkTransactionStore, error) {
	if path == "" || readState == nil || writeState == nil || protect == nil || unprotect == nil {
		return nil, errors.New("network transaction store dependencies are incomplete")
	}
	store := &networkTransactionStore{
		path:       path,
		readState:  readState,
		writeState: writeState,
		protect:    protect,
		unprotect:  unprotect,
	}
	envelope, err := readState(path)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read LocalNet transaction journal: %w", err)
	}
	transaction, err := decodeProtectedNetworkTransaction(envelope, unprotect)
	if err != nil {
		return nil, fmt.Errorf("decode LocalNet transaction journal: %w", err)
	}
	store.current = &transaction
	return store, nil
}

func (store *networkTransactionStore) Current() (networkTransaction, bool) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.current == nil {
		return networkTransaction{}, false
	}
	return *store.current, true
}

func (store *networkTransactionStore) Save(transaction networkTransaction) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := transaction.Validate(); err != nil {
		return err
	}
	if store.current != nil && store.current.TransactionID != transaction.TransactionID &&
		store.current.Phase != transactionRolledBack {
		return errors.New("an earlier LocalNet tunnel transaction is not fully rolled back")
	}
	if store.current != nil && store.current.TransactionID == transaction.TransactionID &&
		!validPersistedTransactionTransition(store.current.Phase, transaction.Phase) {
		return errors.New("network transaction journal phase cannot move backwards")
	}
	if store.current != nil && store.current.TransactionID == transaction.TransactionID {
		if err := validatePersistedTransactionUpdate(*store.current, transaction); err != nil {
			return err
		}
	}
	envelope, err := encodeProtectedNetworkTransaction(transaction, store.protect)
	if err != nil {
		return err
	}
	if err := store.writeState(store.path, envelope); err != nil {
		clear(envelope)
		return fmt.Errorf("persist protected LocalNet transaction journal: %w", err)
	}
	clear(envelope)
	copyOfTransaction := transaction
	store.current = &copyOfTransaction
	return nil
}

func validatePersistedTransactionUpdate(previous, next networkTransaction) error {
	if previous.Version != next.Version || previous.TransactionID != next.TransactionID ||
		previous.NetworkID != next.NetworkID || previous.OverlayPrefix != next.OverlayPrefix ||
		previous.LocalOverlayIPv4 != next.LocalOverlayIPv4 || previous.AdapterGUID != next.AdapterGUID ||
		previous.RouteRequired != next.RouteRequired {
		return errors.New("network transaction identity fields are immutable")
	}
	if previous.AdapterLUID != "" && next.AdapterLUID != previous.AdapterLUID {
		return errors.New("verified network adapter LUID cannot change within a transaction")
	}
	if previous.AdapterLUID != "" && next.InterfaceIndex != previous.InterfaceIndex && next.Phase != transactionRollbackPending {
		return errors.New("volatile interface index can only be refreshed during recovery")
	}
	if previous.AdapterCreatedByLocalNet && !next.AdapterCreatedByLocalNet ||
		(previous.AdapterLUID != "" && !previous.AdapterCreatedByLocalNet && next.AdapterCreatedByLocalNet) ||
		(next.AdapterCreatedByLocalNet && !previous.AdapterCreatedByLocalNet && !previous.AdapterCreatePending) ||
		(previous.AdapterOrphaned && !next.AdapterOrphaned) ||
		(previous.AddressWasPreexisting && !next.AddressWasPreexisting) {
		return errors.New("network transaction ownership evidence cannot be weakened")
	}
	if previous.AddressCreatePending || previous.AddressPresent {
		if previous.AddressWasPreexisting != next.AddressWasPreexisting {
			return errors.New("address pre-existing state cannot change after intent is recorded")
		}
	}
	if previous.RouteObserved {
		if !next.RouteObserved {
			return errors.New("connected-route observation cannot be discarded within a transaction")
		}
		if previous.RouteWasPreexisting != next.RouteWasPreexisting {
			return errors.New("route pre-existing state cannot change after observation is recorded")
		}
		if previous.RoutePresent && (previous.RouteMetric != next.RouteMetric || previous.RouteProtocol != next.RouteProtocol || previous.RouteOrigin != next.RouteOrigin) {
			return errors.New("observed route identity cannot change within a transaction")
		}
	}
	if previous.AddressPresent && !next.AddressPresent && !previous.AddressOwned {
		return errors.New("transaction cannot remove an address that was pre-existing")
	}
	if previous.AddressOwned && !next.AddressOwned && (next.Phase != transactionRollbackPending || next.RouteOwned) {
		return errors.New("owned address can only be released after dependent connected-route cleanup during rollback")
	}
	if previous.RoutePresent && !next.RoutePresent && !previous.RouteOwned {
		return errors.New("transaction cannot remove a route that was pre-existing")
	}
	if previous.RouteOwned && !next.RouteOwned && next.Phase != transactionRollbackPending {
		return errors.New("owned route can only be released during rollback")
	}
	if previous.TUNSessionOpen && !next.TUNSessionOpen && next.Phase != transactionRollbackPending {
		return errors.New("TUN session can only stop during rollback")
	}
	if previous.WireGuardStarted && !next.WireGuardStarted && next.Phase != transactionRollbackPending {
		return errors.New("WireGuard can only stop during rollback")
	}
	if previous.AdapterCreatePending && !next.AdapterCreatePending && next.AdapterLUID == "" && next.Phase != transactionRollbackPending {
		return errors.New("adapter-create intent can only resolve absent during recovery")
	}
	if previous.AddressCreatePending && !next.AddressCreatePending && next.Phase != transactionAddressReady && next.Phase != transactionRollbackPending {
		return errors.New("address-create intent resolved outside setup or rollback")
	}
	return nil
}

func validPersistedTransactionTransition(previous, next networkTransactionPhase) bool {
	if previous == next {
		return previous != transactionRolledBack
	}
	switch previous {
	case transactionPlanned:
		return next == transactionAdapterCreateIntent || next == transactionAdapterReady ||
			next == transactionRollbackPending || next == transactionNeedsRecovery
	case transactionAdapterCreateIntent:
		return next == transactionAdapterReady || next == transactionRollbackPending || next == transactionNeedsRecovery
	case transactionAdapterReady:
		return next == transactionTUNReady || next == transactionRollbackPending || next == transactionNeedsRecovery
	case transactionTUNReady:
		return next == transactionRouteObserved || next == transactionAddressIntent || next == transactionRollbackPending || next == transactionNeedsRecovery
	case transactionRouteObserved:
		return next == transactionAddressIntent || next == transactionRollbackPending || next == transactionNeedsRecovery
	case transactionAddressIntent:
		return next == transactionAddressReady || next == transactionRollbackPending || next == transactionNeedsRecovery
	case transactionAddressReady:
		return next == transactionRouteReady || next == transactionWireGuardStarted || next == transactionRollbackPending || next == transactionNeedsRecovery
	case transactionRouteReady:
		return next == transactionWireGuardStarted || next == transactionRollbackPending || next == transactionNeedsRecovery
	case transactionWireGuardStarted:
		return next == transactionCommitted || next == transactionRollbackPending || next == transactionNeedsRecovery
	case transactionCommitted:
		return next == transactionRollbackPending || next == transactionNeedsRecovery
	case transactionNeedsRecovery:
		return next == transactionRollbackPending
	case transactionRollbackPending:
		return next == transactionNeedsRecovery || next == transactionRolledBack
	default:
		return false
	}
}

func encodeProtectedNetworkTransaction(
	transaction networkTransaction,
	protect networkTransactionDPAPIFunc,
) ([]byte, error) {
	if protect == nil {
		return nil, errors.New("LocalNet transaction DPAPI protector is unavailable")
	}
	plaintext, err := encodeNetworkTransaction(transaction)
	if err != nil {
		return nil, err
	}
	defer clear(plaintext)
	protected, err := protect(plaintext, networkTransactionDPAPIEntropy)
	if err != nil {
		return nil, fmt.Errorf("protect LocalNet transaction journal with DPAPI: %w", err)
	}
	defer clear(protected)
	if len(protected) == 0 || len(protected) > maxIdentityFileSize-networkTransactionEnvelopeSize {
		return nil, errors.New("DPAPI returned an invalid protected transaction-journal size")
	}
	envelope := make([]byte, networkTransactionEnvelopeSize+len(protected))
	copy(envelope[:4], "LNTX")
	binary.BigEndian.PutUint16(envelope[4:6], networkTransactionEnvelopeVersion)
	binary.BigEndian.PutUint32(envelope[6:10], uint32(len(protected)))
	copy(envelope[networkTransactionEnvelopeSize:], protected)
	return envelope, nil
}

func decodeProtectedNetworkTransaction(
	envelope []byte,
	unprotect networkTransactionDPAPIFunc,
) (networkTransaction, error) {
	if unprotect == nil || len(envelope) < networkTransactionEnvelopeSize || len(envelope) > maxIdentityFileSize ||
		string(envelope[:4]) != "LNTX" || binary.BigEndian.Uint16(envelope[4:6]) != networkTransactionEnvelopeVersion {
		return networkTransaction{}, errors.New("LocalNet protected transaction-journal envelope is invalid")
	}
	protectedLength := int(binary.BigEndian.Uint32(envelope[6:10]))
	if protectedLength == 0 || protectedLength != len(envelope)-networkTransactionEnvelopeSize {
		return networkTransaction{}, errors.New("LocalNet protected transaction-journal length is invalid")
	}
	plaintext, err := unprotect(envelope[networkTransactionEnvelopeSize:], networkTransactionDPAPIEntropy)
	if err != nil {
		return networkTransaction{}, fmt.Errorf("unprotect LocalNet transaction journal with LocalSystem DPAPI scope: %w", err)
	}
	defer clear(plaintext)
	return decodeNetworkTransaction(plaintext)
}
