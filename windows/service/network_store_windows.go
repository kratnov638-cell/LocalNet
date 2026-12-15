//go:build windows

package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	networkRecordVersion = 1
	networkRecordSize    = 39
	networkEnvelopeSize  = 10
	networkDPAPIEntropy  = "LocalNet.Network.v1"
	maxNetworkFileSize   = 16 * 1024
)

type localNetwork struct {
	NetworkID        [16]byte
	OverlayPrefix    netip.Prefix
	LocalOverlayIPv4 netip.Addr
	CreatedAt        uint64
}

func (network localNetwork) controlView() controlNetworkData {
	return controlNetworkData{
		NetworkID:        hex.EncodeToString(network.NetworkID[:]),
		OverlayPrefix:    network.OverlayPrefix.String(),
		LocalOverlayIPv4: network.LocalOverlayIPv4.String(),
	}
}

type networkManager struct {
	mu            sync.RWMutex
	path          string
	network       *localNetwork
	readState     func(string) ([]byte, error)
	writeState    func(string, []byte) error
	routeSnapshot func() ([]netip.Prefix, error)
}

func loadNetworkManager() (*networkManager, error) {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		return nil, errors.New("ProgramData environment variable is unavailable")
	}
	directory := filepath.Join(programData, "LocalNet")
	if err := ensureIdentityDirectory(directory); err != nil {
		return nil, err
	}
	return loadNetworkManagerAt(directory, readIdentityFile, writeNewIdentityFile)
}

func loadNetworkManagerAt(
	directory string,
	readState func(string) ([]byte, error),
	writeState func(string, []byte) error,
) (*networkManager, error) {
	manager := &networkManager{
		path:       filepath.Join(directory, "network.dpapi"),
		readState:  readState,
		writeState: writeState,
	}
	protected, err := manager.readState(manager.path)
	if errors.Is(err, os.ErrNotExist) {
		return manager, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read LocalNet network store: %w", err)
	}
	network, err := decodeProtectedNetwork(protected)
	if err != nil {
		return nil, fmt.Errorf("decode LocalNet network store: %w", err)
	}
	manager.network = &network
	return manager, nil
}

func (manager *networkManager) Get() (controlNetworkData, bool) {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	if manager.network == nil {
		return controlNetworkData{}, false
	}
	return manager.network.controlView(), true
}

func (manager *networkManager) Create() (controlNetworkData, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.network != nil {
		return controlNetworkData{}, errNetworkAlreadyExists
	}

	getRoutes := manager.routeSnapshot
	if getRoutes == nil {
		getRoutes = ipv4RouteSnapshot
	}
	routes, err := getRoutes()
	if err != nil {
		return controlNetworkData{}, fmt.Errorf("read-only route preflight failed: %w", err)
	}
	prefix, err := chooseOverlayPrefix(routes)
	if err != nil {
		return controlNetworkData{}, err
	}
	var network localNetwork
	if _, err := rand.Read(network.NetworkID[:]); err != nil {
		return controlNetworkData{}, fmt.Errorf("generate LocalNet network ID: %w", err)
	}
	localAddress := prefix.Addr().Next()
	if !localAddress.IsValid() {
		return controlNetworkData{}, errors.New("selected overlay prefix has no assignable local address")
	}
	createdAt := uint64(time.Now().Unix())
	network.OverlayPrefix = prefix
	network.LocalOverlayIPv4 = localAddress
	network.CreatedAt = createdAt
	if err := validateLocalNetwork(network); err != nil {
		return controlNetworkData{}, err
	}

	plaintext := encodeNetworkRecord(network)
	defer clear(plaintext)
	envelope, err := protectNetworkRecord(plaintext)
	if err != nil {
		return controlNetworkData{}, err
	}
	defer clear(envelope)
	writeState := manager.writeState
	if writeState == nil {
		writeState = writeNewIdentityFile
	}
	if err := writeState(manager.path, envelope); err != nil {
		if errors.Is(err, os.ErrExist) {
			return controlNetworkData{}, errNetworkAlreadyExists
		}
		return controlNetworkData{}, fmt.Errorf("persist LocalNet network state: %w", err)
	}
	manager.network = &network
	return network.controlView(), nil
}

func (manager *networkManager) Join(invitation pairingInvitation) (controlNetworkData, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.network != nil {
		return controlNetworkData{}, errNetworkAlreadyExists
	}
	getRoutes := manager.routeSnapshot
	if getRoutes == nil {
		getRoutes = ipv4RouteSnapshot
	}
	routes, err := getRoutes()
	if err != nil {
		return controlNetworkData{}, fmt.Errorf("read-only route preflight failed: %w", err)
	}
	if overlayPrefixConflicts(invitation.OverlayPrefix, routes) {
		return controlNetworkData{}, errOverlayPrefixConflict
	}
	localAddress, err := firstAvailableOverlayAddress(invitation.OverlayPrefix, invitation.OverlayIPv4)
	if err != nil {
		return controlNetworkData{}, err
	}
	network := localNetwork{
		NetworkID:        invitation.NetworkID,
		OverlayPrefix:    invitation.OverlayPrefix,
		LocalOverlayIPv4: localAddress,
		CreatedAt:        uint64(time.Now().Unix()),
	}
	if err := validateLocalNetwork(network); err != nil {
		return controlNetworkData{}, err
	}
	plaintext := encodeNetworkRecord(network)
	defer clear(plaintext)
	envelope, err := protectNetworkRecord(plaintext)
	if err != nil {
		return controlNetworkData{}, err
	}
	defer clear(envelope)
	writeState := manager.writeState
	if writeState == nil {
		writeState = writeNewIdentityFile
	}
	if err := writeState(manager.path, envelope); err != nil {
		if errors.Is(err, os.ErrExist) {
			return controlNetworkData{}, errNetworkAlreadyExists
		}
		return controlNetworkData{}, fmt.Errorf("persist joined LocalNet network state: %w", err)
	}
	manager.network = &network
	return network.controlView(), nil
}

func firstAvailableOverlayAddress(prefix netip.Prefix, reserved netip.Addr) (netip.Addr, error) {
	if !prefix.IsValid() || !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.Bits() < 8 || prefix.Bits() > 30 {
		return netip.Addr{}, errors.New("invitation overlay prefix is invalid")
	}
	networkBytes := prefix.Addr().As4()
	networkValue := binary.BigEndian.Uint32(networkBytes[:])
	hostMask := (uint32(1) << uint(32-prefix.Bits())) - 1
	broadcastValue := networkValue | hostMask
	reservedBytes := reserved.As4()
	reservedValue := binary.BigEndian.Uint32(reservedBytes[:])
	for candidate := networkValue + 1; candidate < broadcastValue; candidate++ {
		if candidate == reservedValue {
			continue
		}
		var octets [4]byte
		binary.BigEndian.PutUint32(octets[:], candidate)
		return netip.AddrFrom4(octets), nil
	}
	return netip.Addr{}, errNoOverlayAddressAvailable
}

func (manager *networkManager) RemoveIfMatches(networkID [16]byte) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.network == nil || manager.network.NetworkID != networkID {
		return errors.New("refusing to roll back a network that was not created by this join operation")
	}
	protected, err := manager.readState(manager.path)
	if err != nil {
		return fmt.Errorf("read joined network before rollback: %w", err)
	}
	network, err := decodeProtectedNetwork(protected)
	clear(protected)
	if err != nil || network.NetworkID != networkID {
		return errors.New("refusing to roll back a network whose persisted identity changed")
	}
	if err := os.Remove(manager.path); err != nil {
		return fmt.Errorf("remove newly joined network after failed peer import: %w", err)
	}
	manager.network = nil
	return nil
}

func validateLocalNetwork(network localNetwork) error {
	prefix := network.OverlayPrefix
	if allZero(network.NetworkID[:]) || !prefix.IsValid() || !prefix.Addr().Is4() ||
		prefix != prefix.Masked() || prefix.Bits() < 8 || prefix.Bits() > 30 ||
		!isRFC1918Prefix(prefix) || network.CreatedAt == 0 {
		return errControlInvalidMessage
	}
	address := network.LocalOverlayIPv4
	if !address.IsValid() || !address.Is4() || !prefix.Contains(address) ||
		!isRFC1918(address) || !isUsableCandidate(address) {
		return errControlInvalidMessage
	}
	networkBytes := prefix.Addr().As4()
	addressBytes := address.As4()
	networkValue := binary.BigEndian.Uint32(networkBytes[:])
	addressValue := binary.BigEndian.Uint32(addressBytes[:])
	hostMask := (uint32(1) << uint(32-prefix.Bits())) - 1
	if addressValue == networkValue || addressValue == networkValue|hostMask {
		return errControlInvalidMessage
	}
	return nil
}

func encodeNetworkRecord(network localNetwork) []byte {
	record := make([]byte, networkRecordSize)
	copy(record[:4], "LNNR")
	binary.BigEndian.PutUint16(record[4:6], networkRecordVersion)
	copy(record[6:22], network.NetworkID[:])
	networkAddress := network.OverlayPrefix.Addr().As4()
	copy(record[22:26], networkAddress[:])
	record[26] = byte(network.OverlayPrefix.Bits())
	localAddress := network.LocalOverlayIPv4.As4()
	copy(record[27:31], localAddress[:])
	binary.BigEndian.PutUint64(record[31:39], network.CreatedAt)
	return record
}

func decodeNetworkRecord(record []byte) (localNetwork, error) {
	if len(record) != networkRecordSize || string(record[:4]) != "LNNR" ||
		binary.BigEndian.Uint16(record[4:6]) != networkRecordVersion {
		return localNetwork{}, errors.New("LocalNet network record has an invalid format or version")
	}
	var network localNetwork
	copy(network.NetworkID[:], record[6:22])
	networkAddress := [4]byte{record[22], record[23], record[24], record[25]}
	network.OverlayPrefix = netip.PrefixFrom(netip.AddrFrom4(networkAddress), int(record[26]))
	localAddress := [4]byte{record[27], record[28], record[29], record[30]}
	network.LocalOverlayIPv4 = netip.AddrFrom4(localAddress)
	network.CreatedAt = binary.BigEndian.Uint64(record[31:39])
	if err := validateLocalNetwork(network); err != nil {
		return localNetwork{}, fmt.Errorf("LocalNet network record failed validation: %w", err)
	}
	return network, nil
}

func protectNetworkRecord(plaintext []byte) ([]byte, error) {
	protected, err := dpapiProtectWithEntropy(plaintext, networkDPAPIEntropy)
	if err != nil {
		return nil, err
	}
	if len(protected) == 0 || len(protected) > maxNetworkFileSize-networkEnvelopeSize {
		clear(protected)
		return nil, errors.New("DPAPI returned an invalid protected network size")
	}
	envelope := make([]byte, networkEnvelopeSize+len(protected))
	copy(envelope[:4], "LNNP")
	binary.BigEndian.PutUint16(envelope[4:6], networkRecordVersion)
	binary.BigEndian.PutUint32(envelope[6:10], uint32(len(protected)))
	copy(envelope[networkEnvelopeSize:], protected)
	clear(protected)
	return envelope, nil
}

func decodeProtectedNetwork(envelope []byte) (localNetwork, error) {
	if len(envelope) < networkEnvelopeSize || len(envelope) > maxNetworkFileSize ||
		string(envelope[:4]) != "LNNP" || binary.BigEndian.Uint16(envelope[4:6]) != networkRecordVersion {
		return localNetwork{}, errors.New("LocalNet protected network envelope is invalid")
	}
	protectedLength := int(binary.BigEndian.Uint32(envelope[6:10]))
	if protectedLength == 0 || protectedLength != len(envelope)-networkEnvelopeSize {
		return localNetwork{}, errors.New("LocalNet protected network length is invalid")
	}
	plaintext, err := dpapiUnprotectWithEntropy(envelope[networkEnvelopeSize:], networkDPAPIEntropy)
	if err != nil {
		return localNetwork{}, fmt.Errorf("unprotect LocalNet network with LocalSystem DPAPI scope: %w", err)
	}
	defer clear(plaintext)
	return decodeNetworkRecord(plaintext)
}
