package main

import (
	"errors"
	"net/netip"
	"strings"
)

type networkRecoveryState string

const (
	networkRecoveryClean     networkRecoveryState = "clean"
	networkRecoveryCommitted networkRecoveryState = "committed"
	networkRecoveryRequired  networkRecoveryState = "recovery_required"
	networkRecoveryCorrupt   networkRecoveryState = "corrupt"
)

type networkRecoveryGate struct {
	state   networkRecoveryState
	message string
}

type networkAdapterObservation struct {
	GUID           string
	LUID           string
	InterfaceIndex uint32
	IPv4           []netip.Prefix
	Routes         []networkRouteObservation
}

type networkRouteObservation struct {
	Prefix         netip.Prefix
	InterfaceLUID  string
	InterfaceIndex uint32
	NextHop        netip.Addr
	Metric         uint32
	Protocol       uint32
	Origin         uint32
}

type networkResourceFinding struct {
	Adapter               string
	AdapterGUID           string
	AdapterLUID           string
	InterfaceIndex        uint32
	Address               string
	Route                 string
	RouteDetails          networkRouteObservation
	InterfaceIndexChanged bool
}

const (
	localNetConnectedRouteProtocol uint32 = 2 // MIB_IPPROTO_LOCAL
	localNetConnectedRouteOrigin   uint32 = 0 // NL_ROUTE_ORIGIN_MANUAL
)

func assessNetworkTransactionResources(tx networkTransaction, adapters []networkAdapterObservation) networkResourceFinding {
	finding := networkResourceFinding{Adapter: "not_applicable", Address: "not_applicable", Route: "not_applicable"}
	matchingGUID := make([]networkAdapterObservation, 0, 1)
	matchingIdentity := make([]networkAdapterObservation, 0, 1)
	for _, adapter := range adapters {
		if strings.EqualFold(adapter.GUID, tx.AdapterGUID) {
			matchingGUID = append(matchingGUID, adapter)
			if tx.AdapterLUID != "" && strings.EqualFold(adapter.LUID, tx.AdapterLUID) {
				matchingIdentity = append(matchingIdentity, adapter)
				if adapter.InterfaceIndex != tx.InterfaceIndex {
					finding.InterfaceIndexChanged = true
				}
			}
		}
	}
	if tx.AdapterCreatePending {
		switch len(matchingGUID) {
		case 0:
			finding.Adapter = "absent"
		case 1:
			if validHex(matchingGUID[0].LUID, 16) && matchingGUID[0].InterfaceIndex != 0 {
				finding.Adapter = "found"
				finding.AdapterGUID = matchingGUID[0].GUID
				finding.AdapterLUID = matchingGUID[0].LUID
				finding.InterfaceIndex = matchingGUID[0].InterfaceIndex
			} else {
				finding.Adapter = "ambiguous"
			}
		default:
			finding.Adapter = "ambiguous"
		}
	} else if tx.AdapterLUID != "" {
		switch len(matchingIdentity) {
		case 1:
			finding.Adapter = "found"
			finding.AdapterGUID = matchingIdentity[0].GUID
			finding.AdapterLUID = matchingIdentity[0].LUID
			finding.InterfaceIndex = matchingIdentity[0].InterfaceIndex
		case 0:
			if len(matchingGUID) > 0 {
				finding.Adapter = "identity_mismatch"
			} else {
				for _, adapter := range adapters {
					if strings.EqualFold(adapter.LUID, tx.AdapterLUID) {
						finding.Adapter = "identity_mismatch"
						break
					}
				}
				if finding.Adapter == "not_applicable" {
					finding.Adapter = "absent"
				}
			}
		default:
			finding.Adapter = "ambiguous"
		}
	}

	if tx.AddressPresent || tx.AddressCreatePending {
		if finding.Adapter == "ambiguous" {
			finding.Address = "ambiguous"
			return finding
		}
		finding.Address = "absent"
		localAddress, parseErr := netip.ParseAddr(tx.LocalOverlayIPv4)
		overlayPrefix, prefixErr := netip.ParsePrefix(tx.OverlayPrefix)
		if parseErr != nil || !localAddress.Is4() || prefixErr != nil || !overlayPrefix.IsValid() {
			finding.Address = "ambiguous"
			return finding
		}
		for _, adapter := range adapters {
			for _, address := range adapter.IPv4 {
				if address.Addr() != localAddress {
					continue
				}
				if !strings.EqualFold(adapter.GUID, tx.AdapterGUID) || !strings.EqualFold(adapter.LUID, tx.AdapterLUID) || address.Bits() != overlayPrefix.Bits() {
					finding.Address = "ambiguous"
					return finding
				}
				finding.Address = "present"
			}
		}
	}
	if tx.RouteRequired && tx.RouteObserved {
		if finding.Adapter == "ambiguous" {
			finding.Route = "ambiguous"
			return finding
		}
		finding.Route = "absent"
		prefix, parseErr := netip.ParsePrefix(tx.OverlayPrefix)
		if parseErr != nil || !prefix.IsValid() || !prefix.Addr().Is4() || tx.AdapterLUID == "" {
			finding.Route = "ambiguous"
			return finding
		}
		matches := 0
		for _, adapter := range adapters {
			for _, route := range adapter.Routes {
				if route.Prefix.IsValid() && route.Prefix.Addr().Is4() && route.Prefix.Bits() > prefix.Bits() && prefix.Contains(route.Prefix.Addr()) {
					if !strings.EqualFold(route.InterfaceLUID, tx.AdapterLUID) || route.InterfaceIndex != finding.InterfaceIndex ||
						!route.NextHop.Is4() || route.NextHop != netip.IPv4Unspecified() {
						finding.Route = "ambiguous"
						return finding
					}
					continue
				}
				if route.Prefix != prefix {
					continue
				}
				if !strings.EqualFold(route.InterfaceLUID, tx.AdapterLUID) || route.InterfaceIndex != finding.InterfaceIndex ||
					!route.NextHop.Is4() || route.NextHop != netip.IPv4Unspecified() ||
					(tx.RoutePresent && (route.Metric != tx.RouteMetric || route.Protocol != tx.RouteProtocol || route.Origin != tx.RouteOrigin)) {
					finding.Route = "ambiguous"
					return finding
				}
				if !tx.RoutePresent && (route.Protocol != localNetConnectedRouteProtocol || route.Origin != localNetConnectedRouteOrigin) {
					finding.Route = "ambiguous"
					return finding
				}
				matches++
				finding.RouteDetails = route
			}
		}
		if matches == 1 {
			finding.Route = "present"
		} else if matches > 1 {
			finding.Route = "ambiguous"
		}
	}
	return finding
}

func evaluateNetworkRecovery(store *networkTransactionStore, loadErr error) networkRecoveryGate {
	if loadErr != nil {
		return networkRecoveryGate{state: networkRecoveryCorrupt, message: "protected tunnel journal is unreadable or invalid"}
	}
	if store == nil {
		return networkRecoveryGate{state: networkRecoveryCorrupt, message: "protected tunnel journal store is unavailable"}
	}
	transaction, exists := store.Current()
	if !exists || transaction.Phase == transactionRolledBack {
		return networkRecoveryGate{state: networkRecoveryClean}
	}
	if transaction.Phase == transactionPlanned {
		return networkRecoveryGate{state: networkRecoveryRequired, message: "an unfinished tunnel transaction exists and must be explicitly reconciled before Start"}
	}
	if transaction.Phase == transactionCommitted {
		return networkRecoveryGate{state: networkRecoveryCommitted, message: "the previous tunnel transaction is committed but its live Windows resources have not been revalidated"}
	}
	return networkRecoveryGate{state: networkRecoveryRequired, message: "the previous tunnel transaction requires read-only inspection and recovery before Start"}
}

func (gate networkRecoveryGate) startBlockReason() error {
	if gate.state == networkRecoveryClean {
		return nil
	}
	if gate.state == "" {
		return errors.New("LocalNet tunnel recovery gate has not been evaluated")
	}
	if gate.message == "" {
		return errors.New("LocalNet tunnel recovery gate is not clear")
	}
	return errors.New(gate.message)
}
