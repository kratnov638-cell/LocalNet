//go:build windows

package main

import (
	"net/netip"
	"strings"
)

// wiredEgressIndex accepts only one unambiguous, active physical Ethernet
// adapter with a usable IPv4 address and its own IPv4 default gateway.
// In particular, a lower-metric default route on a virtual adapter is not
// evidence that it is the Ethernet uplink.
func wiredEgressIndex(adapters []controlAdapterDiagnostic, routes []controlRouteDiagnostic) uint32 {
	var selected uint32
	for _, adapter := range adapters {
		if adapter.Index == 0 || adapter.LUID == "" || adapter.LUID == "0000000000000000" ||
			adapter.Type != "ethernet" || adapter.OperStatus != "up" ||
			!adapter.hardwareInterface || adapter.filterInterface || adapter.endpointInterface {
			continue
		}
		hasAddress := false
		for _, address := range adapter.IPv4 {
			prefix, err := netip.ParsePrefix(address)
			if err == nil && isUsableLocalIPv4(prefix.Addr()) {
				hasAddress = true
				break
			}
		}
		if !hasAddress {
			continue
		}
		for _, route := range routes {
			if route.Prefix != "0.0.0.0/0" || route.InterfaceIndex != adapter.Index ||
				!strings.EqualFold(route.InterfaceLUID, adapter.LUID) {
				continue
			}
			gateway, err := netip.ParseAddr(route.NextHop)
			if err != nil || !isUsableLocalIPv4(gateway) {
				continue
			}
			if selected != 0 && selected != adapter.Index {
				return 0
			}
			selected = adapter.Index
			break
		}
	}
	return selected
}

// The default bind is unchanged if physical Ethernet cannot be identified.
// This function only reads network state and runs at each socket open.
func windowsWiredEgressIndex() uint32 {
	adapters, err := windowsAdapterSnapshot()
	if err != nil {
		return 0
	}
	routes, _, err := windowsRouteDetailsSnapshot()
	if err != nil {
		return 0
	}
	return wiredEgressIndex(adapters, routes)
}
