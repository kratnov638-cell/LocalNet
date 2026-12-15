//go:build windows

package main

import (
	"fmt"
	"net/netip"
	"sort"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ipv4RouteSnapshot reads the current IPv4 route table without changing it.
// The caller must treat the result as a short-lived preflight snapshot.
func ipv4RouteSnapshot() ([]netip.Prefix, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(uint16(windows.AF_INET), &table); err != nil {
		return nil, fmt.Errorf("GetIpForwardTable2(AF_INET): %w", err)
	}
	if table == nil {
		return nil, fmt.Errorf("GetIpForwardTable2 returned a nil route table")
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	seen := make(map[netip.Prefix]struct{}, table.NumEntries)
	routes := make([]netip.Prefix, 0, table.NumEntries)
	for _, row := range table.Rows() {
		prefix, ok := ipv4PrefixFromRouteRow(row)
		if !ok {
			continue
		}
		if _, exists := seen[prefix]; exists {
			continue
		}
		seen[prefix] = struct{}{}
		routes = append(routes, prefix)
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Bits() != routes[j].Bits() {
			return routes[i].Bits() < routes[j].Bits()
		}
		return routes[i].Addr().Less(routes[j].Addr())
	})
	return routes, nil
}

func ipv4PrefixFromRouteRow(row windows.MibIpForwardRow2) (netip.Prefix, bool) {
	if row.DestinationPrefix.Prefix.Family != windows.AF_INET || row.DestinationPrefix.PrefixLength > 32 {
		return netip.Prefix{}, false
	}
	address := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.DestinationPrefix.Prefix))
	if address.Family != windows.AF_INET {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(netip.AddrFrom4(address.Addr), int(row.DestinationPrefix.PrefixLength)).Masked(), true
}
