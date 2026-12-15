package main

import (
	"errors"
	"net/netip"
)

var errNoOverlayPrefixAvailable = errors.New("no non-overlapping RFC1918 overlay prefix is available")

var overlayPrefixCandidates = []netip.Prefix{
	netip.MustParsePrefix("10.77.0.0/24"),
	netip.MustParsePrefix("10.78.0.0/24"),
	netip.MustParsePrefix("10.79.0.0/24"),
	netip.MustParsePrefix("10.80.0.0/24"),
	netip.MustParsePrefix("10.81.0.0/24"),
	netip.MustParsePrefix("10.82.0.0/24"),
	netip.MustParsePrefix("10.83.0.0/24"),
	netip.MustParsePrefix("10.84.0.0/24"),
	netip.MustParsePrefix("10.85.0.0/24"),
	netip.MustParsePrefix("10.86.0.0/24"),
	netip.MustParsePrefix("10.87.0.0/24"),
	netip.MustParsePrefix("10.88.0.0/24"),
	netip.MustParsePrefix("10.89.0.0/24"),
	netip.MustParsePrefix("10.90.0.0/24"),
	netip.MustParsePrefix("10.91.0.0/24"),
	netip.MustParsePrefix("10.92.0.0/24"),
	netip.MustParsePrefix("10.93.0.0/24"),
	netip.MustParsePrefix("10.94.0.0/24"),
	netip.MustParsePrefix("10.95.0.0/24"),
	netip.MustParsePrefix("10.96.0.0/24"),
	netip.MustParsePrefix("10.97.0.0/24"),
	netip.MustParsePrefix("10.98.0.0/24"),
	netip.MustParsePrefix("10.99.0.0/24"),
	netip.MustParsePrefix("172.30.240.0/24"),
	netip.MustParsePrefix("192.168.250.0/24"),
	netip.MustParsePrefix("192.168.251.0/24"),
}

// chooseOverlayPrefix selects a private /24 that does not overlap any existing
// non-default route. The default route and split-default /1 routes are allowed;
// all other overlaps are rejected to avoid taking addresses from an existing LAN/VPN.
func chooseOverlayPrefix(existingRoutes []netip.Prefix) (netip.Prefix, error) {
	for _, candidate := range overlayPrefixCandidates {
		if !overlayPrefixConflicts(candidate, existingRoutes) {
			return candidate, nil
		}
	}
	return netip.Prefix{}, errNoOverlayPrefixAvailable
}

func overlayPrefixConflicts(candidate netip.Prefix, existingRoutes []netip.Prefix) bool {
	for _, route := range existingRoutes {
		if !route.IsValid() || route.Bits() <= 1 {
			continue
		}
		if candidate.Overlaps(route) {
			return true
		}
	}
	return false
}
