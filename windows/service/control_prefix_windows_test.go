//go:build windows

package main

import (
	"net/netip"
	"testing"
)

func TestIsRFC1918PrefixRequiresNetworkAndBroadcastWithinRFC1918(t *testing.T) {
	for _, value := range []string{
		"172.16.0.0/8",   // broadcast crosses beyond 172.16/12
		"192.168.0.0/15", // broadcast crosses beyond 192.168/16
		"172.16.1.0/12",  // non-canonical network address
		"2001:db8::/32",
	} {
		if isRFC1918Prefix(netip.MustParsePrefix(value)) {
			t.Errorf("accepted non-RFC1918 or non-canonical prefix %s", value)
		}
	}
	for _, value := range []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"172.16.0.0/13",
		"172.31.0.0/16",
		"192.168.0.0/16",
	} {
		if !isRFC1918Prefix(netip.MustParsePrefix(value)) {
			t.Errorf("rejected valid RFC1918 prefix %s", value)
		}
	}
}
