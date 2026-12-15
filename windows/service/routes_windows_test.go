//go:build windows

package main

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/windows"
)

func TestIPv4PrefixFromRouteRow(t *testing.T) {
	row := windows.MibIpForwardRow2{}
	row.DestinationPrefix.Prefix.Family = windows.AF_INET
	row.DestinationPrefix.Prefix.Data[0] = binary.LittleEndian.Uint32([]byte{10, 77, 0, 0})
	row.DestinationPrefix.PrefixLength = 24

	got, ok := ipv4PrefixFromRouteRow(row)
	if !ok {
		t.Fatal("IPv4 route row was rejected")
	}
	if want := netip.MustParsePrefix("10.77.0.0/24"); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestIPv4PrefixFromRouteRowRejectsOtherFamiliesAndInvalidLengths(t *testing.T) {
	row := windows.MibIpForwardRow2{}
	row.DestinationPrefix.Prefix.Family = windows.AF_INET6
	row.DestinationPrefix.PrefixLength = 64
	if _, ok := ipv4PrefixFromRouteRow(row); ok {
		t.Fatal("IPv6 route row was accepted by the IPv4 parser")
	}

	row.DestinationPrefix.Prefix.Family = windows.AF_INET
	row.DestinationPrefix.PrefixLength = 33
	if _, ok := ipv4PrefixFromRouteRow(row); ok {
		t.Fatal("invalid IPv4 prefix length was accepted")
	}
}
