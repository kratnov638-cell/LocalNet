//go:build windows

package main

import (
	"net/netip"
	"testing"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestNetworkDiagnosticsCollectsReadOnlyWindowsSnapshot(t *testing.T) {
	diagnostics, err := queryWindowsNetworkDiagnostics(nil)
	if err != nil {
		t.Fatalf("read-only Windows network snapshot failed: %v", err)
	}
	if diagnostics.CapturedAtUnix == 0 || len(diagnostics.Adapters) == 0 || len(diagnostics.Routes) == 0 {
		t.Fatalf("incomplete Windows network snapshot: %#v", diagnostics)
	}
	frame, err := encodeNetworkDiagnosticsResponse(44, diagnostics)
	if err != nil {
		t.Fatalf("network diagnostics response did not pass control validation: %v; snapshot=%#v", err, diagnostics)
	}
	if len(frame) < 5 || len(frame) > maxControlFrameSize {
		t.Fatalf("network diagnostics frame size is outside bounds: %d", len(frame))
	}
}

func TestCurrentOverlayDiagnosticsIgnoreOnlyTheMatchingLocalNetInterface(t *testing.T) {
	current := controlNetworkData{
		OverlayPrefix:    "10.77.0.0/24",
		LocalOverlayIPv4: "10.77.0.1",
	}
	routes := []controlRouteDiagnostic{
		{Prefix: "10.77.0.0/24", InterfaceLUID: "0000000000000048"},
		{Prefix: "10.77.0.0/24", InterfaceLUID: "0000000000000002"},
		{Prefix: "192.168.1.0/24", InterfaceLUID: "0000000000000002"},
	}
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("10.77.0.0/24"),
		netip.MustParsePrefix("10.77.0.0/24"),
		netip.MustParsePrefix("192.168.1.0/24"),
	}
	adapters := []controlAdapterDiagnostic{{
		Index: 48, LUID: "0000000000000048", Name: "LocalNet", IPv4: []string{"10.77.0.1/24"},
	}}
	filtered := prefixesExcludingCurrentLocalNetRoutes(routes, prefixes, adapters, current)
	if len(filtered) != 2 || !overlayPrefixConflicts(netip.MustParsePrefix(current.OverlayPrefix), filtered) {
		t.Fatalf("an independent route with the same prefix must remain a conflict: %#v", filtered)
	}

	routes = routes[:1]
	prefixes = prefixes[:1]
	filtered = prefixesExcludingCurrentLocalNetRoutes(routes, prefixes, adapters, current)
	if len(filtered) != 0 || overlayPrefixConflicts(netip.MustParsePrefix(current.OverlayPrefix), filtered) {
		t.Fatalf("the exact active LocalNet route must not conflict with its own prefix: %#v", filtered)
	}
}

func TestNetworkRecoveryObservationCollectsStableAdapterIdentityReadOnly(t *testing.T) {
	observations, err := windowsNetworkRecoveryObservations()
	if err != nil {
		t.Fatalf("read-only adapter recovery observation failed: %v", err)
	}
	if len(observations) == 0 {
		t.Fatal("read-only adapter recovery observation was empty")
	}
	validGUIDs := 0
	for _, adapter := range observations {
		if !validHex(adapter.LUID, 16) || adapter.InterfaceIndex == 0 {
			t.Fatalf("adapter identity is incomplete: %#v", adapter)
		}
		if adapter.GUID != "" {
			if !validHex(adapter.GUID, 32) {
				t.Fatalf("adapter GUID is not canonical: %#v", adapter)
			}
			validGUIDs++
		}
		for _, address := range adapter.IPv4 {
			if !address.IsValid() || !address.Addr().Is4() {
				t.Fatalf("recovery observation contains a non-IPv4 address: %#v", address)
			}
		}
	}
	if validGUIDs == 0 {
		t.Fatal("no Windows adapter GUIDs were available for recovery identity checks")
	}
}

func TestRouteDiagnosticFromWindowsRow(t *testing.T) {
	row := windows.MibIpForwardRow2{InterfaceIndex: 12, Metric: 17}
	row.DestinationPrefix.Prefix.Family = windows.AF_INET
	row.DestinationPrefix.Prefix.Data[0] = 0x00004d0a // 10.77.0.0 in little-endian memory order
	row.DestinationPrefix.PrefixLength = 24
	row.NextHop.Family = windows.AF_INET
	nextHop := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop))
	nextHop.Addr = [4]byte{192, 168, 1, 1}

	prefix, ok := ipv4PrefixFromRouteRow(row)
	if !ok || prefix != netip.MustParsePrefix("10.77.0.0/24") {
		t.Fatalf("unexpected route prefix: %s, %v", prefix, ok)
	}
	if nextHop.Family != windows.AF_INET || netip.AddrFrom4(nextHop.Addr).String() != "192.168.1.1" {
		t.Fatal("route next-hop fixture was not preserved")
	}
}

func TestDiagnosticInterfaceLabelsAreBounded(t *testing.T) {
	if interfaceTypeLabel(windows.IF_TYPE_IEEE80211) != "wifi" || interfaceTypeLabel(windows.IF_TYPE_TUNNEL) != "tunnel" {
		t.Fatal("interface type labels are incorrect")
	}
	if interfaceStatusLabel(windows.IfOperStatusUp) != "up" || interfaceStatusLabel(windows.IfOperStatusDown) != "down" {
		t.Fatal("interface operational status labels are incorrect")
	}
}

func TestCanonicalAdapterGUID(t *testing.T) {
	for _, value := range []string{
		"{01234567-89ab-cdef-0123-456789abcdef}",
		`\\DEVICE\\TCPIP_{01234567-89ab-cdef-0123-456789abcdef}`,
	} {
		if got := canonicalAdapterGUID(value); got != "0123456789abcdef0123456789abcdef" {
			t.Fatalf("canonicalAdapterGUID(%q) = %q", value, got)
		}
	}
	if got := canonicalAdapterGUID("not-a-guid"); got != "" {
		t.Fatalf("invalid adapter name produced GUID %q", got)
	}
}

func TestDiagnosticTextTruncationPreservesUTF8AndMTUBounds(t *testing.T) {
	text := truncateDiagnosticText("Беспроводная сеть", len("Беспроводная"))
	if !utf8.ValidString(text) {
		t.Fatal("diagnostic text truncation produced invalid UTF-8")
	}
	if diagnosticMTU(^uint32(0)) != 0 || diagnosticMTU(1500) != 1500 {
		t.Fatal("diagnostic MTU normalization is incorrect")
	}
}

func TestParseInterfaceCapabilitiesUsesMibIfRow2FlagBits(t *testing.T) {
	for _, test := range []struct {
		name string
		flag uint8
		want interfaceCapabilities
	}{
		{name: "hardware", flag: 0x01, want: interfaceCapabilities{Hardware: true}},
		{name: "filter", flag: 0x02, want: interfaceCapabilities{Filter: true}},
		{name: "connector", flag: 0x04, want: interfaceCapabilities{Connector: true}},
		{name: "endpoint", flag: 0x80, want: interfaceCapabilities{Endpoint: true}},
		{name: "combined", flag: 0x85, want: interfaceCapabilities{Hardware: true, Connector: true, Endpoint: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := parseInterfaceCapabilities(test.flag); got != test.want {
				t.Fatalf("capabilities = %#v, want %#v", got, test.want)
			}
		})
	}
}
