//go:build windows

package main

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestCollectLocalIPv4CandidatesFiltersAndOrdersInterfaces(t *testing.T) {
	interfaces := []localIPv4Interface{
		{Index: 9, Name: "LocalNet", Type: "tunnel", OperStatus: "up", Addresses: []netip.Addr{netip.MustParseAddr("10.77.0.1")}},
		{Index: 8, Name: "down", Type: "ethernet", OperStatus: "down", Addresses: []netip.Addr{netip.MustParseAddr("192.168.8.1")}},
		{Index: 7, Name: "loopback", Type: "loopback", OperStatus: "up", Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		{Index: 4, Name: "wifi", Type: "wifi", OperStatus: "up", Hardware: true, Addresses: []netip.Addr{
			netip.MustParseAddr("192.168.1.20"),
			netip.MustParseAddr("169.254.1.2"),
			netip.MustParseAddr("224.0.0.1"),
			netip.MustParseAddr("192.168.1.20"),
		}},
		{Index: 2, Name: "ethernet", Type: "ethernet", OperStatus: "up", Hardware: true, Addresses: []netip.Addr{
			netip.MustParseAddr("10.0.0.4"),
			netip.MustParseAddr("2001:db8::1"),
		}},
	}
	want := []pairingInvitationCandidate{
		{Kind: pairingCandidateLocalIPv4, Endpoint: netip.MustParseAddrPort("10.0.0.4:51820")},
		{Kind: pairingCandidateLocalIPv4, Endpoint: netip.MustParseAddrPort("192.168.1.20:51820")},
	}
	if got := collectLocalIPv4Candidates(interfaces, 51820); !reflect.DeepEqual(got, want) {
		t.Fatalf("candidates = %#v, want %#v", got, want)
	}
}

func TestCollectLocalIPv4CandidatesRequiresNonzeroPortAndCapsCount(t *testing.T) {
	if got := collectLocalIPv4Candidates([]localIPv4Interface{{Index: 1, Name: "wifi", Type: "wifi", OperStatus: "up", Hardware: true, Addresses: []netip.Addr{netip.MustParseAddr("192.168.1.2")}}}, 0); len(got) != 0 {
		t.Fatalf("zero-port candidates = %#v, want none", got)
	}
	addresses := make([]netip.Addr, 12)
	for index := range addresses {
		addresses[index] = netip.AddrFrom4([4]byte{10, 0, 0, byte(index + 1)})
	}
	got := collectLocalIPv4Candidates([]localIPv4Interface{{Index: 1, Name: "wifi", Type: "wifi", OperStatus: "up", Hardware: true, Addresses: addresses}}, 51820)
	if len(got) != maxPairingCandidates {
		t.Fatalf("candidate count = %d, want cap %d", len(got), maxPairingCandidates)
	}
}

func TestCollectLocalIPv4CandidatesExcludesVirtualInterfacesBeforeApplyingCap(t *testing.T) {
	first := make([]netip.Addr, 10)
	for index := range first {
		first[index] = netip.AddrFrom4([4]byte{10, 0, 0, byte(index + 1)})
	}
	interfaces := []localIPv4Interface{
		{Index: 1, Name: "virtual", Type: "ethernet", OperStatus: "up", Hardware: false, Addresses: first},
		{Index: 2, Name: "wifi", Type: "wifi", OperStatus: "up", Hardware: true, Addresses: []netip.Addr{netip.MustParseAddr("192.168.1.9")}},
		{Index: 3, Name: "ppp", Type: "ppp", OperStatus: "up", Hardware: true, Addresses: []netip.Addr{netip.MustParseAddr("100.64.0.2")}},
	}
	got := collectLocalIPv4Candidates(interfaces, 51820)
	if len(got) != 1 || got[0].Endpoint.Addr() != netip.MustParseAddr("192.168.1.9") {
		t.Fatalf("candidate priority/starvation result = %#v", got)
	}
}

func TestCollectLocalIPv4CandidatesSkipsFilterAndEndpointInterfaces(t *testing.T) {
	interfaces := []localIPv4Interface{
		{Index: 1, Name: "filter", Type: "ethernet", OperStatus: "up", Hardware: true, Filter: true, Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.1")}},
		{Index: 2, Name: "endpoint", Type: "ethernet", OperStatus: "up", Hardware: true, Endpoint: true, Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.2")}},
		{Index: 3, Name: "physical", Type: "ethernet", OperStatus: "up", Hardware: true, Connector: true, Addresses: []netip.Addr{netip.MustParseAddr("192.168.1.3")}},
	}
	got := collectLocalIPv4Candidates(interfaces, 51820)
	if len(got) != 1 || got[0].Endpoint.Addr() != netip.MustParseAddr("192.168.1.3") {
		t.Fatalf("filtered interface candidates = %#v", got)
	}
}

func TestCollectLocalIPv4CandidatesUsesAdapterEligibilityMetadata(t *testing.T) {
	// These fixtures model the relevant MIB_IF_ROW2 fields returned by Windows.
	// In particular, USB tethering commonly appears as a hardware Ethernet
	// interface without a physical connector; it must not be mistaken for a
	// software/virtual adapter merely because Connector is false.
	tests := []struct {
		name     string
		metadata localIPv4Interface
		want     bool
	}{
		{
			name: "physical ethernet",
			metadata: localIPv4Interface{Index: 1, Name: "Ethernet", Type: "ethernet", OperStatus: "up", Hardware: true, Connector: true,
				Addresses: []netip.Addr{netip.MustParseAddr("192.168.10.2")}},
			want: true,
		},
		{
			name: "physical wifi",
			metadata: localIPv4Interface{Index: 2, Name: "Wi-Fi", Type: "wifi", OperStatus: "up", Hardware: true,
				Addresses: []netip.Addr{netip.MustParseAddr("192.168.20.2")}},
			want: true,
		},
		{
			name: "USB tethering without connector",
			metadata: localIPv4Interface{Index: 3, Name: "Remote NDIS", Type: "ethernet", OperStatus: "up", Hardware: true,
				Addresses: []netip.Addr{netip.MustParseAddr("192.168.42.2")}},
			want: true,
		},
		{
			name: "broadcast Ethernet access type",
			metadata: localIPv4Interface{Index: 12, Name: "Ethernet broadcast", Type: "ethernet", OperStatus: "up", Hardware: true, AccessType: 2,
				Addresses: []netip.Addr{netip.MustParseAddr("192.168.12.2")}},
			want: true,
		},
		{
			name: "virtual adapter",
			metadata: localIPv4Interface{Index: 4, Name: "Virtual Ethernet", Type: "ethernet", OperStatus: "up", Hardware: false,
				Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.4")}},
		},
		{
			name: "administratively or operationally down",
			metadata: localIPv4Interface{Index: 5, Name: "Ethernet 2", Type: "ethernet", OperStatus: "down", Hardware: true,
				Addresses: []netip.Addr{netip.MustParseAddr("192.168.30.2")}},
		},
		{
			name: "loopback",
			metadata: localIPv4Interface{Index: 6, Name: "Loopback", Type: "loopback", OperStatus: "up", Hardware: true,
				Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.6")}},
		},
		{
			name: "tunnel",
			metadata: localIPv4Interface{Index: 7, Name: "Tunnel", Type: "tunnel", OperStatus: "up", Hardware: true,
				Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.7")}},
		},
		{
			name: "PPP point-to-point type",
			metadata: localIPv4Interface{Index: 8, Name: "PPP", Type: "ppp", OperStatus: "up", Hardware: true,
				Addresses: []netip.Addr{netip.MustParseAddr("100.64.0.8")}},
		},
		{
			name: "point-to-point access type",
			metadata: localIPv4Interface{Index: 9, Name: "Serial", Type: "ethernet", OperStatus: "up", Hardware: true, AccessType: netIfAccessPointToPoint,
				Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.9")}},
		},
		{
			name: "filter interface",
			metadata: localIPv4Interface{Index: 10, Name: "Filter", Type: "ethernet", OperStatus: "up", Hardware: true, Filter: true,
				Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.10")}},
		},
		{
			name: "endpoint interface",
			metadata: localIPv4Interface{Index: 11, Name: "Endpoint", Type: "ethernet", OperStatus: "up", Hardware: true, Endpoint: true,
				Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.11")}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := collectLocalIPv4Candidates([]localIPv4Interface{test.metadata}, 51820)
			if (len(got) == 1) != test.want {
				t.Fatalf("candidate result = %#v, want eligible=%t", got, test.want)
			}
		})
	}
}

func TestIsUsableLocalIPv4RejectsSpecialRanges(t *testing.T) {
	for _, value := range []string{
		"0.0.0.1", "127.0.0.1", "169.254.1.1", "192.0.0.8", "192.0.2.1",
		"192.31.196.1", "192.52.193.1", "192.88.99.1", "192.175.48.1",
		"198.18.0.1", "198.51.100.1", "203.0.113.1",
		"224.0.0.1", "240.0.0.1", "255.255.255.255", "2001:db8::1",
	} {
		if isUsableLocalIPv4(netip.MustParseAddr(value)) {
			t.Errorf("accepted non-routable local candidate %s", value)
		}
	}
	for _, value := range []string{"10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "100.127.255.254", "8.8.8.8"} {
		if !isUsableLocalIPv4(netip.MustParseAddr(value)) {
			t.Errorf("rejected usable local candidate %s", value)
		}
	}
}

func TestIsUsableCandidateRejectsSpecialUseRangesButKeepsCarrierNAT(t *testing.T) {
	for _, value := range []string{
		"0.1.2.3", "192.0.0.1", "192.0.2.1", "192.31.196.1", "192.52.193.1",
		"192.88.99.1", "192.175.48.1",
		"198.18.0.1", "198.19.255.254", "198.51.100.1", "203.0.113.1", "240.0.0.1",
	} {
		if isUsableCandidate(netip.MustParseAddr(value)) {
			t.Errorf("accepted reserved/documentation endpoint %s", value)
		}
	}
	for _, value := range []string{"100.64.0.1", "100.127.255.254", "10.0.0.1", "192.168.1.1", "8.8.8.8"} {
		if !isUsableCandidate(netip.MustParseAddr(value)) {
			t.Errorf("rejected a usable private, carrier-NAT or global endpoint %s", value)
		}
	}
}
