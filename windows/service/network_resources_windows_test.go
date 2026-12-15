//go:build windows

package main

import (
	"errors"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type fakeWindowsIPHelper struct {
	addresses  []windows.MibUnicastIpAddressRow
	routes     []windows.MibIpForwardRow2
	state      uint32
	states     []uint32
	stateCalls int
	stateErr   error
	createErr  error
	deleteErr  error
}

func (fake *fakeWindowsIPHelper) InitializeAddress(row *windows.MibUnicastIpAddressRow) error {
	*row = windows.MibUnicastIpAddressRow{ValidLifetime: ^uint32(0), PreferredLifetime: ^uint32(0), OnLinkPrefixLength: 255}
	return nil
}

func (fake *fakeWindowsIPHelper) UnicastRows() ([]windows.MibUnicastIpAddressRow, error) {
	return append([]windows.MibUnicastIpAddressRow(nil), fake.addresses...), nil
}

func (fake *fakeWindowsIPHelper) RouteRows() ([]windows.MibIpForwardRow2, error) {
	return append([]windows.MibIpForwardRow2(nil), fake.routes...), nil
}

func (fake *fakeWindowsIPHelper) AddressState(_ *windows.MibUnicastIpAddressRow) (uint32, error) {
	if fake.stateErr != nil {
		return 0, fake.stateErr
	}
	if len(fake.states) > 0 {
		index := fake.stateCalls
		if index >= len(fake.states) {
			index = len(fake.states) - 1
		}
		fake.stateCalls++
		return fake.states[index], nil
	}
	return fake.state, nil
}

func (fake *fakeWindowsIPHelper) CreateAddress(row *windows.MibUnicastIpAddressRow) error {
	if fake.createErr != nil {
		return fake.createErr
	}
	fake.addresses = append(fake.addresses, *row)
	return nil
}

func (fake *fakeWindowsIPHelper) DeleteAddress(row *windows.MibUnicastIpAddressRow) error {
	if fake.deleteErr != nil {
		return fake.deleteErr
	}
	for i, existing := range fake.addresses {
		if existing.InterfaceLuid == row.InterfaceLuid && existing.Address.Family == row.Address.Family &&
			(*windows.RawSockaddrInet4)(unsafe.Pointer(&existing.Address)).Addr == (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.Address)).Addr {
			fake.addresses = append(fake.addresses[:i], fake.addresses[i+1:]...)
			return nil
		}
	}
	return windows.ERROR_NOT_FOUND
}

func fakeAddressRow(t *testing.T, luid uint64, index uint32, address string, bits int) windows.MibUnicastIpAddressRow {
	t.Helper()
	row, err := newIPv4UnicastRow(&fakeWindowsIPHelper{}, luid, index, netip.MustParseAddr(address), netip.PrefixFrom(netip.MustParseAddr(address), bits).Masked())
	if err != nil {
		t.Fatal(err)
	}
	return row
}

func fakeRouteRow(t *testing.T, luid uint64, index uint32, prefix string) windows.MibIpForwardRow2 {
	t.Helper()
	parsed := netip.MustParsePrefix(prefix)
	row := windows.MibIpForwardRow2{InterfaceLuid: luid, InterfaceIndex: index, Metric: 17, Protocol: windows.MIB_IPPROTO_LOCAL, Origin: windows.NlroManual}
	row.DestinationPrefix.Prefix.Family = windows.AF_INET
	(*windows.RawSockaddrInet4)(unsafe.Pointer(&row.DestinationPrefix.Prefix)).Addr = parsed.Addr().As4()
	row.DestinationPrefix.PrefixLength = uint8(parsed.Bits())
	row.NextHop.Family = windows.AF_INET
	return row
}

func TestIPv4UnicastRowUsesExactLUIDAddressAndPrefix(t *testing.T) {
	row := fakeAddressRow(t, 0x1234, 17, "10.77.0.1", 24)
	address := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.Address))
	if address.Family != windows.AF_INET || address.Addr != [4]byte{10, 77, 0, 1} || row.InterfaceLuid != 0x1234 || row.InterfaceIndex != 17 || row.OnLinkPrefixLength != 24 || row.PrefixOrigin != windows.IpPrefixOriginManual || row.SuffixOrigin != windows.IpSuffixOriginManual {
		t.Fatalf("IPv4 unicast row has incorrect exact identity: %#v", row)
	}
}

func TestWindowsConnectedRouteObservationCapturesExactTuple(t *testing.T) {
	row := fakeRouteRow(t, 0x1234, 17, "10.77.0.0/24")
	prefix, ok := ipv4PrefixFromRouteRow(row)
	nextHop := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop))
	if !ok || prefix != netip.MustParsePrefix("10.77.0.0/24") || row.InterfaceLuid != 0x1234 || row.InterfaceIndex != 17 || nextHop.Family != windows.AF_INET || nextHop.Addr != [4]byte{} {
		t.Fatalf("connected route row has incorrect exact identity: %#v", row)
	}
}

func TestWindowsNetworkResourcesAddressLifecycleAndConflictDetection(t *testing.T) {
	fake := &fakeWindowsIPHelper{state: windows.IpDadStatePreferred}
	resources := &windowsNetworkResources{api: fake}
	address := netip.MustParseAddr("10.77.0.1")
	prefix := netip.MustParsePrefix("10.77.0.0/24")
	if state, err := resources.ObserveAddress(0x1234, 17, address, prefix); err != nil || state != networkResourceAbsent {
		t.Fatalf("initial address state = %v, %v", state, err)
	}
	if err := resources.AddAddress(0x1234, 17, address, prefix); err != nil {
		t.Fatal(err)
	}
	if state, err := resources.ObserveAddress(0x1234, 17, address, prefix); err != nil || state != networkResourcePresent {
		t.Fatalf("created address state = %v, %v", state, err)
	}
	if err := resources.RemoveAddress(0x1234, 17, address, prefix); err != nil {
		t.Fatal(err)
	}
	if state, err := resources.ObserveAddress(0x1234, 17, address, prefix); err != nil || state != networkResourceAbsent {
		t.Fatalf("removed address state = %v, %v", state, err)
	}
	fake.addresses = []windows.MibUnicastIpAddressRow{fakeAddressRow(t, 0x9999, 19, address.String(), 24)}
	if state, err := resources.ObserveAddress(0x1234, 17, address, prefix); state != networkResourceAmbiguous || !errors.Is(err, errNetworkResourceOwnershipAmbiguous) {
		t.Fatalf("address on another interface was not ambiguous: %v, %v", state, err)
	}
}

func TestWindowsNetworkResourcesReportsCreatedAddressWhenDADFails(t *testing.T) {
	fake := &fakeWindowsIPHelper{state: windows.IpDadStateDuplicate}
	resources := &windowsNetworkResources{api: fake}
	err := resources.AddAddress(0x1234, 17, netip.MustParseAddr("10.77.0.1"), netip.MustParsePrefix("10.77.0.0/24"))
	var mutationErr *networkResourceMutationError
	if !errors.As(err, &mutationErr) || !mutationErr.Created {
		t.Fatalf("DAD failure did not preserve the successful-create ownership evidence: %v", err)
	}
	if len(fake.addresses) != 1 {
		t.Fatal("fake CreateUnicastIpAddressEntry did not create the address before DAD failure")
	}
}

func TestWindowsNetworkResourcesObservesConnectedRouteAndDetectsConflicts(t *testing.T) {
	fake := &fakeWindowsIPHelper{}
	resources := &windowsNetworkResources{api: fake}
	prefix := netip.MustParsePrefix("10.77.0.0/24")
	if state, _, err := resources.ObserveRoute(0x1234, 17, prefix); err != nil || state != networkResourceAbsent {
		t.Fatalf("initial connected route state = %v, %v", state, err)
	}
	fake.routes = []windows.MibIpForwardRow2{fakeRouteRow(t, 0x1234, 17, prefix.String())}
	state, observed, err := resources.ObserveRoute(0x1234, 17, prefix)
	if err != nil || state != networkResourcePresent || observed.Metric != 17 || observed.Protocol != windows.MIB_IPPROTO_LOCAL || observed.Origin != windows.NlroManual {
		t.Fatalf("connected route tuple was not observed: state=%v route=%#v err=%v", state, observed, err)
	}
	fake.routes = []windows.MibIpForwardRow2{fakeRouteRow(t, 0x9999, 19, prefix.String())}
	if state, _, err := resources.ObserveRoute(0x1234, 17, prefix); state != networkResourceAmbiguous || !errors.Is(err, errNetworkResourceOwnershipAmbiguous) {
		t.Fatalf("route on another interface was not ambiguous: %v, %v", state, err)
	}
	fake.routes = []windows.MibIpForwardRow2{fakeRouteRow(t, 0x9999, 19, "10.77.0.128/25")}
	if state, _, err := resources.ObserveRoute(0x1234, 17, prefix); state != networkResourceAmbiguous || !errors.Is(err, errNetworkResourceOwnershipAmbiguous) {
		t.Fatalf("more-specific route inside overlay prefix on another interface was not ambiguous: %v, %v", state, err)
	}
	fake.routes = []windows.MibIpForwardRow2{fakeRouteRow(t, 0x1234, 17, "10.77.0.128/25")}
	if state, _, err := resources.ObserveRoute(0x1234, 17, prefix); err != nil || state != networkResourceAbsent {
		t.Fatalf("same-interface on-link more-specific route was incorrectly treated as the connected route: %v, %v", state, err)
	}
	conflictingNextHop := fakeRouteRow(t, 0x1234, 17, "10.77.0.128/25")
	(*windows.RawSockaddrInet4)(unsafe.Pointer(&conflictingNextHop.NextHop)).Addr = [4]byte{10, 77, 0, 254}
	fake.routes = []windows.MibIpForwardRow2{conflictingNextHop}
	if state, _, err := resources.ObserveRoute(0x1234, 17, prefix); state != networkResourceAmbiguous || !errors.Is(err, errNetworkResourceOwnershipAmbiguous) {
		t.Fatalf("more-specific route with a next hop inside overlay prefix was not ambiguous: %v, %v", state, err)
	}
}

func TestWindowsNetworkResourcesNeverTreatPreexistingAddressOrRouteAsOwned(t *testing.T) {
	fake := &fakeWindowsIPHelper{state: windows.IpDadStatePreferred}
	resources := &windowsNetworkResources{api: fake}
	address := netip.MustParseAddr("10.77.0.1")
	prefix := netip.MustParsePrefix("10.77.0.0/24")
	fake.addresses = []windows.MibUnicastIpAddressRow{fakeAddressRow(t, 0x1234, 17, address.String(), 24)}
	if err := resources.AddAddress(0x1234, 17, address, prefix); !errors.Is(err, errNetworkResourceOwnershipAmbiguous) {
		t.Fatalf("pre-existing address was accepted as a LocalNet-created resource: %v", err)
	}
	fake.routes = []windows.MibIpForwardRow2{fakeRouteRow(t, 0x1234, 17, prefix.String())}
	if state, _, err := resources.ObserveRoute(0x1234, 17, prefix); err != nil || state != networkResourcePresent {
		t.Fatalf("pre-existing connected route was not retained as an observation: %v, %v", state, err)
	}
	if len(fake.addresses) != 1 || len(fake.routes) != 1 {
		t.Fatal("pre-existing resources were mutated")
	}
}

func TestWindowsNetworkResourcesVerifiesDADForPreexistingAddress(t *testing.T) {
	address := netip.MustParseAddr("10.77.0.1")
	prefix := netip.MustParsePrefix("10.77.0.0/24")
	fake := &fakeWindowsIPHelper{state: windows.IpDadStatePreferred, addresses: []windows.MibUnicastIpAddressRow{fakeAddressRow(t, 0x1234, 17, address.String(), 24)}}
	resources := &windowsNetworkResources{api: fake}
	if err := resources.VerifyAddressReady(0x1234, 17, address, prefix); err != nil {
		t.Fatalf("preferred pre-existing address was rejected: %v", err)
	}
	fake.state = windows.IpDadStateDuplicate
	if err := resources.VerifyAddressReady(0x1234, 17, address, prefix); err == nil {
		t.Fatal("duplicate pre-existing address passed DAD verification")
	}
}

func TestWindowsNetworkResourcesWaitForAddressPreferredHandlesEveryDADState(t *testing.T) {
	row := fakeAddressRow(t, 0x1234, 17, "10.77.0.1", 24)
	for _, test := range []struct {
		name    string
		fake    *fakeWindowsIPHelper
		timeout time.Duration
		wantErr bool
	}{
		{name: "preferred", fake: &fakeWindowsIPHelper{state: windows.IpDadStatePreferred}},
		{name: "duplicate", fake: &fakeWindowsIPHelper{state: windows.IpDadStateDuplicate}, wantErr: true},
		{name: "invalid", fake: &fakeWindowsIPHelper{state: windows.IpDadStateInvalid}, wantErr: true},
		{name: "deprecated", fake: &fakeWindowsIPHelper{state: windows.IpDadStateDeprecated}, wantErr: true},
		{name: "unknown", fake: &fakeWindowsIPHelper{state: 99}, wantErr: true},
		{name: "query error", fake: &fakeWindowsIPHelper{stateErr: errors.New("GetUnicastIpAddressEntry failed")}, wantErr: true},
		{name: "tentative timeout", fake: &fakeWindowsIPHelper{state: windows.IpDadStateTentative}, timeout: time.Millisecond, wantErr: true},
		{name: "tentative then preferred", fake: &fakeWindowsIPHelper{states: []uint32{windows.IpDadStateTentative, windows.IpDadStatePreferred}}, timeout: time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			resources := &windowsNetworkResources{api: test.fake}
			timeout := test.timeout
			if timeout == 0 {
				timeout = time.Second
			}
			err := resources.waitForAddressPreferred(&row, timeout)
			if (err != nil) != test.wantErr {
				t.Fatalf("waitForAddressPreferred() error = %v, wantErr=%t", err, test.wantErr)
			}
		})
	}
}
