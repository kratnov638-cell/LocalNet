//go:build windows

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type networkResourcePresence uint8

const (
	networkResourceAbsent networkResourcePresence = iota
	networkResourcePresent
	networkResourceAmbiguous
)

var errNetworkResourceOwnershipAmbiguous = errors.New("LocalNet network resource ownership is ambiguous")

type networkResourceMutationError struct {
	Created bool
	Cause   error
}

func (err *networkResourceMutationError) Error() string {
	return err.Cause.Error()
}

func (err *networkResourceMutationError) Unwrap() error {
	return err.Cause
}

type windowsIPHelperAPI interface {
	InitializeAddress(*windows.MibUnicastIpAddressRow) error
	UnicastRows() ([]windows.MibUnicastIpAddressRow, error)
	RouteRows() ([]windows.MibIpForwardRow2, error)
	AddressState(*windows.MibUnicastIpAddressRow) (uint32, error)
	CreateAddress(*windows.MibUnicastIpAddressRow) error
	DeleteAddress(*windows.MibUnicastIpAddressRow) error
}

type windowsNetworkResources struct {
	api windowsIPHelperAPI
}

func newWindowsNetworkResources() *windowsNetworkResources {
	return &windowsNetworkResources{api: nativeWindowsIPHelper{}}
}

func (resources *windowsNetworkResources) ObserveAddress(luid uint64, index uint32, address netip.Addr, prefix netip.Prefix) (networkResourcePresence, error) {
	if resources == nil || resources.api == nil {
		return networkResourceAmbiguous, errors.New("Windows IP Helper backend is unavailable")
	}
	if luid == 0 || index == 0 || !address.Is4() || !prefix.IsValid() || !prefix.Addr().Is4() || prefix != prefix.Masked() || !prefix.Contains(address) {
		return networkResourceAmbiguous, errors.New("invalid exact IPv4 address resource identity")
	}
	rows, err := resources.api.UnicastRows()
	if err != nil {
		return networkResourceAmbiguous, err
	}
	matches := 0
	for _, row := range rows {
		if row.Address.Family != windows.AF_INET {
			continue
		}
		sockaddr := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.Address))
		observedAddress := netip.AddrFrom4(sockaddr.Addr)
		if observedAddress != address {
			continue
		}
		if row.InterfaceLuid != luid || row.InterfaceIndex != index || int(row.OnLinkPrefixLength) != prefix.Bits() {
			return networkResourceAmbiguous, errNetworkResourceOwnershipAmbiguous
		}
		matches++
	}
	if matches == 0 {
		return networkResourceAbsent, nil
	}
	if matches == 1 {
		return networkResourcePresent, nil
	}
	return networkResourceAmbiguous, errNetworkResourceOwnershipAmbiguous
}

func (resources *windowsNetworkResources) AddAddress(luid uint64, index uint32, address netip.Addr, prefix netip.Prefix) error {
	presence, err := resources.ObserveAddress(luid, index, address, prefix)
	if err != nil {
		return err
	}
	if presence == networkResourcePresent {
		return errNetworkResourceOwnershipAmbiguous
	}
	if presence != networkResourceAbsent {
		return errNetworkResourceOwnershipAmbiguous
	}
	row, err := newIPv4UnicastRow(resources.api, luid, index, address, prefix)
	if err != nil {
		return err
	}
	if err := resources.api.CreateAddress(&row); err != nil {
		return fmt.Errorf("CreateUnicastIpAddressEntry: %w", err)
	}
	if err := resources.waitForAddressPreferred(&row, 5*time.Second); err != nil {
		presence, observeErr := resources.ObserveAddress(luid, index, address, prefix)
		if observeErr == nil && presence == networkResourcePresent {
			return &networkResourceMutationError{Created: true, Cause: err}
		}
		return errors.Join(err, observeErr)
	}
	presence, err = resources.ObserveAddress(luid, index, address, prefix)
	if err != nil || presence != networkResourcePresent {
		if err != nil {
			return fmt.Errorf("verify created IPv4 address: %w", err)
		}
		return errors.New("created IPv4 address did not appear in the exact interface snapshot")
	}
	return nil
}

func (resources *windowsNetworkResources) VerifyAddressReady(luid uint64, index uint32, address netip.Addr, prefix netip.Prefix) error {
	presence, err := resources.ObserveAddress(luid, index, address, prefix)
	if err != nil {
		return err
	}
	if presence != networkResourcePresent {
		return errors.New("pre-existing IPv4 address is not present on the exact LocalNet interface")
	}
	row, err := newIPv4UnicastRow(resources.api, luid, index, address, prefix)
	if err != nil {
		return err
	}
	return resources.waitForAddressPreferred(&row, 5*time.Second)
}

func (resources *windowsNetworkResources) RemoveAddress(luid uint64, index uint32, address netip.Addr, prefix netip.Prefix) error {
	presence, err := resources.ObserveAddress(luid, index, address, prefix)
	if err != nil {
		return err
	}
	if presence == networkResourceAbsent {
		return nil
	}
	if presence != networkResourcePresent {
		return errNetworkResourceOwnershipAmbiguous
	}
	row, err := newIPv4UnicastRow(resources.api, luid, index, address, prefix)
	if err != nil {
		return err
	}
	if err := resources.api.DeleteAddress(&row); err != nil {
		return fmt.Errorf("DeleteUnicastIpAddressEntry: %w", err)
	}
	presence, err = resources.ObserveAddress(luid, index, address, prefix)
	if err != nil {
		return fmt.Errorf("verify removed IPv4 address: %w", err)
	}
	if presence != networkResourceAbsent {
		return errors.New("IPv4 address remains or became ambiguous after deletion")
	}
	return nil
}

func (resources *windowsNetworkResources) ObserveRoute(luid uint64, index uint32, prefix netip.Prefix) (networkResourcePresence, networkRouteObservation, error) {
	var observed networkRouteObservation
	if resources == nil || resources.api == nil {
		return networkResourceAmbiguous, observed, errors.New("Windows IP Helper backend is unavailable")
	}
	if luid == 0 || index == 0 || !prefix.IsValid() || !prefix.Addr().Is4() || prefix != prefix.Masked() {
		return networkResourceAmbiguous, observed, errors.New("invalid exact IPv4 route resource identity")
	}
	rows, err := resources.api.RouteRows()
	if err != nil {
		return networkResourceAmbiguous, observed, err
	}
	matches := 0
	for _, row := range rows {
		observedPrefix, ok := ipv4PrefixFromRouteRow(row)
		if !ok {
			continue
		}
		if observedPrefix.Bits() > prefix.Bits() && prefix.Contains(observedPrefix.Addr()) {
			if row.NextHop.Family != windows.AF_INET {
				return networkResourceAmbiguous, observed, errNetworkResourceOwnershipAmbiguous
			}
			nextHop := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop))
			if row.InterfaceLuid != luid || row.InterfaceIndex != index || nextHop.Addr != [4]byte{} {
				return networkResourceAmbiguous, observed, errNetworkResourceOwnershipAmbiguous
			}
			continue
		}
		if observedPrefix != prefix {
			continue
		}
		if row.NextHop.Family != windows.AF_INET {
			return networkResourceAmbiguous, observed, errNetworkResourceOwnershipAmbiguous
		}
		nextHop := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop))
		if row.InterfaceLuid != luid || row.InterfaceIndex != index || nextHop.Addr != [4]byte{} {
			return networkResourceAmbiguous, observed, errNetworkResourceOwnershipAmbiguous
		}
		matches++
		observed = networkRouteObservation{
			Prefix: prefix, InterfaceLUID: fmt.Sprintf("%016x", row.InterfaceLuid),
			InterfaceIndex: row.InterfaceIndex, NextHop: netip.IPv4Unspecified(),
			Metric: row.Metric, Protocol: row.Protocol, Origin: row.Origin,
		}
	}
	if matches == 0 {
		return networkResourceAbsent, networkRouteObservation{}, nil
	}
	if matches == 1 {
		return networkResourcePresent, observed, nil
	}
	return networkResourceAmbiguous, networkRouteObservation{}, errNetworkResourceOwnershipAmbiguous
}

func (resources *windowsNetworkResources) waitForAddressPreferred(row *windows.MibUnicastIpAddressRow, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		state, err := resources.api.AddressState(row)
		if err != nil {
			return fmt.Errorf("query IPv4 address DAD state: %w", err)
		}
		switch state {
		case windows.IpDadStatePreferred:
			return nil
		case windows.IpDadStateDuplicate:
			return errors.New("Windows IPv4 duplicate-address detection rejected the LocalNet address")
		case windows.IpDadStateInvalid, windows.IpDadStateDeprecated:
			return fmt.Errorf("Windows IPv4 address entered unusable DAD state %d", state)
		case windows.IpDadStateTentative:
			if time.Now().After(deadline) {
				return errors.New("timed out waiting for Windows IPv4 duplicate-address detection")
			}
			time.Sleep(100 * time.Millisecond)
		default:
			return fmt.Errorf("Windows returned unknown IPv4 DAD state %d", state)
		}
	}
}

func newIPv4UnicastRow(api windowsIPHelperAPI, luid uint64, index uint32, address netip.Addr, prefix netip.Prefix) (windows.MibUnicastIpAddressRow, error) {
	var row windows.MibUnicastIpAddressRow
	if luid == 0 || index == 0 || !address.Is4() || !prefix.IsValid() || !prefix.Addr().Is4() || prefix != prefix.Masked() || !prefix.Contains(address) {
		return row, errors.New("invalid IPv4 unicast row identity")
	}
	if api == nil {
		return row, errors.New("Windows IP Helper API is unavailable")
	}
	if err := api.InitializeAddress(&row); err != nil {
		return row, err
	}
	sockaddr := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.Address))
	sockaddr.Family = windows.AF_INET
	sockaddr.Addr = address.As4()
	row.InterfaceLuid = luid
	row.InterfaceIndex = index
	row.OnLinkPrefixLength = uint8(prefix.Bits())
	row.PrefixOrigin = windows.IpPrefixOriginManual
	row.SuffixOrigin = windows.IpSuffixOriginManual
	return row, nil
}

type nativeWindowsIPHelper struct{}

var ipHelperDLL = windows.NewLazySystemDLL("iphlpapi.dll")

func (nativeWindowsIPHelper) UnicastRows() ([]windows.MibUnicastIpAddressRow, error) {
	var table *windows.MibUnicastIpAddressTable
	if err := windows.GetUnicastIpAddressTable(uint16(windows.AF_INET), &table); err != nil {
		return nil, fmt.Errorf("GetUnicastIpAddressTable(AF_INET): %w", err)
	}
	if table == nil {
		return nil, errors.New("GetUnicastIpAddressTable returned a nil table")
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	if table.NumEntries > 8192 {
		return nil, errors.New("IPv4 unicast table exceeds LocalNet safety limit")
	}
	return append([]windows.MibUnicastIpAddressRow(nil), unsafe.Slice(&table.Table[0], table.NumEntries)...), nil
}

func (nativeWindowsIPHelper) InitializeAddress(row *windows.MibUnicastIpAddressRow) error {
	return callIPHelperInitializer("InitializeUnicastIpAddressEntry", unsafe.Pointer(row))
}

func (nativeWindowsIPHelper) RouteRows() ([]windows.MibIpForwardRow2, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(uint16(windows.AF_INET), &table); err != nil {
		return nil, fmt.Errorf("GetIpForwardTable2(AF_INET): %w", err)
	}
	if table == nil {
		return nil, errors.New("GetIpForwardTable2 returned a nil table")
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	if table.NumEntries > 8192 {
		return nil, errors.New("IPv4 route table exceeds LocalNet safety limit")
	}
	return append([]windows.MibIpForwardRow2(nil), table.Rows()...), nil
}

func (nativeWindowsIPHelper) AddressState(row *windows.MibUnicastIpAddressRow) (uint32, error) {
	query := windows.MibUnicastIpAddressRow{Address: row.Address, InterfaceLuid: row.InterfaceLuid, InterfaceIndex: row.InterfaceIndex}
	if err := windows.GetUnicastIpAddressEntry(&query); err != nil {
		return windows.IpDadStateInvalid, err
	}
	return query.DadState, nil
}

func (nativeWindowsIPHelper) CreateAddress(row *windows.MibUnicastIpAddressRow) error {
	return callIPHelperStatus("CreateUnicastIpAddressEntry", unsafe.Pointer(row))
}

func (nativeWindowsIPHelper) DeleteAddress(row *windows.MibUnicastIpAddressRow) error {
	return callIPHelperStatus("DeleteUnicastIpAddressEntry", unsafe.Pointer(row))
}

func callIPHelperInitializer(name string, row unsafe.Pointer) error {
	procedure := ipHelperDLL.NewProc(name)
	if err := procedure.Find(); err != nil {
		return fmt.Errorf("resolve iphlpapi!%s: %w", name, err)
	}
	procedure.Call(uintptr(row))
	return nil
}

func callIPHelperStatus(name string, row unsafe.Pointer) error {
	procedure := ipHelperDLL.NewProc(name)
	if err := procedure.Find(); err != nil {
		return fmt.Errorf("resolve iphlpapi!%s: %w", name, err)
	}
	status, _, _ := procedure.Call(uintptr(row))
	if status != 0 {
		return syscall.Errno(status)
	}
	return nil
}
