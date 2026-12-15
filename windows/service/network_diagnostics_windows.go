//go:build windows

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	maxDiagnosticAdapters = 64
	maxDiagnosticRoutes   = 256
	maxDiagnosticIPs      = 8
)

type controlNetworkDiagnostics struct {
	CapturedAtUnix           uint64                     `json:"captured_at_unix"`
	Adapters                 []controlAdapterDiagnostic `json:"adapters"`
	Routes                   []controlRouteDiagnostic   `json:"routes"`
	RecommendedOverlayPrefix *string                    `json:"recommended_overlay_prefix"`
	CurrentOverlayPrefix     *string                    `json:"current_overlay_prefix"`
	CurrentOverlayConflicts  *bool                      `json:"current_overlay_conflicts"`
}

type controlAdapterDiagnostic struct {
	Index             uint32   `json:"index"`
	LUID              string   `json:"luid"`
	Name              string   `json:"name"`
	Description       string   `json:"description"`
	Type              string   `json:"type"`
	OperStatus        string   `json:"oper_status"`
	MTU               uint32   `json:"mtu"`
	IPv4              []string `json:"ipv4_addresses"`
	hardwareInterface bool
	filterInterface   bool
	connectorPresent  bool
	endpointInterface bool
	recoveryGUID      string
	recoveryAddresses []netip.Prefix
}

type controlRouteDiagnostic struct {
	Prefix         string `json:"prefix"`
	InterfaceIndex uint32 `json:"interface_index"`
	InterfaceLUID  string `json:"interface_luid"`
	NextHop        string `json:"next_hop"`
	Metric         uint32 `json:"metric"`
}

type interfaceCapabilities struct {
	Hardware  bool
	Filter    bool
	Connector bool
	Endpoint  bool
}

func parseInterfaceCapabilities(flags uint8) interfaceCapabilities {
	return interfaceCapabilities{
		Hardware:  flags&0x01 != 0,
		Filter:    flags&0x02 != 0,
		Connector: flags&0x04 != 0,
		Endpoint:  flags&0x80 != 0,
	}
}

func queryWindowsNetworkDiagnostics(network networkProvider) (controlNetworkDiagnostics, error) {
	adapters, err := windowsAdapterSnapshot()
	if err != nil {
		return controlNetworkDiagnostics{}, err
	}
	routes, prefixes, err := windowsRouteDetailsSnapshot()
	if err != nil {
		return controlNetworkDiagnostics{}, err
	}
	if len(adapters) > maxDiagnosticAdapters || len(routes) > maxDiagnosticRoutes {
		return controlNetworkDiagnostics{}, errors.New("Windows network snapshot exceeds the supported diagnostic bounds")
	}
	result := controlNetworkDiagnostics{
		CapturedAtUnix: uint64(time.Now().Unix()),
		Adapters:       adapters,
		Routes:         routes,
	}
	if candidate, err := chooseOverlayPrefix(prefixes); err == nil {
		value := candidate.String()
		result.RecommendedOverlayPrefix = &value
	}
	if network != nil {
		if current, ok := network.Get(); ok {
			value := current.OverlayPrefix
			conflict := false
			prefix, parseErr := netip.ParsePrefix(value)
			if parseErr != nil || !prefix.IsValid() || !prefix.Addr().Is4() {
				return controlNetworkDiagnostics{}, errors.New("stored LocalNet overlay prefix is invalid")
			}
			conflictPrefixes := prefixesExcludingCurrentLocalNetRoutes(routes, prefixes, adapters, current)
			conflict = overlayPrefixConflicts(prefix, conflictPrefixes)
			result.CurrentOverlayPrefix = &value
			result.CurrentOverlayConflicts = &conflict
		}
	}
	return result, nil
}

func prefixesExcludingCurrentLocalNetRoutes(
	routes []controlRouteDiagnostic,
	prefixes []netip.Prefix,
	adapters []controlAdapterDiagnostic,
	current controlNetworkData,
) []netip.Prefix {
	currentPrefix, prefixErr := netip.ParsePrefix(current.OverlayPrefix)
	localAddress, addressErr := netip.ParseAddr(current.LocalOverlayIPv4)
	if prefixErr != nil || addressErr != nil || !localAddress.Is4() || !currentPrefix.Addr().Is4() {
		return prefixes
	}
	localAddressPrefix := netip.PrefixFrom(localAddress, currentPrefix.Bits()).String()
	localLUIDs := make(map[string]struct{}, 1)
	for _, adapter := range adapters {
		if adapter.Name != "LocalNet" {
			continue
		}
		for _, address := range adapter.IPv4 {
			if address == localAddressPrefix {
				localLUIDs[adapter.LUID] = struct{}{}
				break
			}
		}
	}
	if len(localLUIDs) == 0 || len(routes) != len(prefixes) {
		return prefixes
	}
	filtered := make([]netip.Prefix, 0, len(prefixes))
	for index, route := range routes {
		if _, isLocalNet := localLUIDs[route.InterfaceLUID]; isLocalNet {
			continue
		}
		filtered = append(filtered, prefixes[index])
	}
	return filtered
}

func windowsAdapterSnapshot() ([]controlAdapterDiagnostic, error) {
	bufferSize := uint32(15 * 1024)
	buffer := make([]byte, bufferSize)
	for attempt := 0; attempt < 3; attempt++ {
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0]))
		err := windows.GetAdaptersAddresses(
			windows.AF_INET,
			windows.GAA_FLAG_INCLUDE_ALL_INTERFACES,
			0,
			first,
			&bufferSize,
		)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			if bufferSize == 0 || bufferSize > 4*1024*1024 {
				return nil, errors.New("GetAdaptersAddresses requested an invalid buffer size")
			}
			buffer = make([]byte, bufferSize)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("GetAdaptersAddresses(AF_INET): %w", err)
		}
		adapters := make([]controlAdapterDiagnostic, 0, 16)
		for current := first; current != nil; current = current.Next {
			if current.IfIndex == 0 {
				continue
			}
			var interfaceRow windows.MibIfRow2
			interfaceRow.InterfaceLuid = current.Luid
			interfaceGUID := ""
			hardwareInterface := false
			filterInterface := false
			connectorPresent := false
			endpointInterface := false
			if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &interfaceRow); err == nil &&
				interfaceRow.InterfaceLuid == current.Luid && interfaceRow.InterfaceIndex == current.IfIndex {
				interfaceGUID = windowsGUIDToHex(interfaceRow.InterfaceGuid)
				// MIB_IF_ROW2.InterfaceAndOperStatusFlags bit masks from netioapi.h.
				capabilities := parseInterfaceCapabilities(interfaceRow.InterfaceAndOperStatusFlags)
				hardwareInterface = capabilities.Hardware
				filterInterface = capabilities.Filter
				connectorPresent = capabilities.Connector
				endpointInterface = capabilities.Endpoint
			}
			adapter := controlAdapterDiagnostic{
				Index:             current.IfIndex,
				LUID:              fmt.Sprintf("%016x", current.Luid),
				Name:              truncateDiagnosticText(windows.UTF16PtrToString(current.FriendlyName), 128),
				Description:       truncateDiagnosticText(windows.UTF16PtrToString(current.Description), 128),
				Type:              interfaceTypeLabel(current.IfType),
				OperStatus:        interfaceStatusLabel(current.OperStatus),
				MTU:               diagnosticMTU(current.Mtu),
				IPv4:              make([]string, 0, 2),
				hardwareInterface: hardwareInterface,
				filterInterface:   filterInterface,
				connectorPresent:  connectorPresent,
				endpointInterface: endpointInterface,
				recoveryGUID:      interfaceGUID,
				recoveryAddresses: make([]netip.Prefix, 0, 2),
			}
			if adapter.Name == "" {
				adapter.Name = "(unnamed interface)"
			}
			for address := current.FirstUnicastAddress; address != nil; address = address.Next {
				ip := address.Address.IP()
				if ip == nil || ip.To4() == nil || address.OnLinkPrefixLength > 32 {
					continue
				}
				parsed, ok := netip.AddrFromSlice(ip.To4())
				if !ok {
					continue
				}
				value := netip.PrefixFrom(parsed, int(address.OnLinkPrefixLength)).String()
				adapter.recoveryAddresses = append(adapter.recoveryAddresses, netip.PrefixFrom(parsed, int(address.OnLinkPrefixLength)))
				if len(adapter.IPv4) < maxDiagnosticIPs {
					adapter.IPv4 = append(adapter.IPv4, value)
				}
			}
			sort.Strings(adapter.IPv4)
			adapters = append(adapters, adapter)
			if len(adapters) > maxDiagnosticAdapters {
				return nil, errors.New("Windows adapter count exceeds the diagnostic limit")
			}
		}
		sort.Slice(adapters, func(i, j int) bool { return adapters[i].Index < adapters[j].Index })
		return adapters, nil
	}
	return nil, errors.New("GetAdaptersAddresses buffer size changed repeatedly")
}

func windowsNetworkRecoveryObservations() ([]networkAdapterObservation, error) {
	adapters, err := windowsAdapterSnapshot()
	if err != nil {
		return nil, err
	}
	routes, err := windowsIPv4RouteObservations()
	if err != nil {
		return nil, err
	}
	observations := make([]networkAdapterObservation, 0, len(adapters))
	for _, adapter := range adapters {
		if adapter.recoveryGUID == "" {
			return nil, fmt.Errorf("cannot verify the Windows interface GUID for adapter LUID %s/index %d during recovery", adapter.LUID, adapter.Index)
		}
		observations = append(observations, networkAdapterObservation{
			GUID:           adapter.recoveryGUID,
			LUID:           adapter.LUID,
			InterfaceIndex: adapter.Index,
			IPv4:           append([]netip.Prefix(nil), adapter.recoveryAddresses...),
		})
	}
	if len(observations) == 0 && len(routes) > 0 {
		observations = append(observations, networkAdapterObservation{})
	}
	if len(observations) > 0 {
		observations[0].Routes = routes
	}
	return observations, nil
}

func windowsIPv4RouteObservations() ([]networkRouteObservation, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(uint16(windows.AF_INET), &table); err != nil {
		return nil, fmt.Errorf("GetIpForwardTable2(AF_INET) for recovery: %w", err)
	}
	if table == nil {
		return nil, errors.New("GetIpForwardTable2 returned a nil route table during recovery")
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	if table.NumEntries > maxDiagnosticRoutes {
		return nil, errors.New("IPv4 route table exceeds the recovery observation limit")
	}
	routes := make([]networkRouteObservation, 0, table.NumEntries)
	for _, row := range table.Rows() {
		prefix, ok := ipv4PrefixFromRouteRow(row)
		if !ok || row.NextHop.Family != windows.AF_INET {
			continue
		}
		nextHop := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop))
		routes = append(routes, networkRouteObservation{
			Prefix:         prefix,
			InterfaceLUID:  fmt.Sprintf("%016x", row.InterfaceLuid),
			InterfaceIndex: row.InterfaceIndex,
			NextHop:        netip.AddrFrom4(nextHop.Addr),
			Metric:         row.Metric,
			Protocol:       row.Protocol,
			Origin:         row.Origin,
		})
	}
	return routes, nil
}

func canonicalAdapterGUID(value string) string {
	value = strings.TrimSpace(value)
	if start := strings.LastIndex(value, "{"); start >= 0 {
		if end := strings.Index(value[start:], "}"); end > 0 {
			value = value[start+1 : start+end]
		}
	}
	value = strings.ToLower(strings.ReplaceAll(value, "-", ""))
	if !validHex(value, 32) {
		return ""
	}
	return value
}

func truncateDiagnosticText(value string, maximumBytes int) string {
	if len(value) <= maximumBytes {
		return value
	}
	value = value[:maximumBytes]
	for !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return value
}

func diagnosticMTU(value uint32) uint32 {
	if value > 65_535 {
		return 0
	}
	return value
}

func windowsRouteDetailsSnapshot() ([]controlRouteDiagnostic, []netip.Prefix, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(uint16(windows.AF_INET), &table); err != nil {
		return nil, nil, fmt.Errorf("GetIpForwardTable2(AF_INET): %w", err)
	}
	if table == nil {
		return nil, nil, errors.New("GetIpForwardTable2 returned a nil route table")
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	if table.NumEntries > maxDiagnosticRoutes {
		return nil, nil, fmt.Errorf("IPv4 route count %d exceeds diagnostic limit %d", table.NumEntries, maxDiagnosticRoutes)
	}
	routes := make([]controlRouteDiagnostic, 0, table.NumEntries)
	prefixes := make([]netip.Prefix, 0, table.NumEntries)
	for _, row := range table.Rows() {
		prefix, ok := ipv4PrefixFromRouteRow(row)
		if !ok {
			continue
		}
		nextHop := "0.0.0.0"
		if row.NextHop.Family == windows.AF_INET {
			address := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop))
			nextHop = netip.AddrFrom4(address.Addr).String()
		}
		routes = append(routes, controlRouteDiagnostic{
			Prefix:         prefix.String(),
			InterfaceIndex: row.InterfaceIndex,
			InterfaceLUID:  fmt.Sprintf("%016x", row.InterfaceLuid),
			NextHop:        nextHop,
			Metric:         row.Metric,
		})
		prefixes = append(prefixes, prefix)
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Prefix != routes[j].Prefix {
			return routes[i].Prefix < routes[j].Prefix
		}
		if routes[i].Metric != routes[j].Metric {
			return routes[i].Metric < routes[j].Metric
		}
		return routes[i].InterfaceIndex < routes[j].InterfaceIndex
	})
	return routes, prefixes, nil
}

func interfaceTypeLabel(value uint32) string {
	switch value {
	case windows.IF_TYPE_ETHERNET_CSMACD:
		return "ethernet"
	case windows.IF_TYPE_IEEE80211:
		return "wifi"
	case windows.IF_TYPE_PPP:
		return "ppp"
	case windows.IF_TYPE_SOFTWARE_LOOPBACK:
		return "loopback"
	case windows.IF_TYPE_TUNNEL:
		return "tunnel"
	default:
		return "other"
	}
}

func interfaceStatusLabel(value uint32) string {
	switch value {
	case windows.IfOperStatusUp:
		return "up"
	case windows.IfOperStatusDown:
		return "down"
	case windows.IfOperStatusTesting:
		return "testing"
	case windows.IfOperStatusUnknown:
		return "unknown"
	case windows.IfOperStatusDormant:
		return "dormant"
	case windows.IfOperStatusNotPresent:
		return "not_present"
	case windows.IfOperStatusLowerLayerDown:
		return "lower_layer_down"
	default:
		return "unknown"
	}
}
