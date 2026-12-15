//go:build windows

package main

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
)

const netIfAccessPointToPoint = 3

type localIPv4Interface struct {
	Index      int
	Name       string
	Type       string
	OperStatus string
	Hardware   bool
	Filter     bool
	Connector  bool
	Endpoint   bool
	AccessType uint32
	Addresses  []netip.Addr
}

// discoverLocalIPv4Candidates reads interface state only. It does not create
// sockets, probe networks, or change interface configuration.
func discoverLocalIPv4Candidates(port uint16) ([]pairingInvitationCandidate, error) {
	if port == 0 {
		return nil, nil
	}
	interfaces, err := windowsAdapterSnapshot()
	if err != nil {
		return nil, err
	}
	local := make([]localIPv4Interface, 0, len(interfaces))
	for _, iface := range interfaces {
		metadata, ok := endpointAdapterMetadata(iface)
		entry := localIPv4Interface{
			Index: int(iface.Index), Name: iface.Name, Type: iface.Type, OperStatus: iface.OperStatus,
			Hardware: iface.hardwareInterface, Filter: iface.filterInterface,
			Connector: iface.connectorPresent, Endpoint: iface.endpointInterface,
		}
		if ok {
			entry.Type = interfaceTypeLabel(metadata.Type)
			entry.OperStatus = interfaceStatusLabel(metadata.OperStatus)
			capabilities := parseInterfaceCapabilities(metadata.InterfaceAndOperStatusFlags)
			entry.Hardware = capabilities.Hardware
			entry.Filter = capabilities.Filter
			entry.Connector = capabilities.Connector
			entry.Endpoint = capabilities.Endpoint
			entry.AccessType = metadata.AccessType
		} else {
			// Eligibility depends on a verified MIB_IF_ROW2. Fail closed if the
			// interface changed or its metadata cannot be read consistently.
			entry.Hardware = false
		}
		for _, address := range iface.IPv4 {
			prefix, parseErr := netip.ParsePrefix(address)
			if parseErr != nil {
				continue
			}
			ip := prefix.Addr().Unmap()
			if ip.Is4() {
				entry.Addresses = append(entry.Addresses, ip)
			}
		}
		local = append(local, entry)
	}
	return collectLocalIPv4Candidates(local, port), nil
}

// endpointAdapterMetadata re-reads the authoritative MIB_IF_ROW2 metadata and
// binds it to the adapter snapshot by both interface index and LUID. This
// prevents stale/reused indices from making an unrelated adapter eligible.
func endpointAdapterMetadata(adapter controlAdapterDiagnostic) (windows.MibIfRow2, bool) {
	luid, err := strconv.ParseUint(adapter.LUID, 16, 64)
	if err != nil || luid == 0 || adapter.Index == 0 {
		return windows.MibIfRow2{}, false
	}
	var row windows.MibIfRow2
	row.InterfaceLuid = luid
	if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &row); err != nil {
		return windows.MibIfRow2{}, false
	}
	if row.InterfaceLuid != luid || row.InterfaceIndex != adapter.Index {
		return windows.MibIfRow2{}, false
	}
	return row, true
}

func collectLocalIPv4Candidates(interfaces []localIPv4Interface, port uint16) []pairingInvitationCandidate {
	if port == 0 {
		return nil
	}
	ordered := append([]localIPv4Interface(nil), interfaces...)
	sort.Slice(ordered, func(i, j int) bool {
		leftPriority := candidateInterfacePriority(ordered[i].Type, ordered[i].Hardware, ordered[i].Connector)
		rightPriority := candidateInterfacePriority(ordered[j].Type, ordered[j].Hardware, ordered[j].Connector)
		if leftPriority != rightPriority {
			return leftPriority < rightPriority
		}
		if ordered[i].Index != ordered[j].Index {
			return ordered[i].Index < ordered[j].Index
		}
		return ordered[i].Name < ordered[j].Name
	})
	seen := make(map[netip.Addr]struct{})
	candidates := make([]pairingInvitationCandidate, 0, maxPairingCandidates)
	addressGroups := make([][]netip.Addr, 0, len(ordered))
	for _, iface := range ordered {
		interfaceType := strings.ToLower(iface.Type)
		if !strings.EqualFold(iface.OperStatus, "up") || !iface.Hardware || interfaceType == "loopback" || interfaceType == "tunnel" || interfaceType == "ppp" || iface.AccessType == netIfAccessPointToPoint || iface.Filter || iface.Endpoint ||
			strings.EqualFold(iface.Name, localNetTunnelName) {
			continue
		}
		addresses := append([]netip.Addr(nil), iface.Addresses...)
		sort.Slice(addresses, func(i, j int) bool { return addresses[i].Compare(addresses[j]) < 0 })
		eligible := make([]netip.Addr, 0, len(addresses))
		for _, address := range addresses {
			address = address.Unmap()
			if !isUsableLocalIPv4(address) {
				continue
			}
			if _, exists := seen[address]; exists {
				continue
			}
			seen[address] = struct{}{}
			eligible = append(eligible, address)
		}
		if len(eligible) > 0 {
			addressGroups = append(addressGroups, eligible)
		}
	}
	for addressIndex := 0; ; addressIndex++ {
		added := false
		for _, addresses := range addressGroups {
			if addressIndex >= len(addresses) {
				continue
			}
			address := addresses[addressIndex]
			candidates = append(candidates, pairingInvitationCandidate{Kind: pairingCandidateLocalIPv4, Endpoint: netip.AddrPortFrom(address, port)})
			added = true
			if len(candidates) == maxPairingCandidates {
				return candidates
			}
		}
		if !added {
			break
		}
	}
	return candidates
}

func candidateInterfacePriority(interfaceType string, hardware, connector bool) int {
	if hardware {
		if connector {
			return 0
		}
		return 1
	}
	switch strings.ToLower(interfaceType) {
	case "ethernet", "wifi":
		return 2
	case "ppp":
		return 3
	default:
		return 4
	}
}

func isUsableLocalIPv4(address netip.Addr) bool {
	if !address.Is4() || !isUsableCandidate(address) || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsMulticast() {
		return false
	}
	octets := address.As4()
	return octets[0] != 0 && octets[0] < 240
}
