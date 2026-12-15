//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const peerHandshakeProbePort = 9

var peerHandshakeProbePayload = []byte("LocalNet handshake probe v1")

// peerPunchSender sends one ordinary overlay UDP datagram. It is not used to
// discover or update endpoints: only the authenticated WireGuard UAPI may do
// that. Binding the source to the LocalNet overlay address keeps this packet
// on the tunnel interface instead of falling back to a public default route.
type peerPunchSender interface {
	Send(localOverlay, remoteOverlay netip.Addr) error
}

type peerPunchRouteVerifier interface {
	VerifyRoute(localOverlay, remoteOverlay netip.Addr) (uint32, error)
}

type peerPunchUDPConn interface {
	SetWriteDeadline(time.Time) error
	Write([]byte) (int, error)
	Close() error
}

type udpPeerPunchSender struct {
	routeVerifier peerPunchRouteVerifier
	dialUDP       func(network string, local, remote *net.UDPAddr, control func(string, string, syscall.RawConn) error) (peerPunchUDPConn, error)
	setUnicastIf  func(fd uintptr, interfaceIndex uint32) error
}

func (sender udpPeerPunchSender) Send(localOverlay, remoteOverlay netip.Addr) error {
	if !localOverlay.Is4() || !remoteOverlay.Is4() || localOverlay == remoteOverlay ||
		!isRFC1918(localOverlay) || !isRFC1918(remoteOverlay) ||
		!isUsableCandidate(localOverlay) || !isUsableCandidate(remoteOverlay) {
		return errors.New("LocalNet peer handshake probe addresses are invalid")
	}
	verifier := sender.routeVerifier
	if verifier == nil {
		verifier = nativePeerPunchRouteVerifier{}
	}
	interfaceIndex, err := verifier.VerifyRoute(localOverlay, remoteOverlay)
	if err != nil {
		return fmt.Errorf("verify LocalNet peer handshake route: %w", err)
	}
	if interfaceIndex == 0 {
		return errors.New("verify LocalNet peer handshake route: invalid interface index 0")
	}
	local := &net.UDPAddr{IP: net.IP(localOverlay.AsSlice())}
	remote := &net.UDPAddr{IP: net.IP(remoteOverlay.AsSlice()), Port: peerHandshakeProbePort}
	dial := sender.dialUDP
	if dial == nil {
		dial = func(network string, local, remote *net.UDPAddr, control func(string, string, syscall.RawConn) error) (peerPunchUDPConn, error) {
			dialer := net.Dialer{LocalAddr: local, Control: control}
			return dialer.Dial(network, remote.String())
		}
	}
	setUnicastIf := sender.setUnicastIf
	if setUnicastIf == nil {
		setUnicastIf = setPeerPunchUnicastInterface
	}
	control := peerPunchSocketControl(interfaceIndex, setUnicastIf)
	connection, err := dial("udp4", local, remote, control)
	if err != nil {
		return fmt.Errorf("open overlay-bound peer handshake probe: %w", err)
	}
	defer connection.Close()
	if err := connection.SetWriteDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		return fmt.Errorf("set peer handshake probe deadline: %w", err)
	}
	if _, err := connection.Write(peerHandshakeProbePayload); err != nil {
		return fmt.Errorf("send overlay-bound peer handshake probe: %w", err)
	}
	return nil
}

// peerPunchSocketControl pins the socket to the interface verified for the
// overlay source address. IP_UNICAST_IF (31) takes its interface index in
// network byte order and must be set before the UDP connect occurs.
func peerPunchSocketControl(interfaceIndex uint32, setOption func(fd uintptr, interfaceIndex uint32) error) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		var optionErr error
		controlErr := raw.Control(func(fd uintptr) {
			optionErr = setOption(fd, interfaceIndex)
		})
		if controlErr != nil {
			return controlErr
		}
		if optionErr != nil {
			return fmt.Errorf("set IP_UNICAST_IF to interface %d: %w", interfaceIndex, optionErr)
		}
		return nil
	}
}

func setPeerPunchUnicastInterface(fd uintptr, interfaceIndex uint32) error {
	value, err := peerPunchInterfaceIndexOption(interfaceIndex)
	if err != nil {
		return err
	}
	return windows.Setsockopt(windows.Handle(fd), 0, 31, &value[0], int32(len(value)))
}

func peerPunchInterfaceIndexOption(interfaceIndex uint32) ([4]byte, error) {
	var value [4]byte
	if interfaceIndex == 0 {
		return value, errors.New("IP_UNICAST_IF requires a non-zero interface index")
	}
	binary.BigEndian.PutUint32(value[:], interfaceIndex)
	return value, nil
}

// nativePeerPunchRouteVerifier proves that Windows currently associates the
// local overlay address with one interface and that its best route to the
// remote overlay address uses that same interface. Binding a UDP socket to a
// source address alone is not sufficient because Windows may still route the
// packet through another interface (weak-host behavior).
type nativePeerPunchRouteVerifier struct{}

type peerPunchLocalAddress struct {
	Address        netip.Addr
	InterfaceIndex uint32
}

func peerPunchLocalAddressInterfaceIndex(localOverlay netip.Addr, addresses []peerPunchLocalAddress) (uint32, error) {
	matches := 0
	var localIndex uint32
	for _, entry := range addresses {
		if entry.Address != localOverlay {
			continue
		}
		if entry.InterfaceIndex == 0 {
			return 0, errors.New("local overlay address has an invalid interface index")
		}
		localIndex = entry.InterfaceIndex
		matches++
	}
	if matches != 1 {
		return 0, fmt.Errorf("local overlay address must belong to exactly one interface (found %d)", matches)
	}
	return localIndex, nil
}

func (nativePeerPunchRouteVerifier) VerifyRoute(localOverlay, remoteOverlay netip.Addr) (uint32, error) {
	if !localOverlay.Is4() || !remoteOverlay.Is4() {
		return 0, errors.New("peer punch route verification requires IPv4 addresses")
	}
	var table *windows.MibUnicastIpAddressTable
	if err := windows.GetUnicastIpAddressTable(uint16(windows.AF_INET), &table); err != nil {
		return 0, fmt.Errorf("GetUnicastIpAddressTable(AF_INET): %w", err)
	}
	if table == nil {
		return 0, errors.New("GetUnicastIpAddressTable returned a nil table")
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	if table.NumEntries == 0 {
		return 0, errors.New("IPv4 unicast table is empty")
	}
	if table.NumEntries > 8192 {
		return 0, errors.New("IPv4 unicast table exceeds LocalNet safety limit")
	}
	addresses := make([]peerPunchLocalAddress, 0, table.NumEntries)
	for _, row := range unsafe.Slice(&table.Table[0], table.NumEntries) {
		if row.Address.Family != windows.AF_INET {
			continue
		}
		address := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.Address))
		addresses = append(addresses, peerPunchLocalAddress{
			Address:        netip.AddrFrom4(address.Addr),
			InterfaceIndex: row.InterfaceIndex,
		})
	}
	localIndex, err := peerPunchLocalAddressInterfaceIndex(localOverlay, addresses)
	if err != nil {
		return 0, err
	}

	var source, destination windows.RawSockaddrInet
	(*windows.RawSockaddrInet4)(unsafe.Pointer(&source)).Family = windows.AF_INET
	(*windows.RawSockaddrInet4)(unsafe.Pointer(&source)).Addr = localOverlay.As4()
	(*windows.RawSockaddrInet4)(unsafe.Pointer(&destination)).Family = windows.AF_INET
	(*windows.RawSockaddrInet4)(unsafe.Pointer(&destination)).Addr = remoteOverlay.As4()
	var route windows.MibIpForwardRow2
	procedure := ipHelperDLL.NewProc("GetBestRoute2")
	if err := procedure.Find(); err != nil {
		return 0, fmt.Errorf("resolve iphlpapi!GetBestRoute2: %w", err)
	}
	status, _, _ := procedure.Call(
		0, 0,
		uintptr(unsafe.Pointer(&source)),
		uintptr(unsafe.Pointer(&destination)),
		0,
		uintptr(unsafe.Pointer(&route)),
		0,
	)
	if status != 0 {
		return 0, fmt.Errorf("GetBestRoute2: %w", syscall.Errno(status))
	}
	if route.InterfaceIndex == 0 || route.InterfaceIndex != localIndex {
		return 0, fmt.Errorf("best route uses interface %d, local overlay address belongs to interface %d", route.InterfaceIndex, localIndex)
	}
	return localIndex, nil
}
