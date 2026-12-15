//go:build windows

package main

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// Representative return path for a UDP relay agent on this Windows PC.
func TestLocalUDPProxyReturnPath(t *testing.T) {
	if os.Getenv("LOCALNET_TEST_WIRED_EGRESS") != "1" {
		t.Skip("requires a physical Windows Ethernet uplink")
	}
	idx := windowsWiredEgressIndex()
	if idx == 0 {
		t.Fatal("no unique active Ethernet uplink")
	}
	addresses := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	adapters, err := windowsAdapterSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range adapters {
		if a.Index == idx {
			for _, address := range a.IPv4 {
				prefix, err := netip.ParsePrefix(address)
				if err == nil && isUsableLocalIPv4(prefix.Addr()) {
					addresses = append(addresses, prefix.Addr())
				}
			}
		}
	}
	if len(addresses) < 2 {
		t.Fatal("no physical test IPv4 address")
	}
	var success bool
	for i, address := range addresses {
		bind := conn.NewDefaultBind()
		if _, _, err := bind.Open(0); err != nil {
			t.Fatal(err)
		}
		binder, ok := bind.(conn.BindSocketToInterface)
		if !ok {
			_ = bind.Close()
			t.Fatal("native bind cannot select an interface")
		}
		if err := binder.BindSocketToInterface4(idx, false); err != nil {
			_ = bind.Close()
			t.Fatal(err)
		}
		socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, 0)))
		if err != nil {
			_ = bind.Close()
			t.Fatal(err)
		}
		endpoint, err := bind.ParseEndpoint(socket.LocalAddr().String())
		if err == nil {
			err = bind.Send([][]byte{[]byte("local-fixture")}, endpoint)
		}
		if err == nil {
			_ = socket.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			var data [100]byte
			var n int
			n, _, err = socket.ReadFromUDP(data[:])
			if err == nil && !bytes.Equal(data[:n], []byte("local-fixture")) {
				t.Fatal("unexpected local datagram")
			}
		}
		_ = socket.Close()
		_ = bind.Close()
		if i == 0 {
			t.Logf("loopback reply error: %v", err)
		} else {
			t.Logf("local Ethernet address reply error: %v", err)
		}
		success = success || err == nil
	}
	if !success {
		t.Fatal("pinned WireGuard UDP cannot return payload to either local destination")
	}
}
