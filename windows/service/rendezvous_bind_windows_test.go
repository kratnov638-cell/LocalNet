//go:build windows

package main

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"localnet/windows-service/internal/rendezvous"
)

func TestCoordinatorObservesTheActualWindowsWireGuardBind(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	open := func() *net.UDPConn {
		s, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	server, phone := open(), open()
	hostKey, phoneKey := rendezvous.Token{1}, rendezvous.Token{2}
	coordinator, err := rendezvous.New(hostKey, phoneKey)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = coordinator.Serve(ctx, server) }()
	addr := server.LocalAddr().(*net.UDPAddr).AddrPort()
	bind := newSharedUDPBind(conn.NewDefaultBind())
	receivers, port, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	for _, receive := range receivers {
		go func(r conn.ReceiveFunc) {
			size := bind.BatchSize()
			if size < 1 {
				size = 1
			}
			packets := make([][]byte, size)
			for i := range packets {
				packets[i] = make([]byte, 2048)
			}
			lengths := make([]int, size)
			endpoints := make([]conn.Endpoint, size)
			for {
				if _, err := r(packets, lengths, endpoints); err != nil {
					return
				}
			}
		}(receive)
	}
	type discovery struct {
		endpoint netip.AddrPort
		err      error
	}
	later := make(chan discovery, 1)
	go func() {
		other, err := bind.ExchangeRendezvous(ctx, addr, 0, hostKey)
		later <- discovery{other, err}
	}()
	windows, err := rendezvous.Exchange(ctx, phone, addr, 1, phoneKey)
	if err != nil {
		t.Fatal(err)
	}
	if windows.Port() != port || !windows.Addr().IsLoopback() {
		t.Fatal("coordinator did not observe the actual WireGuard socket")
	}
	other := <-later
	if other.err != nil || other.endpoint != phone.LocalAddr().(*net.UDPAddr).AddrPort() {
		t.Fatalf("Windows could not authenticate candidate reply: %v", other.err)
	}
	// Use a fresh session context to exercise the service's simultaneous
	// probe loop after both roles have advertised. This is the same Bind.
	go bind.coordinate(ctx, bind.generation, coordinatorSettings{server: addr, token: hostKey})
	if err := phone.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var poke [16]byte
	n, source, err := phone.ReadFromUDPAddrPort(poke[:])
	if err != nil || source != windows || string(poke[:n]) != string(directPathProbe) {
		t.Fatalf("Windows did not initiate a UDP probe on its WireGuard socket: %v", err)
	}
}
