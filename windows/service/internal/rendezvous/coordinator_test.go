package rendezvous

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestLeaseRequiresFreshSignedReturnPath(t *testing.T) {
	host, phone := Token{1}, Token{2}
	c, err := New(host, phone)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a, b := netip.MustParseAddrPort("192.0.2.1:1001"), netip.MustParseAddrPort("192.0.2.2:1002")
	greet := func(role byte, key Token, source netip.AddrPort, at time.Time, nonce byte) frame {
		probe := newFrame(hello, role, []byte{nonce})
		probe.sign(key)
		reply, ok := c.handle(probe, source, at)
		if !ok || reply[4] != challenge || !reply.valid(role, key) {
			t.Fatal("missing authenticated challenge")
		}
		ack := newFrame(confirm, role, []byte{nonce})
		copy(ack[24:56], reply[24:56])
		ack.sign(key)
		return ack
	}
	bogus := newFrame(hello, 0, []byte{1})
	bogus.sign(phone)
	if _, ok := c.handle(bogus, a, now); ok {
		t.Fatal("wrong role key accepted")
	}
	aa := greet(0, host, a, now, 1)
	if _, ok := c.handle(aa, b, now); ok {
		t.Fatal("cookie reused from a different source")
	}
	if res, ok := c.handle(aa, a, now); !ok || readEndpoint(res[24:30]).Port() != 0 {
		t.Fatal("reported a peer which has not registered")
	}
	bb := greet(1, phone, b, now, 2)
	if res, ok := c.handle(bb, b, now); !ok || readEndpoint(res[24:30]) != a {
		t.Fatal("wrong endpoint was disclosed")
	}
	if _, ok := c.handle(bb, b, now.Add(challengeTTL+time.Millisecond)); ok {
		t.Fatal("expired cookie accepted")
	}
	// Repeating a still-valid confirmation does not extend the endpoint lease.
	if _, ok := c.handle(aa, a, now.Add(6*time.Second)); !ok {
		t.Fatal("legitimate retransmission rejected")
	}
	late := now.Add(endpointTTL + time.Millisecond)
	bb = greet(1, phone, b, late, 3)
	if res, ok := c.handle(bb, b, late); !ok || readEndpoint(res[24:30]).Port() != 0 {
		t.Fatal("stale endpoint published")
	}
}

func TestRendezvousSocketsExchangeDirectTrafficAfterCoordinatorStops(t *testing.T) {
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
	central, first, second := open(), open(), open()
	host, phone := Token{1}, Token{2}
	c, err := New(host, phone)
	if err != nil {
		t.Fatal(err)
	}
	coord := central.LocalAddr().(*net.UDPAddr).AddrPort()
	done := make(chan error, 1)
	go func() { done <- c.Serve(ctx, central) }()
	type exchangeResult struct {
		role byte
		peer netip.AddrPort
		err  error
	}
	got := make(chan exchangeResult, 2)
	for i, s := range []*net.UDPConn{first, second} {
		key := [2]Token{host, phone}[i]
		go func(role byte, socket *net.UDPConn, key Token) {
			endpoint, err := Exchange(ctx, socket, coord, role, key)
			got <- exchangeResult{role, endpoint, err}
		}(byte(i), s, key)
	}
	peers := [2]*net.UDPConn{first, second}
	for range peers {
		select {
		case r := <-got:
			if r.err != nil || r.peer != peers[r.role^1].LocalAddr().(*net.UDPAddr).AddrPort() {
				t.Fatalf("exchange failed: %v", r.err)
			}
		case <-ctx.Done():
			t.Fatal("coordinator exchange timed out")
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for i, s := range peers {
		target := peers[i^1]
		remote := target.LocalAddr().(*net.UDPAddr).AddrPort()
		if _, err := s.WriteToUDPAddrPort([]byte{byte(i), 42}, remote); err != nil {
			t.Fatal(err)
		}
		_ = target.SetReadDeadline(time.Now().Add(time.Second))
		var message [16]byte
		n, source, err := target.ReadFromUDPAddrPort(message[:])
		if err != nil || n != 2 || message[0] != byte(i) || message[1] != 42 || source != s.LocalAddr().(*net.UDPAddr).AddrPort() {
			t.Fatalf("no independent direct datagram from role %d: %v", i, err)
		}
	}
}

func TestPacketMatchesIndependentHmacVector(t *testing.T) {
	token := Token{1}
	packet := newFrame(hello, 1, []byte{42})
	packet.sign(token)
	if fmt.Sprintf("%x", packet) != "4c4e4301010100002a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002120071768d980654a8445fcb90ab8abc1edae753d2f7d9b694aeb5fc32d5c94" {
		t.Fatal("incorrect coordinator authentication framing")
	}
}
