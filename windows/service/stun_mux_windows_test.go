//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

type muxTestEndpoint struct{ address netip.AddrPort }

func (e *muxTestEndpoint) ClearSrc()           {}
func (e *muxTestEndpoint) SrcToString() string { return "" }
func (e *muxTestEndpoint) DstToString() string { return e.address.String() }
func (e *muxTestEndpoint) DstToBytes() []byte  { b, _ := e.address.MarshalBinary(); return b }
func (e *muxTestEndpoint) DstIP() netip.Addr   { return e.address.Addr() }
func (e *muxTestEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

type muxTestPacket struct {
	data     []byte
	endpoint conn.Endpoint
}
type muxTestBind struct {
	inbound  chan muxTestPacket
	outbound chan muxTestPacket
	closed   chan struct{}
	mu       sync.Mutex
	open     bool
}

func newMuxTestBind() *muxTestBind {
	return &muxTestBind{inbound: make(chan muxTestPacket, 8), outbound: make(chan muxTestPacket, 8), closed: make(chan struct{})}
}
func (b *muxTestBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	select {
	case <-b.closed:
		b.closed = make(chan struct{})
	default:
	}
	b.open = true
	closed := b.closed
	if port == 0 {
		port = 51820
	}
	receive := func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		select {
		case p := <-b.inbound:
			if len(packets) == 0 || len(sizes) == 0 || len(endpoints) == 0 || len(p.data) > len(packets[0]) {
				return 0, net.ErrClosed
			}
			copy(packets[0], p.data)
			sizes[0] = len(p.data)
			endpoints[0] = p.endpoint
			return 1, nil
		case <-closed:
			return 0, net.ErrClosed
		}
	}
	return []conn.ReceiveFunc{receive}, port, nil
}
func (b *muxTestBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	select {
	case <-b.closed:
	default:
		close(b.closed)
	}
	b.open = false
	return nil
}
func (b *muxTestBind) SetMark(uint32) error { return nil }
func (b *muxTestBind) Send(buffers [][]byte, endpoint conn.Endpoint) error {
	for _, p := range buffers {
		b.outbound <- muxTestPacket{data: append([]byte(nil), p...), endpoint: endpoint}
	}
	return nil
}
func (b *muxTestBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, e := netip.ParseAddrPort(s)
	if e != nil {
		return nil, e
	}
	return &muxTestEndpoint{address: a}, nil
}
func (b *muxTestBind) BatchSize() int { return 1 }

func receiveMuxTestPacket(t *testing.T, receive conn.ReceiveFunc) int {
	t.Helper()
	packets := [][]byte{make([]byte, 1500)}
	sizes := []int{0}
	endpoints := []conn.Endpoint{nil}
	n, err := receive(packets, sizes, endpoints)
	if err != nil || n != 1 {
		t.Fatalf("receive n=%d err=%v", n, err)
	}
	return sizes[0]
}

func injectMuxTestPacket(t *testing.T, inner *muxTestBind, receiver conn.ReceiveFunc, packet []byte, source netip.AddrPort) int {
	t.Helper()
	inner.inbound <- muxTestPacket{data: packet, endpoint: &muxTestEndpoint{address: source}}
	return receiveMuxTestPacket(t, receiver)
}

func muxTestSTUNResponse(tx [12]byte, mapped netip.AddrPort) []byte {
	p := make([]byte, 32)
	binary.BigEndian.PutUint16(p[:2], 0x0101)
	binary.BigEndian.PutUint16(p[2:4], 12)
	binary.BigEndian.PutUint32(p[4:8], stunMagicCookie)
	copy(p[8:20], tx[:])
	binary.BigEndian.PutUint16(p[20:22], 0x0020)
	binary.BigEndian.PutUint16(p[22:24], 8)
	p[25] = 1
	binary.BigEndian.PutUint16(p[26:28], mapped.Port()^uint16(stunMagicCookie>>16))
	a := mapped.Addr().As4()
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], stunMagicCookie)
	for i := range a {
		p[28+i] = a[i] ^ c[i]
	}
	return p
}

func TestSTUNOnRealWireGuardBindLoopback(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	bind := newSharedUDPBind(conn.NewDefaultBind())
	receivers, port, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	defer func() { bind.Close(); wg.Wait() }()
	for _, receive := range receivers {
		wg.Add(1)
		go func(receive conn.ReceiveFunc) {
			defer wg.Done()
			packets := make([][]byte, bind.BatchSize())
			for i := range packets {
				packets[i] = make([]byte, 65535)
			}
			sizes := make([]int, len(packets))
			endpoints := make([]conn.Endpoint, len(packets))
			for {
				if _, err := receive(packets, sizes, endpoints); err != nil {
					return
				}
			}
		}(receive)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := server.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	want := netip.MustParseAddrPort("8.8.8.8:62000")
	done := make(chan error, 1)
	go func() {
		got, err := bind.ExchangeSTUNBinding(ctx, server.LocalAddr().String())
		if err == nil && got != want {
			t.Errorf("wrong decoded mapping %v", got)
		}
		done <- err
	}()
	var request [64]byte
	n, source, err := server.ReadFromUDP(request[:])
	if err != nil || n != 20 || source.Port != int(port) {
		t.Fatalf("request from %v, want bind port %d, bytes=%d error=%v", source, port, n, err)
	}
	response := muxTestSTUNResponse([12]byte(request[8:20]), want)
	if _, err := server.WriteToUDP(response, source); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSharedUDPBindDemultiplexesSTUNAndPreservesWireGuardPackets(t *testing.T) {
	inner := newMuxTestBind()
	bind := newSharedUDPBind(inner)
	t.Cleanup(func() { _ = bind.Close() })
	receivers, port, err := bind.Open(0)
	if err != nil || port != 51820 {
		t.Fatalf("Open port=%d err=%v", port, err)
	}
	server := netip.MustParseAddrPort("203.0.113.10:3478")
	type result struct {
		mapped netip.AddrPort
		err    error
	}
	results := make(chan result, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() { m, e := bind.ExchangeSTUNBinding(ctx, server.String()); results <- result{m, e} }()
	request := <-inner.outbound
	if request.endpoint.DstToString() != server.String() || len(request.data) != 20 || binary.BigEndian.Uint16(request.data[:2]) != 1 {
		t.Fatalf("bad STUN request: %s %x", request.endpoint.DstToString(), request.data)
	}
	var tx [12]byte
	copy(tx[:], request.data[8:20])
	response := muxTestSTUNResponse(tx, netip.MustParseAddrPort("8.8.8.8:62000"))
	wrongTransaction := append([]byte(nil), response...)
	wrongTransaction[19] ^= 0xff
	if n := injectMuxTestPacket(t, inner, receivers[0], wrongTransaction, server); n != len(wrongTransaction) {
		t.Fatalf("wrong-transaction STUN response was consumed: size=%d", n)
	}
	if n := injectMuxTestPacket(t, inner, receivers[0], response, netip.MustParseAddrPort("203.0.113.11:3478")); n != len(response) {
		t.Fatalf("wrong-source STUN response was consumed: size=%d", n)
	}
	if n := injectMuxTestPacket(t, inner, receivers[0], response, server); n != 0 {
		t.Fatalf("STUN response reached WireGuard: size=%d", n)
	}
	got := <-results
	if got.err != nil || got.mapped != netip.MustParseAddrPort("8.8.8.8:62000") {
		t.Fatalf("mapped=%s err=%v", got.mapped, got.err)
	}
	wg := []byte{1, 0, 0, 0, 0x11, 0x22, 0x33, 0x44, 9, 8, 7, 6}
	if n := injectMuxTestPacket(t, inner, receivers[0], wg, netip.MustParseAddrPort("192.0.2.20:51820")); n != len(wg) {
		t.Fatalf("WireGuard packet size=%d", n)
	}
}

func TestSharedUDPBindDemultiplexesQREnrollmentWithoutBlockingWireGuard(t *testing.T) {
	inner := newMuxTestBind()
	bind := newSharedUDPBind(inner)
	if err := bind.SetQREnrollmentHandler(func(packet []byte) ([]byte, bool, error) {
		if len(packet) != qrEnrollmentRegisterSize || string(packet[:4]) != "LNER" {
			return nil, true, errQREnrollmentMalformed
		}
		return []byte("LNES-test-response"), true, nil
	}); err != nil {
		t.Fatal(err)
	}
	receivers, _, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bind.Close() })
	source := netip.MustParseAddrPort("192.0.2.55:51820")
	registration := make([]byte, qrEnrollmentRegisterSize)
	copy(registration[:4], "LNER")
	registration[4], registration[5] = qrEnrollmentVersion, qrEnrollmentRegisterOp
	if size := injectMuxTestPacket(t, inner, receivers[0], registration, source); size != 0 {
		t.Fatalf("QR enrollment datagram reached WireGuard with size %d", size)
	}
	select {
	case response := <-inner.outbound:
		if string(response.data) != "LNES-test-response" || response.endpoint.DstToString() != source.String() {
			t.Fatalf("unexpected QR enrollment response: %#v", response)
		}
	case <-time.After(time.Second):
		t.Fatal("QR enrollment response was not sent")
	}
	ordinary := []byte{1, 0, 0, 0, 1, 2, 3, 4}
	if size := injectMuxTestPacket(t, inner, receivers[0], ordinary, source); size != len(ordinary) {
		t.Fatalf("ordinary WireGuard datagram was consumed: size=%d", size)
	}
}

func TestSharedUDPBindGlobalEnrollmentTokenBucketStopsSourceRotation(t *testing.T) {
	bind := &sharedUDPBind{
		open: true, generation: 1,
		enrollmentQueue:    make(chan queuedEnrollmentDatagram, 256),
		enrollmentLastSeen: make(map[string]time.Time),
		enrollmentTokens:   2, enrollmentRefilled: time.Now(),
	}
	packet := make([]byte, qrEnrollmentRegisterSize)
	copy(packet[:4], "LNER")
	packet[4], packet[5] = qrEnrollmentVersion, qrEnrollmentRegisterOp
	for index := 0; index < 100; index++ {
		bind.dispatchQREnrollment(1, packet, "192.0.2.1:"+strconv.Itoa(10000+index))
	}
	if queued := len(bind.enrollmentQueue); queued != 2 {
		t.Fatalf("global token bucket admitted %d packets while only 2 tokens were available", queued)
	}
	if len(bind.enrollmentLastSeen) != 2 {
		t.Fatalf("source rotation bypassed global rate limiting; tracked sources=%d", len(bind.enrollmentLastSeen))
	}
}

func TestSharedUDPBindCloseInterruptsPendingSTUNExchange(t *testing.T) {
	inner := newMuxTestBind()
	bind := newSharedUDPBind(inner)
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := bind.ExchangeSTUNBinding(ctx, "203.0.113.10:3478")
		done <- err
	}()
	<-inner.outbound
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != errSTUNBindClosed {
			t.Fatalf("exchange error=%v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not interrupt STUN exchange")
	}
}

func TestSharedUDPBindRejectsMalformedSTUNResponse(t *testing.T) {
	inner := newMuxTestBind()
	bind := newSharedUDPBind(inner)
	receivers, _, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() { _, err := bind.ExchangeSTUNBinding(ctx, "203.0.113.10:3478"); done <- err }()
	request := <-inner.outbound
	var tx [12]byte
	copy(tx[:], request.data[8:20])
	malformed := make([]byte, 20)
	binary.BigEndian.PutUint16(malformed[:2], 0x0101)
	binary.BigEndian.PutUint32(malformed[4:8], stunMagicCookie)
	copy(malformed[8:20], tx[:])
	if n := injectMuxTestPacket(t, inner, receivers[0], malformed, netip.MustParseAddrPort("203.0.113.10:3478")); n != 0 {
		t.Fatalf("malformed STUN response reached WireGuard: size=%d", n)
	}
	if err := <-done; err != errSTUNResponseInvalid {
		t.Fatalf("malformed response error=%v", err)
	}
}

func TestParseSTUNBindingErrorResponseReturnsServerRejected(t *testing.T) {
	var transactionID [12]byte
	for index := range transactionID {
		transactionID[index] = byte(index + 1)
	}
	packet := make([]byte, 20)
	binary.BigEndian.PutUint16(packet[:2], 0x0111)
	binary.BigEndian.PutUint32(packet[4:8], stunMagicCookie)
	copy(packet[8:20], transactionID[:])
	if _, err := parseSTUNBindingResponse(packet, transactionID); err != errSTUNServerRejected {
		t.Fatalf("STUN error response error = %v, want server rejected", err)
	}
}

func TestSharedUDPBindDemultiplexesSTUNErrorResponse(t *testing.T) {
	inner := newMuxTestBind()
	bind := newSharedUDPBind(inner)
	receivers, _, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() { _, exchangeErr := bind.ExchangeSTUNBinding(ctx, "203.0.113.10:3478"); done <- exchangeErr }()
	request := <-inner.outbound
	var tx [12]byte
	copy(tx[:], request.data[8:20])
	errorResponse := make([]byte, 20)
	binary.BigEndian.PutUint16(errorResponse[:2], 0x0111)
	binary.BigEndian.PutUint32(errorResponse[4:8], stunMagicCookie)
	copy(errorResponse[8:20], tx[:])
	if n := injectMuxTestPacket(t, inner, receivers[0], errorResponse, netip.MustParseAddrPort("203.0.113.10:3478")); n != 0 {
		t.Fatalf("STUN error response reached WireGuard: size=%d", n)
	}
	if exchangeErr := <-done; exchangeErr != errSTUNServerRejected {
		t.Fatalf("STUN exchange error=%v, want server rejected", exchangeErr)
	}
}

func TestSharedUDPBindSerializesConcurrentOpenAndCloseAndCanReopen(t *testing.T) {
	for iteration := 0; iteration < 20; iteration++ {
		inner := newMuxTestBind()
		bind := newSharedUDPBind(inner)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, _, _ = bind.Open(0)
		}()
		go func() {
			defer wg.Done()
			<-start
			_ = bind.Close()
		}()
		close(start)
		wg.Wait()
		if err := bind.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-inner.closed:
		default:
			t.Fatal("Close did not close the inner bind")
		}
		if _, _, err := bind.Open(0); err != nil {
			t.Fatalf("Open after concurrent Close error=%v, want successful reopen", err)
		}
		_ = bind.Close()
	}
}

func TestSharedUDPBindRequiresOpenAndCanReopenAfterClose(t *testing.T) {
	inner := newMuxTestBind()
	bind := newSharedUDPBind(inner)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := bind.ExchangeSTUNBinding(ctx, "203.0.113.10:3478"); err != errSTUNBindNotOpen {
		t.Fatalf("exchange before Open error = %v, want bind-not-open", err)
	}
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := bind.Open(0); err != nil {
		t.Fatalf("Open after initial Close error = %v, want successful Open", err)
	}
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := bind.Open(0); err != nil {
		t.Fatalf("Open after a normal Close error = %v, want successful reopen", err)
	}
	select {
	case packet := <-inner.outbound:
		t.Fatalf("unexpected STUN packet was sent before Open: %x", packet.data)
	default:
	}
}
