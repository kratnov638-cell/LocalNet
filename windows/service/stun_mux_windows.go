//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

const stunMagicCookie uint32 = 0x2112A442

var (
	errSTUNBindClosed       = errors.New("LocalNet shared WireGuard UDP bind is closed")
	errSTUNBindNotOpen      = errors.New("LocalNet shared WireGuard UDP bind is not open")
	errSTUNTransactionInUse = errors.New("STUN transaction ID is already in use")
	errSTUNResponseInvalid  = errors.New("STUN binding response is invalid")
	errSTUNServerRejected   = errors.New("STUN server rejected the Binding Request")
)

type sharedUDPBind struct {
	inner               conn.Bind
	ipv4EgressIndex     func() uint32
	relaySettings       *relaySettings
	relay               *relayCarrier
	mu                  sync.Mutex
	open                bool
	closedState         bool
	generation          uint64
	closed              chan struct{}
	closeErr            error
	pending             map[[12]byte]*pendingSTUNTransaction
	pendingRendezvous   *pendingRendezvous
	coordinatorSettings *coordinatorSettings
	coordinatorCancel   context.CancelFunc
	enrollmentHandler   func([]byte) ([]byte, bool, error)
	enrollmentQueue     chan queuedEnrollmentDatagram
	enrollmentLastSeen  map[string]time.Time
	enrollmentTokens    float64
	enrollmentRefilled  time.Time
}

type queuedEnrollmentDatagram struct {
	packet []byte
	source string
}

type pendingSTUNTransaction struct {
	expectedSource string
	generation     uint64
	response       chan []byte
}

func newSharedUDPBind(inner conn.Bind) *sharedUDPBind {
	return &sharedUDPBind{inner: inner, closed: make(chan struct{}), pending: make(map[[12]byte]*pendingSTUNTransaction)}
}

func (bind *sharedUDPBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if bind == nil || bind.inner == nil {
		return nil, 0, errors.New("WireGuard UDP bind is unavailable")
	}
	bind.mu.Lock()
	defer bind.mu.Unlock()
	if bind.open {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	if bind.closedState {
		bind.closed = make(chan struct{})
		bind.pending = make(map[[12]byte]*pendingSTUNTransaction)
		bind.closedState = false
		bind.closeErr = nil
	}

	receivers, actualPort, err := bind.inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	var index uint32
	if bind.ipv4EgressIndex != nil {
		index = bind.ipv4EgressIndex()
		if index != 0 {
			if err := bind.BindSocketToInterface4(index, false); err != nil {
				return nil, 0, errors.Join(fmt.Errorf("pin WireGuard UDP IPv4 to Ethernet interface %d: %w", index, err), bind.inner.Close())
			}
		}
	}
	bind.open = true
	bind.generation++
	generation := bind.generation
	closed := bind.closed
	if index != 0 && bind.coordinatorSettings != nil {
		ctx, cancel := context.WithCancel(context.Background())
		bind.coordinatorCancel = cancel
		if cfg := *bind.coordinatorSettings; !cfg.viaHTTPS {
			go bind.coordinate(ctx, generation, cfg)
		} else if bind.relaySettings != nil && bind.relaySettings.webHTTPS {
			go bind.coordinateViaHTTPS(ctx, generation, index, cfg, *bind.relaySettings)
		}
	}
	if bind.enrollmentHandler != nil {
		bind.enrollmentQueue = make(chan queuedEnrollmentDatagram, 256)
		bind.enrollmentLastSeen = make(map[string]time.Time)
		bind.enrollmentTokens = 256
		bind.enrollmentRefilled = time.Now()
		go bind.runEnrollmentQueue(generation, closed, bind.enrollmentQueue, bind.enrollmentHandler)
	}
	wrapped := make([]conn.ReceiveFunc, len(receivers))
	for index, receiver := range receivers {
		receive := receiver
		wrapped[index] = func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
			n, receiveErr := receive(packets, sizes, endpoints)
			if receiveErr != nil {
				return n, receiveErr
			}
			limit := n
			if limit > len(packets) {
				limit = len(packets)
			}
			if limit > len(sizes) {
				limit = len(sizes)
			}
			if limit > len(endpoints) {
				limit = len(endpoints)
			}
			for packetIndex := 0; packetIndex < limit; packetIndex++ {
				size := sizes[packetIndex]
				if size <= 0 || size > len(packets[packetIndex]) || endpoints[packetIndex] == nil {
					continue
				}
				if bind.dispatchRendezvous(generation, packets[packetIndex][:size], endpoints[packetIndex].DstToString()) {
					sizes[packetIndex] = 0
					continue
				}
				if bind.dispatchSTUNResponse(generation, packets[packetIndex][:size], endpoints[packetIndex].DstToString()) {
					// WireGuard's ReceiveFunc contract permits zero-size slots.
					sizes[packetIndex] = 0
					continue
				}
				if bind.dispatchQREnrollment(generation, packets[packetIndex][:size], endpoints[packetIndex].DstToString()) {
					// Enrollment packets are handled by a bounded worker queue, never
					// by WireGuard's receive goroutine.
					sizes[packetIndex] = 0
				}
			}
			return n, nil
		}
	}
	if receive := bind.openRelay(generation, index, closed); receive != nil {
		wrapped = append(wrapped, receive)
	}
	return wrapped, actualPort, nil
}

func (bind *sharedUDPBind) Close() error {
	if bind == nil {
		return nil
	}
	bind.mu.Lock()
	defer bind.mu.Unlock()
	if bind.closedState {
		return bind.closeErr
	}
	close(bind.closed)
	if bind.coordinatorCancel != nil {
		bind.coordinatorCancel()
		bind.coordinatorCancel = nil
	}
	if bind.relay != nil {
		bind.relay.close()
		bind.relay = nil
	}
	bind.closedState = true
	bind.open = false
	bind.pendingRendezvous = nil
	clear(bind.pending)
	bind.enrollmentQueue = nil
	bind.enrollmentLastSeen = nil
	bind.enrollmentTokens = 0
	bind.enrollmentRefilled = time.Time{}
	if bind.inner != nil {
		bind.closeErr = bind.inner.Close()
	}
	return bind.closeErr
}

func (bind *sharedUDPBind) SetQREnrollmentHandler(handler func([]byte) ([]byte, bool, error)) error {
	if bind == nil || bind.inner == nil {
		return errors.New("WireGuard UDP bind is unavailable")
	}
	bind.mu.Lock()
	defer bind.mu.Unlock()
	if bind.open {
		return errors.New("QR enrollment handler must be installed before the WireGuard UDP bind opens")
	}
	bind.enrollmentHandler = handler
	return nil
}

func (bind *sharedUDPBind) dispatchQREnrollment(generation uint64, packet []byte, source string) bool {
	if len(packet) < 4 || string(packet[:4]) != "LNER" {
		return false
	}
	// Cheaply reject malformed LocalNet control packets before they can occupy
	// the bounded worker queue. They are still consumed, never passed to WG.
	if len(packet) < 6 || packet[4] != qrEnrollmentVersion ||
		(packet[5] == qrEnrollmentRegisterOp && len(packet) != qrEnrollmentRegisterSize) ||
		(packet[5] == qrEnrollmentStatusOp && len(packet) != qrEnrollmentStatusSize) ||
		(packet[5] != qrEnrollmentRegisterOp && packet[5] != qrEnrollmentStatusOp) {
		return true
	}
	bind.mu.Lock()
	queue := bind.enrollmentQueue
	active := bind.open && bind.generation == generation && queue != nil
	if active {
		now := time.Now()
		if last, exists := bind.enrollmentLastSeen[source]; exists && now.Sub(last) < 100*time.Millisecond {
			bind.mu.Unlock()
			return true
		}
		if !bind.enrollmentRefilled.IsZero() {
			elapsed := now.Sub(bind.enrollmentRefilled).Seconds()
			bind.enrollmentTokens += elapsed * 128
			if bind.enrollmentTokens > 256 {
				bind.enrollmentTokens = 256
			}
		}
		bind.enrollmentRefilled = now
		if bind.enrollmentTokens < 1 {
			bind.mu.Unlock()
			return true
		}
		bind.enrollmentTokens--
		if len(bind.enrollmentLastSeen) >= 512 {
			var oldestSource string
			var oldestSeen time.Time
			for knownSource, seenAt := range bind.enrollmentLastSeen {
				if oldestSeen.IsZero() || seenAt.Before(oldestSeen) {
					oldestSource, oldestSeen = knownSource, seenAt
				}
			}
			if !oldestSeen.IsZero() {
				delete(bind.enrollmentLastSeen, oldestSource)
			}
		}
		bind.enrollmentLastSeen[source] = now
	}
	bind.mu.Unlock()
	if !active {
		return true
	}
	item := queuedEnrollmentDatagram{packet: append([]byte(nil), packet...), source: source}
	select {
	case queue <- item:
	default:
		// Drop on saturation; do not stall the WireGuard receive path.
	}
	return true
}

func (bind *sharedUDPBind) runEnrollmentQueue(
	generation uint64,
	closed <-chan struct{},
	queue <-chan queuedEnrollmentDatagram,
	handler func([]byte) ([]byte, bool, error),
) {
	for {
		select {
		case <-closed:
			return
		case item := <-queue:
			response, recognized, err := handler(item.packet)
			if err != nil || !recognized || len(response) == 0 {
				continue
			}
			bind.mu.Lock()
			active := bind.open && bind.generation == generation
			bind.mu.Unlock()
			if !active {
				return
			}
			endpoint, err := bind.ParseEndpoint(item.source)
			if err != nil {
				continue
			}
			_ = bind.Send([][]byte{response}, endpoint)
		}
	}
}

func (bind *sharedUDPBind) SetMark(mark uint32) error { return bind.inner.SetMark(mark) }
func (bind *sharedUDPBind) Send(buffers [][]byte, endpoint conn.Endpoint) error {
	if _, ok := endpoint.(relayEndpoint); ok {
		bind.mu.Lock()
		carrier := bind.relay
		bind.mu.Unlock()
		if carrier == nil {
			return net.ErrClosed
		}
		return carrier.send(buffers)
	}
	return bind.inner.Send(buffers, endpoint)
}
func (bind *sharedUDPBind) ParseEndpoint(value string) (conn.Endpoint, error) {
	if value == relayPeerAddr.String() {
		return relayEndpoint{}, nil
	}
	return bind.inner.ParseEndpoint(value)
}
func (bind *sharedUDPBind) BatchSize() int { return bind.inner.BatchSize() }

func (bind *sharedUDPBind) BindSocketToInterface4(interfaceIndex uint32, blackhole bool) error {
	interfaceBinder, ok := bind.inner.(conn.BindSocketToInterface)
	if !ok {
		return errors.New("wrapped WireGuard bind cannot select an IPv4 interface")
	}
	return interfaceBinder.BindSocketToInterface4(interfaceIndex, blackhole)
}

func (bind *sharedUDPBind) BindSocketToInterface6(interfaceIndex uint32, blackhole bool) error {
	interfaceBinder, ok := bind.inner.(conn.BindSocketToInterface)
	if !ok {
		return errors.New("wrapped WireGuard bind cannot select an IPv6 interface")
	}
	return interfaceBinder.BindSocketToInterface6(interfaceIndex, blackhole)
}

// ExchangeSTUNBinding uses the WireGuard Bind for both transmit and receive;
// it never creates a second UDP socket.
func (bind *sharedUDPBind) ExchangeSTUNBinding(ctx context.Context, server string) (netip.AddrPort, error) {
	if bind == nil || bind.inner == nil || ctx == nil {
		return netip.AddrPort{}, errors.New("STUN bind or context is unavailable")
	}
	bind.mu.Lock()
	closed := bind.closed
	generation := bind.generation
	select {
	case <-closed:
		bind.mu.Unlock()
		return netip.AddrPort{}, errSTUNBindClosed
	default:
	}
	if !bind.open {
		bind.mu.Unlock()
		return netip.AddrPort{}, errSTUNBindNotOpen
	}
	bind.mu.Unlock()
	serverEndpoint, err := netip.ParseAddrPort(server)
	if err != nil || !serverEndpoint.Addr().Is4() || serverEndpoint.Port() == 0 {
		return netip.AddrPort{}, errors.New("STUN server must be a numeric IPv4 endpoint")
	}
	endpoint, err := bind.inner.ParseEndpoint(serverEndpoint.String())
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("parse STUN server endpoint: %w", err)
	}
	var transactionID [12]byte
	if _, err := rand.Read(transactionID[:]); err != nil {
		return netip.AddrPort{}, fmt.Errorf("generate STUN transaction ID: %w", err)
	}
	transaction := &pendingSTUNTransaction{expectedSource: endpoint.DstToString(), generation: generation, response: make(chan []byte, 1)}
	bind.mu.Lock()
	select {
	case <-closed:
		bind.mu.Unlock()
		return netip.AddrPort{}, errSTUNBindClosed
	default:
	}
	if !bind.open {
		bind.mu.Unlock()
		return netip.AddrPort{}, errSTUNBindNotOpen
	}
	if _, exists := bind.pending[transactionID]; exists {
		bind.mu.Unlock()
		return netip.AddrPort{}, errSTUNTransactionInUse
	}
	bind.pending[transactionID] = transaction
	bind.mu.Unlock()
	defer func() {
		bind.mu.Lock()
		if bind.pending[transactionID] == transaction {
			delete(bind.pending, transactionID)
		}
		bind.mu.Unlock()
	}()
	if err := bind.inner.Send([][]byte{makeSTUNBindingRequest(transactionID)}, endpoint); err != nil {
		return netip.AddrPort{}, fmt.Errorf("send STUN Binding Request on WireGuard UDP bind: %w", err)
	}
	select {
	case packet := <-transaction.response:
		return parseSTUNBindingResponse(packet, transactionID)
	case <-ctx.Done():
		return netip.AddrPort{}, ctx.Err()
	case <-closed:
		return netip.AddrPort{}, errSTUNBindClosed
	}
}

func (bind *sharedUDPBind) dispatchSTUNResponse(generation uint64, packet []byte, source string) bool {
	transactionID, ok := stunBindingResponseTransactionID(packet)
	if !ok {
		return false
	}
	bind.mu.Lock()
	transaction := bind.pending[transactionID]
	if transaction == nil || transaction.generation != generation || transaction.expectedSource != source {
		bind.mu.Unlock()
		return false
	}
	copyOfPacket := append([]byte(nil), packet...)
	bind.mu.Unlock()
	select {
	case transaction.response <- copyOfPacket:
	default:
	}
	return true
}

func makeSTUNBindingRequest(transactionID [12]byte) []byte {
	request := make([]byte, 20)
	binary.BigEndian.PutUint16(request[0:2], 0x0001)
	binary.BigEndian.PutUint32(request[4:8], stunMagicCookie)
	copy(request[8:20], transactionID[:])
	return request
}

func stunBindingResponseTransactionID(packet []byte) ([12]byte, bool) {
	var transactionID [12]byte
	if len(packet) < 20 || packet[0]&0xC0 != 0 ||
		(binary.BigEndian.Uint16(packet[0:2]) != 0x0101 && binary.BigEndian.Uint16(packet[0:2]) != 0x0111) ||
		binary.BigEndian.Uint32(packet[4:8]) != stunMagicCookie {
		return transactionID, false
	}
	messageLength := int(binary.BigEndian.Uint16(packet[2:4]))
	if messageLength%4 != 0 || messageLength != len(packet)-20 {
		return transactionID, false
	}
	copy(transactionID[:], packet[8:20])
	return transactionID, true
}

func parseSTUNBindingResponse(packet []byte, expectedTransactionID [12]byte) (netip.AddrPort, error) {
	transactionID, ok := stunBindingResponseTransactionID(packet)
	if !ok || transactionID != expectedTransactionID {
		return netip.AddrPort{}, errSTUNResponseInvalid
	}
	messageType := binary.BigEndian.Uint16(packet[0:2])
	if messageType == 0x0111 {
		return netip.AddrPort{}, errSTUNServerRejected
	}
	if messageType != 0x0101 {
		return netip.AddrPort{}, errSTUNResponseInvalid
	}
	var mapped, xorMapped netip.AddrPort
	for offset := 20; offset < len(packet); {
		if offset+4 > len(packet) {
			return netip.AddrPort{}, errSTUNResponseInvalid
		}
		attributeType := binary.BigEndian.Uint16(packet[offset : offset+2])
		attributeLength := int(binary.BigEndian.Uint16(packet[offset+2 : offset+4]))
		valueStart := offset + 4
		valueEnd := valueStart + attributeLength
		paddedEnd := valueStart + ((attributeLength + 3) &^ 3)
		if valueEnd > len(packet) || paddedEnd > len(packet) {
			return netip.AddrPort{}, errSTUNResponseInvalid
		}
		if attributeType == 0x0001 || attributeType == 0x0020 {
			endpoint, valid := parseSTUNIPv4AddressAttribute(packet[valueStart:valueEnd], attributeType == 0x0020)
			if !valid {
				return netip.AddrPort{}, errSTUNResponseInvalid
			}
			if attributeType == 0x0020 {
				xorMapped = endpoint
			} else {
				mapped = endpoint
			}
		}
		offset = paddedEnd
	}
	if xorMapped.IsValid() {
		mapped = xorMapped
	}
	if !mapped.IsValid() || !isUsableLocalIPv4(mapped.Addr()) || mapped.Port() == 0 {
		return netip.AddrPort{}, errSTUNResponseInvalid
	}
	return mapped, nil
}

func parseSTUNIPv4AddressAttribute(value []byte, xor bool) (netip.AddrPort, bool) {
	if len(value) != 8 || value[0] != 0 || value[1] != 1 {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(value[2:4])
	address := [4]byte{value[4], value[5], value[6], value[7]}
	if xor {
		port ^= uint16(stunMagicCookie >> 16)
		var cookie [4]byte
		binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)
		for index := range address {
			address[index] ^= cookie[index]
		}
	}
	return netip.AddrPortFrom(netip.AddrFrom4(address), port), true
}
