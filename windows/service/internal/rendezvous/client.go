package rendezvous

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"time"
)

// RoundTrip sends one datagram and returns only a reply accepted by match.
// Implementations must also require that the reply came from the coordinator.
type RoundTrip func(ctx context.Context, request []byte, match func([]byte) bool) ([]byte, error)

// ExchangeVia is the shared-socket version used by transports that already
// own their UDP receive loop (for example the Windows WireGuard Bind).
func ExchangeVia(ctx context.Context, role byte, token Token, roundTrip RoundTrip) (netip.AddrPort, error) {
	if role > 1 || token == (Token{}) || roundTrip == nil {
		return netip.AddrPort{}, errors.New("invalid coordinator configuration")
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return netip.AddrPort{}, err
		}
		turn, stop := context.WithTimeout(ctx, 300*time.Millisecond)
		endpoint, err := probe(turn, role, token, nonce, roundTrip)
		stop()
		if endpoint.IsValid() {
			return endpoint, nil
		}
		if err != nil && !errors.Is(err, context.DeadlineExceeded) && !isTimeout(err) {
			return netip.AddrPort{}, err
		}
		timer := time.NewTimer(160 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return netip.AddrPort{}, ctx.Err()
	}
	return netip.AddrPort{}, ErrPeerUnavailable
}
func probe(ctx context.Context, role byte, token Token, nonce [16]byte, roundTrip RoundTrip) (netip.AddrPort, error) {
	request := func(out frame, op byte) (frame, error) {
		out.sign(token)
		match := func(b []byte) bool {
			if len(b) != size {
				return false
			}
			in := frame(b)
			return in[4] == op && [16]byte(in[8:24]) == nonce && in.valid(role, token)
		}
		response, err := roundTrip(ctx, out[:], match)
		if err != nil {
			return frame{}, err
		}
		if !match(response) {
			return frame{}, errors.New("invalid LocalNet coordinator reply")
		}
		return frame(response), nil
	}
	in, err := request(newFrame(hello, role, nonce[:]), challenge)
	if err != nil {
		return netip.AddrPort{}, err
	}
	out := newFrame(confirm, role, nonce[:])
	copy(out[24:56], in[24:56])
	in, err = request(out, result)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if peer := readEndpoint(in[24:30]); validEndpoint(peer) {
		return peer, nil
	}
	return netip.AddrPort{}, nil
}

// Exchange uses the supplied UDP socket for both directions. The caller must
// keep it open for later peer probes so the NAT mapping stays the same.
func Exchange(ctx context.Context, conn *net.UDPConn, server netip.AddrPort, role byte, token Token) (netip.AddrPort, error) {
	if conn == nil || !validEndpoint(server) {
		return netip.AddrPort{}, errors.New("invalid coordinator endpoint")
	}
	defer conn.SetDeadline(time.Time{})
	return ExchangeVia(ctx, role, token, func(ctx context.Context, request []byte, match func([]byte) bool) ([]byte, error) {
		deadline, _ := ctx.Deadline()
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
		if _, err := conn.WriteToUDPAddrPort(request, server); err != nil {
			return nil, err
		}
		var raw [size + 1]byte
		for {
			n, from, err := conn.ReadFromUDPAddrPort(raw[:])
			if err != nil {
				return nil, err
			}
			if from == server && match(raw[:n]) {
				return raw[:n], nil
			}
		}
	})
}
func isTimeout(err error) bool {
	var e net.Error
	return errors.As(err, &e) && e.Timeout()
}

// Check verifies an authorized round trip without publishing a peer.
// It deliberately stops after the server's signed challenge.
func Check(ctx context.Context, socket *net.UDPConn, server netip.AddrPort, role byte, token Token) error {
	if socket == nil || !validEndpoint(server) || role > 1 || token == (Token{}) {
		return errors.New("invalid coordinator check settings")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	defer socket.SetDeadline(time.Time{})
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	packet := newFrame(hello, role, nonce[:])
	packet.sign(token)
	deadline, _ := ctx.Deadline()
	for ctx.Err() == nil {
		slice := time.Now().Add(350 * time.Millisecond)
		if deadline.Before(slice) {
			slice = deadline
		}
		if err := socket.SetDeadline(slice); err != nil {
			return err
		}
		if _, err := socket.WriteToUDPAddrPort(packet[:], server); err != nil {
			return err
		}
		var raw [size + 1]byte
		for {
			n, from, err := socket.ReadFromUDPAddrPort(raw[:])
			if err != nil {
				if isTimeout(err) {
					break
				}
				return err
			}
			if n != size || from != server {
				continue
			}
			f := frame(raw[:size])
			if f[4] == challenge && [16]byte(f[8:24]) == nonce && f.valid(role, token) {
				return nil
			}
		}
	}
	return errors.Join(errors.New("no authenticated UDP challenge from LocalNet coordinator"), ctx.Err())
}
