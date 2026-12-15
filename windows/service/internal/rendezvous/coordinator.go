// Package rendezvous implements the experimental one-pair LocalNet UDP
// coordinator. It exchanges observed endpoint addresses, never VPN payloads.
package rendezvous

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"
)

type Token [32]byte

const (
	size         = 88
	hello        = 1
	challenge    = 2
	confirm      = 3
	result       = 4
	challengeTTL = 8 * time.Second
	endpointTTL  = 12 * time.Second
)

var ErrPeerUnavailable = errors.New("no fresh peer endpoint at LocalNet coordinator")

type frame [size]byte

func newFrame(op, role byte, nonce []byte) frame {
	var f frame
	copy(f[:4], "LNC\x01")
	f[4], f[5] = op, role
	copy(f[8:24], nonce)
	return f
}
func (f *frame) sign(token Token) {
	mac := digest(token, "localnet-rendezvous-frame-v1", f[:56])
	copy(f[56:], mac)
}
func (f *frame) valid(role byte, token Token) bool {
	return string(f[:4]) == "LNC\x01" && f[5] == role && f[6] == 0 && f[7] == 0 &&
		hmac.Equal(f[56:], digest(token, "localnet-rendezvous-frame-v1", f[:56]))
}
func digest(token Token, domain string, data []byte) []byte {
	mac := hmac.New(sha256.New, token[:])
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}
func validEndpoint(addr netip.AddrPort) bool {
	return addr.IsValid() && addr.Port() != 0 && addr.Addr().Is4() &&
		(addr.Addr().IsGlobalUnicast() || addr.Addr().IsLoopback()) && !addr.Addr().IsLinkLocalUnicast() &&
		addr.Addr().As4()[0] != 0 && addr.Addr().As4()[0] < 240
}
func putEndpoint(data []byte, addr netip.AddrPort) {
	a := addr.Addr().As4()
	copy(data[:4], a[:])
	binary.BigEndian.PutUint16(data[4:6], addr.Port())
}
func readEndpoint(data []byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(data[:4])), binary.BigEndian.Uint16(data[4:6]))
}

type lease struct {
	endpoint netip.AddrPort
	verified time.Time
	issued   uint64
	nonce    [16]byte
}
type Coordinator struct {
	keys      [2]Token
	cookieKey Token
	leases    [2]lease // Owned by the serving goroutine.
}

func New(host, phone Token) (*Coordinator, error) {
	if host == (Token{}) || phone == (Token{}) || host == phone {
		return nil, errors.New("coordinator requires distinct nonzero role tokens")
	}
	c := &Coordinator{keys: [2]Token{host, phone}}
	if _, err := rand.Read(c.cookieKey[:]); err != nil {
		return nil, err
	}
	return c, nil
}
func (c *Coordinator) cookie(f *frame, src netip.AddrPort, issued uint64) (cookie [32]byte) {
	var context [31]byte
	context[0] = f[5]
	copy(context[1:17], f[8:24])
	binary.BigEndian.PutUint64(context[17:25], issued)
	putEndpoint(context[25:], src)
	binary.BigEndian.PutUint64(cookie[:8], issued)
	copy(cookie[8:], digest(c.cookieKey, "localnet-rendezvous-source-v1", context[:])[:24])
	return
}

// handle validates authorization and challenges an address before publishing it.
// It never sends more bytes than it received and never forwards datagrams.
func (c *Coordinator) handle(in frame, from netip.AddrPort, now time.Time) (frame, bool) {
	if !validEndpoint(from) || in[5] > 1 || (in[4] != hello && in[4] != confirm) {
		return frame{}, false
	}
	role := in[5]
	key := c.keys[role]
	if !in.valid(role, key) {
		return frame{}, false
	}
	issued := uint64(now.UnixMilli())
	var out frame
	switch in[4] {
	case hello:
		out = newFrame(challenge, role, in[8:24])
		cookie := c.cookie(&in, from, issued)
		copy(out[24:56], cookie[:])
	case confirm:
		since := binary.BigEndian.Uint64(in[24:32])
		if since > issued || issued-since > uint64(challengeTTL.Milliseconds()) {
			return frame{}, false
		}
		expected := c.cookie(&in, from, since)
		if !hmac.Equal(in[24:56], expected[:]) {
			return frame{}, false
		}
		local := c.leases[role]
		nonce := [16]byte(in[8:24])
		if since < local.issued || (since == local.issued && local.nonce != nonce) {
			return frame{}, false
		}
		if local.nonce != nonce || !local.endpoint.IsValid() {
			c.leases[role] = lease{endpoint: from, verified: now, issued: since, nonce: nonce}
		}
		out = newFrame(result, role, in[8:24])
		peer := c.leases[role^1]
		if peer.endpoint != from && peer.endpoint.IsValid() && now.Sub(peer.verified) < endpointTTL {
			putEndpoint(out[24:30], peer.endpoint)
		}
	}
	out.sign(key)
	return out, true
}

// Serve owns conn until it returns, including closing it on cancellation.
func (c *Coordinator) Serve(ctx context.Context, conn *net.UDPConn) error {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var raw [size + 1]byte
	for {
		n, src, err := conn.ReadFromUDPAddrPort(raw[:])
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if n != size {
			continue
		}
		if out, ok := c.handle(frame(raw[:size]), src, time.Now()); ok {
			if _, err := conn.WriteToUDPAddrPort(out[:], src); err != nil && !errors.Is(err, net.ErrClosed) {
				// Drop a failed UDP response. One peer must not stop the coordinator.
				continue
			}
		}
	}
}
