package relay

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// DirectPath exchanges short-lived, authenticated endpoints. It never dials a
// candidate and never forwards tunnel data.
const DirectPath = "/localnet/v3/direct"
const directTTL = 12 * time.Second

type directSlot struct {
	addr    netip.AddrPort
	updated time.Time
}
type directPair struct {
	mu    sync.Mutex
	slots [2]directSlot
}

var excludedDirectNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/3"),
}

func ValidPublicCandidate(ep netip.AddrPort) bool {
	if !ep.IsValid() || ep.Port() == 0 || !ep.Addr().Is4() || !ep.Addr().IsGlobalUnicast() {
		return false
	}
	for _, prefix := range excludedDirectNetworks {
		if prefix.Contains(ep.Addr()) {
			return false
		}
	}
	return true
}

func (p *directPair) swap(role int, address netip.AddrPort, now time.Time) (netip.AddrPort, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if previous := p.slots[role]; !previous.updated.IsZero() && now.Sub(previous.updated) < 500*time.Millisecond {
		return netip.AddrPort{}, http.StatusTooManyRequests
	}
	p.slots[role] = directSlot{address, now}
	peer := p.slots[1-role]
	if !peer.addr.IsValid() || peer.addr == address || now.Sub(peer.updated) >= directTTL {
		return netip.AddrPort{}, http.StatusNoContent
	}
	return peer.addr, http.StatusOK
}

func (p *directPair) serve(w http.ResponseWriter, r *http.Request, role int) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	input, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32))
	address, parseErr := netip.ParseAddrPort(string(input))
	if err != nil || parseErr != nil || !ValidPublicCandidate(address) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	peer, status := p.swap(role, address, time.Now())
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(status)
	if status == http.StatusOK {
		_, _ = io.WriteString(w, peer.String())
	}
}

var ErrNoDirectCandidate = errors.New("no fresh direct candidate")

type DirectClient struct {
	URL   string
	token Token
	http  *http.Client
}

func NewDirectClientBound(origin string, token Token, dialer *net.Dialer) (*DirectClient, error) {
	if dialer == nil {
		return nil, errors.New("direct signaling requires a bound dialer")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp4", addr)
	}
	c, err := newDirectClient(origin, token, tr)
	if err != nil {
		tr.CloseIdleConnections()
	}
	return c, err
}

func newDirectClient(origin string, token Token, transport http.RoundTripper) (*DirectClient, error) {
	if !ValidateHTTPSOrigin(origin) || token == (Token{}) {
		return nil, ErrAuthorization
	}
	// Valid origins are bare HTTPS origins, with at most a trailing slash.
	if origin[len(origin)-1] == '/' {
		origin = origin[:len(origin)-1]
	}
	h := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &DirectClient{URL: origin + DirectPath, token: token, http: h}, nil
}

func (c *DirectClient) Close() { c.http.CloseIdleConnections() }

func (c *DirectClient) Exchange(ctx context.Context, address netip.AddrPort) (netip.AddrPort, error) {
	if !ValidPublicCandidate(address) {
		return netip.AddrPort{}, ErrNoDirectCandidate
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewBufferString(address.String()))
	if err != nil {
		return netip.AddrPort{}, err
	}
	req.Header.Set("Authorization", "Bearer "+hex.EncodeToString(c.token[:]))
	req.Header.Set("Content-Type", "text/plain")
	rsp, err := c.http.Do(req)
	if err != nil {
		return netip.AddrPort{}, errors.New("secure direct signaling request failed")
	}
	defer rsp.Body.Close()
	switch rsp.StatusCode {
	case http.StatusNoContent, http.StatusTooManyRequests, http.StatusNotFound, http.StatusMethodNotAllowed:
		return netip.AddrPort{}, ErrNoDirectCandidate
	case http.StatusUnauthorized, http.StatusForbidden:
		return netip.AddrPort{}, ErrAuthorization
	case http.StatusOK:
	default:
		return netip.AddrPort{}, errors.New("direct signaling rejected")
	}
	data, err := io.ReadAll(io.LimitReader(rsp.Body, 33))
	candidate, parseErr := netip.ParseAddrPort(string(data))
	if err != nil || len(data) > 32 || parseErr != nil || !ValidPublicCandidate(candidate) || candidate == address {
		return netip.AddrPort{}, ErrNoDirectCandidate
	}
	return candidate, nil
}
