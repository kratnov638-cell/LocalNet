package relay

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const HTTPPath = "/localnet/v1/datagram"
const httpPollTime = 12 * time.Second

type queuedPacket struct {
	data    []byte
	expires time.Time
}

// HTTPPair provides the same opaque datagram relay via ordinary HTTPS requests.
// Serve the origin only on loopback or behind an explicitly approved TLS edge.
// No cookies, redirects or browser origin are used.
type HTTPPair struct {
	keys         [2]string
	inbox        [2]chan queuedPacket
	polling      [2]atomic.Bool
	sending      [2]atomic.Bool
	payloadLimit int64
	accepted     atomic.Int64
	direct       directPair
}

func NewHTTPPair(host, phone Token) (*HTTPPair, error) {
	return NewLimitedHTTPPair(host, phone, 0)
}
func NewLimitedHTTPPair(host, phone Token, limit int64) (*HTTPPair, error) {
	if limit < 0 {
		return nil, errors.New("invalid web relay traffic limit")
	}
	if host == (Token{}) || phone == (Token{}) || host == phone {
		return nil, ErrAuthorization
	}
	return &HTTPPair{payloadLimit: limit, keys: [2]string{"Bearer " + hex.EncodeToString(host[:]), "Bearer " + hex.EncodeToString(phone[:])}, inbox: [2]chan queuedPacket{make(chan queuedPacket, 32), make(chan queuedPacket, 32)}}, nil
}

func (p *HTTPPair) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if (r.URL.Path != HTTPPath && r.URL.Path != WebSocketPath && r.URL.Path != DirectPath) || r.URL.RawQuery != "" || r.Header.Get("Origin") != "" {
		http.NotFound(w, r)
		return
	}
	auth := r.Header.Get("Authorization")
	host := subtle.ConstantTimeCompare([]byte(auth), []byte(p.keys[0]))
	phone := subtle.ConstantTimeCompare([]byte(auth), []byte(p.keys[1]))
	if host+phone != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	role := phone
	if r.URL.Path == DirectPath {
		p.direct.serve(w, r, role)
		return
	}
	if r.URL.Path == WebSocketPath {
		p.serveWebSocket(w, r, role)
		return
	}
	switch r.Method {
	case http.MethodHead:
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPost:
		if !p.sending[role].CompareAndSwap(false, true) {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		defer p.sending[role].Store(false)
		if r.ContentLength > MaxDatagram {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxDatagram))
		if err != nil || len(data) == 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !p.acceptPayload(len(data)) {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		p.queuePacket(role, data)
		w.WriteHeader(http.StatusNoContent)
	case http.MethodGet:
		if !p.polling[role].CompareAndSwap(false, true) {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		defer p.polling[role].Store(false)
		timer := time.NewTimer(httpPollTime)
		defer timer.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-timer.C:
				w.WriteHeader(http.StatusNoContent)
				return
			case packet := <-p.inbox[role]:
				if time.Now().After(packet.expires) {
					continue
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(packet.data)
				return
			}
		}
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (p *HTTPPair) acceptPayload(size int) bool {
	if p.payloadLimit == 0 {
		return true
	}
	for {
		used := p.accepted.Load()
		if int64(size) > p.payloadLimit-used {
			return false
		}
		if p.accepted.CompareAndSwap(used, used+int64(size)) {
			return true
		}
	}
}

func (p *HTTPPair) queuePacket(role int, data []byte) {
	packet := queuedPacket{data: data, expires: time.Now().Add(10 * time.Second)}
	dest := p.inbox[1-role]
	select {
	case dest <- packet:
	default:
		// Drop the oldest item instead of wedging an offline peer's queue.
		select {
		case <-dest:
		default:
		}
		select {
		case dest <- packet:
		default:
		}
	}
}

// HTTPStream uses private cleartext only over literal Windows loopback.
// Public clients use HTTPS with normal certificate and hostname validation.
type HTTPStream struct {
	url, auth string
	client    *http.Client
	ctx       context.Context
	cancel    context.CancelFunc
	send      sync.Mutex
}

func DialHTTP(ctx context.Context, address string, token Token) (*HTTPStream, error) {
	return dialHTTPWithTransport(ctx, address, token, nil, nil)
}

// ValidateHTTPSOrigin accepts an origin, never an arbitrary path, proxy or redirect.
func ValidateHTTPSOrigin(address string) bool {
	u, err := url.Parse(address)
	return err == nil && u.Scheme == "https" && u.User == nil && u.Hostname() != "" && !isRetiredQuickTunnel(u.Hostname()) &&
		(u.Path == "" || u.Path == "/") && u.RawPath == "" && u.RawQuery == "" && u.Fragment == "" && !u.ForceQuery
}

// DialHTTPSBound keeps normal certificate verification and requires the caller's
// interface-aware dialer for an explicitly configured public web relay.
func isRetiredQuickTunnel(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == "trycloudflare.com" || strings.HasSuffix(host, ".trycloudflare.com")
}

func DialHTTPSBound(ctx context.Context, address string, token Token, dialer *net.Dialer) (*HTTPStream, error) {
	if !ValidateHTTPSOrigin(address) || dialer == nil {
		return nil, errors.New("LocalNet web relay requires an HTTPS origin and a bound dialer")
	}
	return dialHTTPWithTransport(ctx, address, token, func(ctx context.Context, _ string, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp4", addr)
	}, nil)
}

func dialHTTPWithTransport(ctx context.Context, address string, token Token,
	dial func(context.Context, string, string) (net.Conn, error), tlsConfig *tls.Config) (*HTTPStream, error) {
	u, err := url.Parse(address)
	if err != nil || u.User != nil || u.Hostname() == "" || (u.Path != "" && u.Path != "/") ||
		u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || token == (Token{}) {
		return nil, errors.New("invalid LocalNet HTTP relay URL or token")
	}
	host, ipErr := netip.ParseAddr(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ipErr == nil && host == netip.MustParseAddr("127.0.0.1")) {
		return nil, errors.New("cleartext LocalNet relay limited to IPv4 loopback")
	}
	u.Path = HTTPPath
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if dial == nil {
		dial = (&net.Dialer{Timeout: 4 * time.Second}).DialContext
	}
	transport.DialContext = dial
	transport.TLSClientConfig = tlsConfig
	transport.MaxConnsPerHost = 2
	ctx, cancel := context.WithCancel(ctx)
	stream := &HTTPStream{url: u.String(), auth: "Bearer " + hex.EncodeToString(token[:]), ctx: ctx, cancel: cancel,
		client: &http.Client{Transport: transport, Timeout: 18 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	check, checkCancel := context.WithTimeout(ctx, 5*time.Second)
	defer checkCancel()
	response, err := stream.request(check, http.MethodHead, nil)
	if err != nil {
		stream.Close()
		return nil, err
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		stream.Close()
		return nil, ErrAuthorization
	}
	return stream, nil
}

func (s *HTTPStream) request(ctx context.Context, method string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, s.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", s.auth)
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	return s.client.Do(req)
}

// ErrHTTPDatagramDropped is a transient send failure. Keep the receive side
// alive: WireGuard and the protocols inside it already handle packet loss.
var ErrHTTPDatagramDropped = errors.New("HTTP relay temporarily dropped datagram")
var errHTTPRetry = errors.New("HTTP relay temporarily unavailable")

func retryableRelayStatus(code int) bool {
	switch code {
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError,
		http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func temporaryRelayIO(err error) bool {
	var network net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.As(err, &network) && network.Timeout()
}

func retryHTTPRelay(ctx context.Context, action func() error) error {
	delay := 200 * time.Millisecond
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := action()
		if attempt == 3 || !errors.Is(err, errHTTPRetry) {
			return err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		delay *= 2
	}
}

func (s *HTTPStream) Send(data []byte) error {
	if len(data) < 1 || len(data) > MaxDatagram {
		return ErrFrameSize
	}
	s.send.Lock()
	defer s.send.Unlock()
	// Bound backpressure. A timed-out POST may already have reached the relay,
	// so don't replay it after an ambiguous network error.
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	defer cancel()
	err := retryHTTPRelay(ctx, func() error {
		resp, err := s.request(ctx, http.MethodPost, data)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusNoContent:
			return nil
		case http.StatusTooManyRequests, http.StatusServiceUnavailable:
			return errHTTPRetry
		case http.StatusRequestTimeout, http.StatusInternalServerError, http.StatusBadGateway, http.StatusGatewayTimeout:
			return ErrHTTPDatagramDropped
		default:
			return errors.New("HTTP relay rejected datagram")
		}
	})
	if s.ctx.Err() == nil && (errors.Is(err, errHTTPRetry) || errors.Is(err, context.DeadlineExceeded) || temporaryRelayIO(err)) {
		return ErrHTTPDatagramDropped
	}
	return err
}

func (s *HTTPStream) Receive(dst []byte) (int, error) {
	for {
		var n int
		err := retryHTTPRelay(s.ctx, func() error {
			resp, err := s.request(s.ctx, http.MethodGet, nil)
			if err != nil {
				if temporaryRelayIO(err) {
					return errHTTPRetry
				}
				return err
			}
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusNoContent {
				return nil
			}
			if retryableRelayStatus(resp.StatusCode) {
				return errHTTPRetry
			}
			if resp.StatusCode != http.StatusOK || !strings.EqualFold(resp.Header.Get("Content-Type"), "application/octet-stream") {
				return errors.New("HTTP relay receive failed")
			}
			buf, err := io.ReadAll(io.LimitReader(resp.Body, MaxDatagram+1))
			if err != nil {
				if temporaryRelayIO(err) {
					return errHTTPRetry
				}
				return err
			}
			if len(buf) < 1 || len(buf) > MaxDatagram || len(buf) > len(dst) {
				return ErrFrameSize
			}
			n = copy(dst, buf)
			return nil
		})
		if err != nil || n != 0 {
			return n, err
		}
	}
}

func (s *HTTPStream) Heartbeat(ctx context.Context) { <-ctx.Done() }
func (s *HTTPStream) Close() error                  { s.cancel(); s.client.CloseIdleConnections(); return nil }
