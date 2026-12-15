package relay

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/coder/websocket"
)

const WebSocketPath = "/localnet/v2/socket"

func (p *HTTPPair) serveWebSocket(w http.ResponseWriter, r *http.Request, role int) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !p.polling[role].CompareAndSwap(false, true) {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	defer p.polling[role].Store(false)
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(MaxDatagram)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		defer cancel()
		for {
			kind, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			if kind != websocket.MessageBinary || len(data) < 1 || len(data) > MaxDatagram {
				_ = conn.Close(websocket.StatusUnsupportedData, "invalid datagram")
				return
			}
			if !p.acceptPayload(len(data)) {
				_ = conn.Close(websocket.StatusPolicyViolation, "relay limit")
				return
			}
			p.queuePacket(role, data)
		}
	}()
	// Ping waits for a Pong. Do not pause forwarding while a slow link answers.
	go relaySocketHeartbeat(ctx, cancel, conn.Ping, role, 20*time.Second)
	for {
		select {
		case <-ctx.Done():
			return
		case packet := <-p.inbox[role]:
			if time.Now().After(packet.expires) {
				continue
			}
			write, done := context.WithTimeout(ctx, 5*time.Second)
			err := conn.Write(write, websocket.MessageBinary, packet.data)
			done()
			if err != nil {
				return
			}
		}
	}
}

func relaySocketHeartbeat(ctx context.Context, stop context.CancelFunc, ping func(context.Context) error, role int, interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	label := "windows"
	if role == 1 {
		label = "android"
	}
	var lastLog time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			start := time.Now()
			check, done := context.WithTimeout(ctx, 6*time.Second)
			err := ping(check)
			done()
			if err != nil {
				stop()
				return
			}
			if time.Since(lastLog) >= time.Minute {
				log.Printf("LocalNet relay WebSocket RTT role=%s ms=%d", label, time.Since(start).Milliseconds())
				lastLog = time.Now()
			}
		}
	}
}

var ErrWebSocketUnavailable = errors.New("web relay WebSocket not available")

type WSStream struct {
	conn      *websocket.Conn
	ctx       context.Context
	cancel    context.CancelFunc
	transport *http.Transport
}

func DialWebSocketBound(ctx context.Context, address string, token Token, dialer *net.Dialer) (*WSStream, error) {
	if !ValidateHTTPSOrigin(address) || dialer == nil {
		return nil, errors.New("LocalNet WebSocket requires HTTPS and a bound dialer")
	}
	return dialWebSocket(ctx, address, token, func(ctx context.Context, _ string, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp4", addr)
	}, nil)
}

func dialWebSocket(ctx context.Context, address string, token Token, dial func(context.Context, string, string) (net.Conn, error), tlsConfig *tls.Config) (*WSStream, error) {
	if !ValidateHTTPSOrigin(address) || token == (Token{}) {
		return nil, ErrAuthorization
	}
	u, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	u.Scheme, u.Path = "wss", WebSocketPath
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if dial != nil {
		transport.DialContext = dial
	}
	transport.TLSClientConfig = tlsConfig
	// WebSocket upgrades use HTTP/1.1 at the edge.
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetHTTP1(true)
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	header := make(http.Header)
	header.Set("Authorization", "Bearer "+hex.EncodeToString(token[:]))
	check, done := context.WithTimeout(ctx, 5*time.Second)
	defer done()
	conn, resp, err := websocket.Dial(check, u.String(), &websocket.DialOptions{HTTPClient: client, HTTPHeader: header, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		transport.CloseIdleConnections()
		if resp != nil {
			switch resp.StatusCode {
			case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented, http.StatusUpgradeRequired:
				return nil, ErrWebSocketUnavailable
			case http.StatusUnauthorized, http.StatusForbidden:
				return nil, ErrAuthorization
			}
		}
		// Don't expose error bodies, credentials, or request details at the service boundary.
		return nil, errors.New("secure relay WebSocket connection failed")
	}
	conn.SetReadLimit(MaxDatagram)
	ctx, cancel := context.WithCancel(ctx)
	return &WSStream{conn: conn, ctx: ctx, cancel: cancel, transport: transport}, nil
}

func (s *WSStream) Send(data []byte) error {
	if len(data) < 1 || len(data) > MaxDatagram {
		return ErrFrameSize
	}
	ctx, done := context.WithTimeout(s.ctx, 5*time.Second)
	defer done()
	return s.conn.Write(ctx, websocket.MessageBinary, data)
}

func (s *WSStream) Receive(dst []byte) (int, error) {
	kind, data, err := s.conn.Read(s.ctx)
	if err != nil {
		return 0, err
	}
	if kind != websocket.MessageBinary || len(data) < 1 || len(data) > MaxDatagram || len(data) > len(dst) {
		return 0, ErrFrameSize
	}
	return copy(dst, data), nil
}

func (s *WSStream) Heartbeat(ctx context.Context) {
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			check, done := context.WithTimeout(ctx, 6*time.Second)
			err := s.conn.Ping(check)
			done()
			if err != nil {
				_ = s.Close()
				return
			}
		}
	}
}
func (s *WSStream) Close() error {
	s.cancel()
	s.transport.CloseIdleConnections()
	return s.conn.CloseNow()
}
