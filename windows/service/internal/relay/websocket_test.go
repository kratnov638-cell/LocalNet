package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWebSocketRelayDeliversContinuousDuplexAndSupportsLegacyPeer(t *testing.T) {
	host, phone := Token{12}, Token{13}
	pair, err := NewLimitedHTTPPair(host, phone, 160000)
	if err != nil {
		t.Fatal(err)
	}
	edge := httptest.NewTLSServer(pair)
	defer edge.Close()
	roots := x509.NewCertPool()
	roots.AddCert(edge.Certificate())
	config := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if conn, err := dialWebSocket(ctx, edge.URL, host, nil, nil); err == nil {
		_ = conn.Close()
		t.Fatal("untrusted relay certificate accepted")
	}
	if _, err := dialWebSocket(ctx, edge.URL, Token{14}, nil, config); !errors.Is(err, ErrAuthorization) {
		t.Fatalf("unassigned token: %v", err)
	}
	left, err := dialWebSocket(ctx, edge.URL, host, nil, config)
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	right, err := dialWebSocket(ctx, edge.URL, phone, nil, config)
	if err != nil {
		t.Fatal(err)
	}
	defer right.Close()
	if conn, err := dialWebSocket(ctx, edge.URL, host, nil, config); err == nil {
		_ = conn.Close()
		t.Fatal("two consumers accepted for one role")
	}
	var buf [MaxDatagram]byte
	for i := 0; i < 32; i++ {
		payload := bytes.Repeat([]byte{byte(i), 0x6c}, 700)
		for _, streams := range [][2]*WSStream{{left, right}, {right, left}} {
			if err := streams[0].Send(payload); err != nil {
				t.Fatal(err)
			}
			n, err := streams[1].Receive(buf[:])
			if err != nil || !bytes.Equal(buf[:n], payload) {
				t.Fatalf("frame %d: n=%d err=%v", i, n, err)
			}
		}
	}
	_ = right.Close()
	for pair.polling[1].Load() {
		select {
		case <-ctx.Done():
			t.Fatal("role was not released on close")
		case <-time.After(5 * time.Millisecond):
		}
	}
	legacy, err := dialHTTPWithTransport(ctx, edge.URL, phone, nil, config)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	if err := left.Send([]byte("mixed")); err != nil {
		t.Fatal(err)
	}
	if n, err := legacy.Receive(buf[:]); err != nil || string(buf[:n]) != "mixed" {
		t.Fatalf("new-to-legacy failed: %v", err)
	}
	if err := legacy.Send([]byte("return")); err != nil {
		t.Fatal(err)
	}
	if n, err := left.Receive(buf[:]); err != nil || string(buf[:n]) != "return" {
		t.Fatalf("legacy-to-new failed: %v", err)
	}
}

func TestWebSocketRelayFallbackOnlyOnUnsupportedEndpoint(t *testing.T) {
	for _, tc := range []struct {
		code     int
		fallback bool
	}{
		{http.StatusNotFound, true}, {http.StatusUnauthorized, false}, {http.StatusTemporaryRedirect, false}, {http.StatusServiceUnavailable, false},
	} {
		edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://127.0.0.1:1/unexpected")
			w.WriteHeader(tc.code)
		}))
		roots := x509.NewCertPool()
		roots.AddCert(edge.Certificate())
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := dialWebSocket(ctx, edge.URL, Token{1}, nil, &tls.Config{RootCAs: roots})
		cancel()
		edge.Close()
		if errors.Is(err, ErrWebSocketUnavailable) != tc.fallback {
			t.Fatalf("status %d fallback: %v", tc.code, err)
		}
	}
}

func TestRelaySocketHeartbeatCancelsConnectionWithoutGivingUpOnSlowHealthyPing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	stopped := make(chan struct{})
	first := make(chan struct{})
	release := make(chan struct{})
	second := make(chan struct{})
	loopDone := make(chan struct{})
	calls := 0
	go func() {
		defer close(loopDone)
		relaySocketHeartbeat(ctx, func() { close(stopped); cancel() }, func(pingCtx context.Context) error {
			calls++
			if calls == 1 {
				close(first)
				select {
				case <-release:
					return nil
				case <-pingCtx.Done():
					return pingCtx.Err()
				}
			}
			close(second)
			return errors.New("test socket failure")
		}, 0, 5*time.Millisecond)
	}()
	wait := func(signal <-chan struct{}, label string) {
		t.Helper()
		select {
		case <-signal:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for " + label)
		}
	}
	wait(first, "first ping")
	select {
	case <-stopped:
		t.Fatal("connection canceled during healthy ping")
	default:
	}
	close(release)
	wait(second, "second ping")
	wait(stopped, "cancellation after failed ping")
	wait(loopDone, "heartbeat exit")
}
