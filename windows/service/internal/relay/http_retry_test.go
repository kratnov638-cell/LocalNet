package relay

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPRelayRecoversBothDirectionsWithoutReconnect(t *testing.T) {
	host, phone := Token{11}, Token{12}
	pair, err := NewHTTPPair(host, phone)
	if err != nil {
		t.Fatal(err)
	}
	var posts, gets, heads atomic.Int32
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			heads.Add(1)
		case http.MethodPost:
			if posts.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		case http.MethodGet:
			if gets.Add(1) == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
		}
		pair.ServeHTTP(w, r)
	}))
	defer edge.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	hostStream, err := DialHTTP(ctx, edge.URL, host)
	if err != nil {
		t.Fatal(err)
	}
	defer hostStream.Close()
	phoneStream, err := DialHTTP(ctx, edge.URL, phone)
	if err != nil {
		t.Fatal(err)
	}
	defer phoneStream.Close()
	for i := 0; i < 16; i++ {
		payload := bytes.Repeat([]byte{byte(i), 0x7f}, 700)
		for _, pair := range [][2]*HTTPStream{{hostStream, phoneStream}, {phoneStream, hostStream}} {
			if err := pair[0].Send(payload); err != nil {
				t.Fatal(err)
			}
			var buf [MaxDatagram]byte
			n, err := pair[1].Receive(buf[:])
			if err != nil || !bytes.Equal(buf[:n], payload) {
				t.Fatalf("packet %d: n=%d err=%v", i, n, err)
			}
		}
	}
	if heads.Load() != 2 || posts.Load() != 33 || gets.Load() != 33 {
		t.Fatalf("expected two initial authorizations and one retry each: HEAD=%d POST=%d GET=%d", heads.Load(), posts.Load(), gets.Load())
	}
}

func TestHTTPRelayDoesNotReplayAmbiguousSendOrRetryAuthFailure(t *testing.T) {
	var posts, gets atomic.Int32
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPost:
			posts.Add(1)
			w.WriteHeader(http.StatusGatewayTimeout)
		case http.MethodGet:
			gets.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer edge.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	stream, err := DialHTTP(ctx, edge.URL, Token{1})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err = stream.Send([]byte{0x42}); !errors.Is(err, ErrHTTPDatagramDropped) || posts.Load() != 1 {
		t.Fatalf("ambiguous POST: requests=%d error=%v", posts.Load(), err)
	}
	if _, err = stream.Receive(make([]byte, MaxDatagram)); err == nil || gets.Load() != 1 {
		t.Fatalf("unauthorized GET: requests=%d error=%v", gets.Load(), err)
	}
}

func TestHTTPRelayRetryStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	attempts := 0
	err := retryHTTPRelay(ctx, func() error {
		attempts++
		cancel()
		return errHTTPRetry
	})
	if !errors.Is(err, context.Canceled) || attempts != 1 {
		t.Fatalf("cancellation not honored: attempts=%d err=%v", attempts, err)
	}
}
