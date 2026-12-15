package relay

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestDirectSignalOwnPairTLS(t *testing.T) {
	hostKey, phoneKey := Token{52}, Token{53}
	pair, err := NewLimitedHTTPPair(hostKey, phoneKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	edge := httptest.NewTLSServer(pair)
	defer edge.Close()
	host, err := newDirectClient(edge.URL, hostKey, edge.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	phone, err := newDirectClient(edge.URL, phoneKey, edge.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	defer phone.Close()
	a := netip.MustParseAddrPort("1.2.3.4:29000")
	b := netip.MustParseAddrPort("4.3.2.1:29001")
	ctx := context.Background()
	if _, err := host.Exchange(ctx, a); !errors.Is(err, ErrNoDirectCandidate) {
		t.Fatalf("first role got a candidate: %v", err)
	}
	if got, err := phone.Exchange(ctx, b); err != nil || got != a {
		t.Fatalf("phone candidate: %v %v", got, err)
	}
	if _, err := phone.Exchange(ctx, b); !errors.Is(err, ErrNoDirectCandidate) {
		t.Fatalf("expected rate limit, got %v", err)
	}
	pair.direct.mu.Lock()
	pair.direct.slots[0].updated = time.Now().Add(-time.Second)
	pair.direct.mu.Unlock()
	if got, err := host.Exchange(ctx, a); err != nil || got != b {
		t.Fatalf("host candidate: %v %v", got, err)
	}
	if pair.accepted.Load() != 0 {
		t.Fatal("signaling consumed VPN relay payload budget")
	}
	unknown, err := newDirectClient(edge.URL, Token{87}, edge.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unknown.Exchange(ctx, a); !errors.Is(err, ErrAuthorization) {
		t.Fatalf("accepted unknown role: %v", err)
	}
	untrusted, err := newDirectClient(edge.URL, hostKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := untrusted.Exchange(ctx, a); err == nil {
		t.Fatal("untrusted TLS accepted")
	}
	for _, input := range []string{"127.0.0.1:321", "10.77.0.1:47989", "100.64.1.1:123", "192.0.2.1:5", "[::1]:44", "1.2.3.4:0", strings.Repeat("x", 33)} {
		req, err := http.NewRequest(http.MethodPost, edge.URL+DirectPath, strings.NewReader(input))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", pair.keys[0])
		r, err := edge.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid candidate accepted: %s (%d)", input, r.StatusCode)
		}
	}
}

func TestDirectSignalDoesNotReturnStaleOrSelfCandidate(t *testing.T) {
	var p directPair
	now := time.Now()
	a := netip.MustParseAddrPort("1.2.3.4:333")
	b := netip.MustParseAddrPort("4.3.2.1:444")
	if _, code := p.swap(0, a, now); code != http.StatusNoContent {
		t.Fatal(code)
	}
	if _, code := p.swap(1, a, now); code != http.StatusNoContent {
		t.Fatal(code)
	}
	if _, code := p.swap(1, b, now.Add(directTTL)); code != http.StatusNoContent {
		t.Fatal(code)
	}
}
