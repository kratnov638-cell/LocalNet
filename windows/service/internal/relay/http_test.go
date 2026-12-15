package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHTTPRelayLoopback(t *testing.T) {
	var host, phone, wrong Token
	host[0], phone[0], wrong[0] = 4, 5, 6
	relay, err := NewHTTPPair(host, phone)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(relay)
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := DialHTTP(ctx, server.URL, wrong); err == nil {
		t.Fatal("unassigned token accepted")
	}
	if _, err := DialHTTP(ctx, "http://example.test", host); err == nil {
		t.Fatal("non-loopback cleartext URL accepted")
	}
	for _, token := range []Token{host, phone} {
		h, err := DialHTTP(ctx, server.URL, token)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
	}
	left, err := DialHTTP(ctx, server.URL, host)
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	right, err := DialHTTP(ctx, server.URL, phone)
	if err != nil {
		t.Fatal(err)
	}
	defer right.Close()
	for _, x := range []struct {
		send, recv *HTTPStream
		bytes      []byte
	}{
		{left, right, bytes.Repeat([]byte{0xfc, 0xb7}, MaxDatagram/2)},
		{right, left, []byte{7, 0, 66}},
	} {
		if err := x.send.Send(x.bytes); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, MaxDatagram)
		n, err := x.recv.Receive(buf)
		if err != nil || !bytes.Equal(buf[:n], x.bytes) {
			t.Fatalf("HTTP relay frame differs: length=%d err=%v", n, err)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, server.URL+HTTPPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %x", phone))
	req.Header.Set("Origin", "https://different.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("browser cross-origin accepted: %d", resp.StatusCode)
	}
}

func TestHostedHTTPSRelayWithVerifiedCertificatesAndPayloadLimit(t *testing.T) {
	host, phone := Token{1}, Token{2}
	pair, err := NewLimitedHTTPPair(host, phone, 5)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(pair)
	defer server.Close()
	if ValidateHTTPSOrigin("https://old-test.trycloudflare.com/") ||
		ValidateHTTPSOrigin("http://127.0.0.1:8769") ||
		ValidateHTTPSOrigin("https://relay.example/path") ||
		ValidateHTTPSOrigin("https://relay.example/?") {
		t.Fatal("unsafe or retired hosted relay origin was accepted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dialer := &net.Dialer{Timeout: time.Second}
	if stream, err := DialHTTPSBound(ctx, server.URL, host, dialer); err == nil {
		stream.Close()
		t.Fatal("untrusted HTTPS certificate was accepted")
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	config := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	left, err := dialHTTPWithTransport(ctx, server.URL, host, dialer.DialContext, config)
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	right, err := dialHTTPWithTransport(ctx, server.URL, phone, dialer.DialContext, config)
	if err != nil {
		t.Fatal(err)
	}
	defer right.Close()
	for i, p := range [][2]*HTTPStream{{left, right}, {right, left}} {
		message := []byte{byte(i), 34}
		if err := p[0].Send(message); err != nil {
			t.Fatal(err)
		}
		var buf [8]byte
		n, err := p[1].Receive(buf[:])
		if err != nil || !bytes.Equal(buf[:n], message) {
			t.Fatalf("HTTPS payload wrong: %v", err)
		}
	}
	if err := right.Send([]byte{9, 9}); err == nil {
		t.Fatal("relay allowed payload above the pilot budget")
	}
	if err := right.Send([]byte{9}); err != nil {
		t.Fatal("rejected packet used traffic budget")
	}
}

func TestHostedHTTPSRelayNeverFollowsRedirectWithCredentials(t *testing.T) {
	host := Token{1}
	leaked := make(chan string, 1)
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked <- r.Header.Get("Authorization")
	}))
	defer destination.Close()
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusTemporaryRedirect)
	}))
	defer edge.Close()
	roots := x509.NewCertPool()
	roots.AddCert(edge.Certificate())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if stream, err := dialHTTPWithTransport(ctx, edge.URL, host, nil, &tls.Config{RootCAs: roots}); err == nil {
		stream.Close()
		t.Fatal("redirecting relay was accepted")
	}
	select {
	case <-leaked:
		t.Fatal("relay followed an external redirect")
	default:
	}
}
