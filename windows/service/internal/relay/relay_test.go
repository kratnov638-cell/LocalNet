package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTLSPairRelaysBothDirections(t *testing.T) {
	// Use a Go test certificate without disabling peer verification. No
	// Internet, external relay, or machine trust-store change is involved.
	certFixture := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer certFixture.Close()
	certificate := certFixture.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(certFixture.Certificate())
	config := &tls.Config{RootCAs: roots}
	var host, phone, other Token
	host[0], phone[0], other[0] = 1, 2, 3
	pair, err := NewPair(host, phone)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := raw.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	done := make(chan error, 1)
	go func() {
		done <- pair.Serve(ctx, tls.NewListener(raw, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}))
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(time.Second):
			t.Error("relay did not stop")
		}
	})
	for _, tc := range []struct {
		name   string
		token  Token
		config *tls.Config
	}{
		{"unassigned role", other, config},
		{"unknown CA", host, &tls.Config{RootCAs: x509.NewCertPool()}},
		{"disabled verification", host, &tls.Config{InsecureSkipVerify: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if s, err := Dial(ctx, address, tc.token, tc.config, nil); err == nil {
				_ = s.Close()
				t.Fatal("relay connection unexpectedly succeeded")
			}
		})
	}
	left, err := Dial(ctx, address, host, config, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	right, err := Dial(ctx, address, phone, config, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer right.Close()
	if err := left.Send(make([]byte, MaxDatagram+1)); !errors.Is(err, ErrFrameSize) {
		t.Fatalf("oversized frame: %v", err)
	}
	for _, direction := range []struct {
		send, recv *Stream
		payload    []byte
	}{
		{left, right, bytes.Repeat([]byte{0x9d}, MaxDatagram)},
		{right, left, []byte{0, 1, 2, 3, 4}},
	} {
		if err := direction.send.send(nil); err != nil {
			t.Fatal(err)
		}
		if err := direction.send.Send(direction.payload); err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() {
			var data [MaxDatagram]byte
			n, e := direction.recv.Receive(data[:])
			if e == nil && !bytes.Equal(data[:n], direction.payload) {
				e = io.ErrUnexpectedEOF
			}
			result <- e
		}()
		select {
		case err := <-result:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("relayed frame did not arrive")
		}
	}
}

type singleRelayConnListener struct {
	net.Listener
	first net.Conn
	fail  <-chan struct{}
	err   error
}

func (l *singleRelayConnListener) Accept() (net.Conn, error) {
	if l.first != nil {
		conn := l.first
		l.first = nil
		return conn, nil
	}
	<-l.fail
	return nil, l.err
}

func TestRelayClosesActiveStreamOnAcceptFailure(t *testing.T) {
	host, phone := Token{1}, Token{2}
	p, err := NewPair(host, phone)
	if err != nil {
		t.Fatal(err)
	}
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	fail := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	failed := errors.New("listener failed")
	l := &singleRelayConnListener{Listener: raw, first: server, fail: fail, err: failed}
	result := make(chan error, 1)
	go func() { result <- p.Serve(ctx, l) }()
	t.Cleanup(func() { close(fail) })
	hello := append(append([]byte(nil), magic[:]...), host[:]...)
	if err := writeExactly(client, hello); err != nil {
		t.Fatal(err)
	}
	var ack [1]byte
	if _, err := io.ReadFull(client, ack[:]); err != nil || ack[0] != 1 {
		t.Fatalf("relay acknowledgement: %v, %v", ack, err)
	}
	fail <- struct{}{}
	select {
	case err := <-result:
		if !errors.Is(err, failed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("relay did not stop after listener failure")
	}
	if _, err := client.Read(ack[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected the active stream to be closed: %v", err)
	}
}
