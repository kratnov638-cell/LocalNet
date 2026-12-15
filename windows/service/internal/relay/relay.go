// Package relay carries opaque datagrams over an authenticated TLS stream.
// It does not interpret WireGuard messages or have access to tunnel keys.
package relay

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const (
	MaxDatagram       = 2048
	TokenSize         = 32
	handshakeTimeout  = 5 * time.Second
	readTimeout       = 75 * time.Second
	writeTimeout      = 5 * time.Second
	heartbeatInterval = 20 * time.Second
)

var magic = [4]byte{'L', 'N', 'R', 1}
var ErrFrameSize = errors.New("invalid relay datagram size")
var ErrAuthorization = errors.New("relay authentication failed")

type Token [TokenSize]byte

func ParseToken(value string) (Token, error) {
	var token Token
	if len(value) != hex.EncodedLen(len(token)) {
		return token, ErrAuthorization
	}
	n, err := hex.Decode(token[:], []byte(value))
	if err != nil || n != len(token) || token == (Token{}) {
		return Token{}, ErrAuthorization
	}
	return token, nil
}

type Stream struct {
	raw   net.Conn
	write sync.Mutex
}

func (s *Stream) Close() error { return s.raw.Close() }

// Send copies one complete message to the TLS stream. Empty records are
// reserved for keepalives and never escape Receive.
func (s *Stream) Send(datagram []byte) error {
	if len(datagram) < 1 {
		return ErrFrameSize
	}
	return s.send(datagram)
}

func (s *Stream) send(datagram []byte) error {
	if len(datagram) > MaxDatagram {
		return ErrFrameSize
	}
	var frame [2 + MaxDatagram]byte
	binary.BigEndian.PutUint16(frame[:2], uint16(len(datagram)))
	copy(frame[2:], datagram)
	s.write.Lock()
	defer s.write.Unlock()
	if err := s.raw.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}
	return writeExactly(s.raw, frame[:2+len(datagram)])
}

// Receive has one reader; close the stream to interrupt active reads.
func (s *Stream) Receive(dst []byte) (int, error) {
	var head [2]byte
	for {
		if err := s.raw.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
			return 0, err
		}
		if _, err := io.ReadFull(s.raw, head[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint16(head[:]))
		if n == 0 {
			continue
		}
		if n > MaxDatagram || n > len(dst) {
			return 0, ErrFrameSize
		}
		return io.ReadFull(s.raw, dst[:n])
	}
}

func (s *Stream) Heartbeat(ctx context.Context) {
	timer := time.NewTicker(heartbeatInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if s.send(nil) != nil {
				_ = s.Close()
				return
			}
		}
	}
}

// Dial uses standard hostname/certificate validation. The caller can supply
// a local-interface-aware dialer and, in tests, test roots.
func Dial(ctx context.Context, address string, token Token, config *tls.Config, dialer *net.Dialer) (*Stream, error) {
	if token == (Token{}) {
		return nil, ErrAuthorization
	}
	if config == nil {
		config = &tls.Config{}
	}
	if config.InsecureSkipVerify {
		return nil, errors.New("relay requires TLS certificate verification")
	}
	conf := config.Clone()
	if conf.MinVersion < tls.VersionTLS12 {
		conf.MinVersion = tls.VersionTLS12
	}
	if dialer == nil {
		dialer = &net.Dialer{Timeout: handshakeTimeout}
	}
	bounded, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	raw, err := (&tls.Dialer{NetDialer: dialer, Config: conf}).DialContext(bounded, "tcp4", address)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = raw.Close()
		}
	}()
	if err = raw.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return nil, err
	}
	var hello [len(magic) + TokenSize]byte
	copy(hello[:], magic[:])
	copy(hello[len(magic):], token[:])
	if err = writeExactly(raw, hello[:]); err != nil {
		return nil, err
	}
	var ack [1]byte
	if _, err = io.ReadFull(raw, ack[:]); err != nil || ack[0] != 1 {
		return nil, ErrAuthorization
	}
	if err = raw.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	ok = true
	return &Stream{raw: raw}, nil
}

type Pair struct {
	tokens  [2]Token
	mu      sync.Mutex
	clients [2]*Stream
}

func NewPair(host, phone Token) (*Pair, error) {
	if host == (Token{}) || phone == (Token{}) || host == phone {
		return nil, ErrAuthorization
	}
	return &Pair{tokens: [2]Token{host, phone}}, nil
}

// Serve handles one explicitly configured two-device pair. Limit the number
// of sockets (including unauthenticated TLS handshakes) before launching
// goroutines; there is no queue or spool for offline peers.
func (p *Pair) Serve(ctx context.Context, l net.Listener) error {
	sessionCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	var handlers sync.WaitGroup
	defer func() {
		// Stop both authenticated streams and sockets still handshaking,
		// including when Accept fails before the caller cancels ctx.
		stop()
		_ = l.Close()
		cancel()
		handlers.Wait()
	}()
	limit := make(chan struct{}, 32)
	for {
		raw, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case limit <- struct{}{}:
			handlers.Add(1)
			go func() {
				defer handlers.Done()
				defer func() { <-limit }()
				p.handle(sessionCtx, raw)
			}()
		default:
			_ = raw.Close()
		}
	}
}

func (p *Pair) handle(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	if raw.SetDeadline(time.Now().Add(handshakeTimeout)) != nil {
		return
	}
	var hello [len(magic) + TokenSize]byte
	if _, err := io.ReadFull(raw, hello[:]); err != nil {
		return
	}
	left := subtle.ConstantTimeCompare(hello[len(magic):], p.tokens[0][:])
	right := subtle.ConstantTimeCompare(hello[len(magic):], p.tokens[1][:])
	if subtle.ConstantTimeCompare(hello[:len(magic)], magic[:]) != 1 || left+right != 1 {
		return
	}
	s := &Stream{raw: raw}
	p.mu.Lock()
	if writeExactly(raw, []byte{1}) != nil || raw.SetDeadline(time.Time{}) != nil {
		p.mu.Unlock()
		return
	}
	old := p.clients[right]
	p.clients[right] = s
	p.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	defer func() {
		p.mu.Lock()
		if p.clients[right] == s {
			p.clients[right] = nil
		}
		p.mu.Unlock()
	}()
	hb, cancel := context.WithCancel(ctx)
	defer cancel()
	go s.Heartbeat(hb)
	var buf [MaxDatagram]byte
	for {
		n, err := s.Receive(buf[:])
		if err != nil {
			return
		}
		p.mu.Lock()
		other := p.clients[1-right]
		own := p.clients[right] == s
		p.mu.Unlock()
		if !own {
			return
		}
		if other != nil {
			if err := other.Send(buf[:n]); err != nil {
				_ = other.Close()
			}
		}
	}
}

func writeExactly(w io.Writer, input []byte) error {
	for len(input) > 0 {
		n, err := w.Write(input)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		input = input[n:]
	}
	return nil
}
