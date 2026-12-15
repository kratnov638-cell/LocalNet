//go:build windows

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"localnet/windows-service/internal/relay"
	"localnet/windows-service/internal/rendezvous"
)

type pendingRendezvous struct {
	generation uint64
	source     string
	match      func([]byte) bool
	reply      chan []byte
}

// ExchangeRendezvous uses the exact UDP socket carrying WireGuard on
// Windows, including its physical-interface binding. Merely learning a peer
// endpoint does not change peer configuration or mark it connected.
func (bind *sharedUDPBind) ExchangeRendezvous(ctx context.Context, server netip.AddrPort, role byte, token rendezvous.Token) (netip.AddrPort, error) {
	if !server.IsValid() || !server.Addr().Is4() || server.Port() == 0 {
		return netip.AddrPort{}, errors.New("coordinator requires a numeric IPv4 endpoint")
	}
	endpoint, err := bind.inner.ParseEndpoint(server.String())
	if err != nil {
		return netip.AddrPort{}, err
	}
	bind.mu.Lock()
	closed := bind.closed
	generation := bind.generation
	bind.mu.Unlock()
	return rendezvous.ExchangeVia(ctx, role, token, func(ctx context.Context, request []byte, match func([]byte) bool) ([]byte, error) {
		tx := &pendingRendezvous{generation: generation, source: endpoint.DstToString(), match: match, reply: make(chan []byte, 1)}
		bind.mu.Lock()
		if !bind.open || bind.generation != generation {
			bind.mu.Unlock()
			return nil, errSTUNBindClosed
		}
		if bind.pendingRendezvous != nil {
			bind.mu.Unlock()
			return nil, errors.New("coordinator transaction already active")
		}
		bind.pendingRendezvous = tx
		// Keep the generation stable until the request reaches the underlying Bind.
		err := bind.inner.Send([][]byte{request}, endpoint)
		bind.mu.Unlock()
		defer func() {
			bind.mu.Lock()
			if bind.pendingRendezvous == tx {
				bind.pendingRendezvous = nil
			}
			bind.mu.Unlock()
		}()
		if err != nil {
			return nil, err
		}
		select {
		case response := <-tx.reply:
			select {
			case <-closed:
				return nil, errSTUNBindClosed
			default:
				return response, nil
			}
		case <-closed:
			return nil, errSTUNBindClosed
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
}

func (bind *sharedUDPBind) dispatchRendezvous(generation uint64, packet []byte, source string) bool {
	if len(packet) != 88 || string(packet[:4]) != "LNC\x01" {
		return false
	}
	bind.mu.Lock()
	defer bind.mu.Unlock()
	tx := bind.pendingRendezvous
	if tx != nil && tx.generation == generation && bind.open && source == tx.source && tx.match(packet) {
		select {
		case tx.reply <- append([]byte(nil), packet...):
		default:
		}
	}
	return true
}

// coordinatorSettings is an optional one-pair experiment. It does not
// authorize peers or alter WireGuard's selected endpoints.
type coordinatorSettings struct {
	server   netip.AddrPort
	token    rendezvous.Token
	viaHTTPS bool
}

func loadCoordinatorSettings() (*coordinatorSettings, error) {
	root := os.Getenv("ProgramData")
	if root == "" {
		return nil, errors.New("ProgramData is unavailable")
	}
	file := filepath.Join(root, "LocalNet", "coordinator.conf")
	f, err := os.Open(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := verifySystemOnlyPath(file, identityFileDACL); err != nil {
		return nil, fmt.Errorf("coordinator config must be protected for LocalSystem: %w", err)
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 512 {
		return nil, errors.New("invalid coordinator config file")
	}
	b, err := io.ReadAll(io.LimitReader(f, 513))
	if err != nil || len(b) > 512 {
		return nil, errors.New("cannot read coordinator config")
	}
	return parseCoordinatorSettings(string(b))
}

func parseCoordinatorSettings(data string) (*coordinatorSettings, error) {
	fields := strings.Fields(data)
	if len(fields) == 2 && fields[0] == "stun" {
		server, err := netip.ParseAddrPort(fields[1])
		if err != nil || !relay.ValidPublicCandidate(server) {
			return nil, errors.New("direct HTTPS mode requires a public IPv4 STUN endpoint")
		}
		return &coordinatorSettings{server: server, viaHTTPS: true}, nil
	}
	if len(fields) != 2 {
		return nil, errors.New("coordinator config expects IPv4:port and the host token")
	}
	server, err := netip.ParseAddrPort(fields[0])
	if err != nil || !server.Addr().Is4() || server.Port() == 0 ||
		!(server.Addr().IsGlobalUnicast() || server.Addr().IsLoopback()) ||
		server.Addr().As4()[0] == 0 || server.Addr().As4()[0] >= 240 {
		return nil, errors.New("invalid coordinator IPv4 endpoint")
	}
	raw, err := hex.DecodeString(fields[1])
	if err != nil || len(raw) != 32 {
		return nil, errors.New("invalid coordinator host token")
	}
	token := rendezvous.Token(raw)
	if token == (rendezvous.Token{}) {
		return nil, errors.New("invalid coordinator host token")
	}
	return &coordinatorSettings{server: server, token: token}, nil
}

var directPathProbe = []byte{'L', 'N', 'P', 1}

func (bind *sharedUDPBind) coordinate(ctx context.Context, generation uint64, settings coordinatorSettings) {
	for ctx.Err() == nil {
		peer, err := bind.ExchangeRendezvous(ctx, settings.server, 0, settings.token)
		if err == nil && peer != settings.server {
			endpoint, err := bind.inner.ParseEndpoint(peer.String())
			if err == nil {
				for attempt := 0; attempt < 5; attempt++ {
					bind.mu.Lock()
					if !bind.open || bind.generation != generation || ctx.Err() != nil {
						bind.mu.Unlock()
						return
					}
					err = bind.inner.Send([][]byte{directPathProbe}, endpoint)
					bind.mu.Unlock()
					if err != nil || !waitCoordinator(ctx, 200*time.Millisecond) {
						break
					}
				}
			}
		}
		if !waitCoordinator(ctx, 900*time.Millisecond) {
			return
		}
	}
}

func waitCoordinator(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (bind *sharedUDPBind) coordinateViaHTTPS(ctx context.Context, generation uint64, index uint32, settings coordinatorSettings, origin relaySettings) {
	dialer := &net.Dialer{Timeout: 3 * time.Second, Control: peerPunchSocketControl(index, setPeerPunchUnicastInterface)}
	signaling, err := relay.NewDirectClientBound(origin.address, origin.token, dialer)
	if err != nil {
		return
	}
	defer signaling.Close()
	var public netip.AddrPort
	var expires time.Time
	for ctx.Err() == nil {
		if !time.Now().Before(expires) {
			check, done := context.WithTimeout(ctx, 1200*time.Millisecond)
			public, err = bind.ExchangeSTUNBinding(check, settings.server.String())
			done()
			if err == nil && relay.ValidPublicCandidate(public) {
				expires = time.Now().Add(5 * time.Second)
			} else {
				if !waitCoordinator(ctx, 3*time.Second) {
					return
				}
				continue
			}
		}
		remote, err := signaling.Exchange(ctx, public)
		if errors.Is(err, relay.ErrAuthorization) {
			return
		}
		if err == nil && remote != settings.server {
			endpoint, parseErr := bind.inner.ParseEndpoint(remote.String())
			if parseErr == nil {
				bind.mu.Lock()
				if !bind.open || bind.generation != generation || ctx.Err() != nil {
					bind.mu.Unlock()
					return
				}
				// Only the WireGuard engine may update the authenticated peer.
				_ = bind.inner.Send([][]byte{directPathProbe}, endpoint)
				bind.mu.Unlock()
			}
		}
		if !waitCoordinator(ctx, 2*time.Second) {
			return
		}
	}
}
