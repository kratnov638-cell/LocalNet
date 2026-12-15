//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"localnet/windows-service/internal/relay"
)

func TestWireGuardEndToEndOverTLSRelay(t *testing.T)       { testWireGuardOverRelay(t, false) }
func TestWireGuardEndToEndOverQuickHTTPRelay(t *testing.T) { testWireGuardOverRelay(t, true) }

func testWireGuardOverRelay(t *testing.T, quick bool) {
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer fixture.Close()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	clientTLS := &tls.Config{RootCAs: roots}
	var tokens [2]relay.Token
	tokens[0][0], tokens[1][0] = 11, 12
	pair, err := relay.NewPair(tokens[0], tokens[1])
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- pair.Serve(ctx, tls.NewListener(l, fixture.TLS.Clone())) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	var dialQuick string
	if quick {
		pair, err := relay.NewHTTPPair(tokens[0], tokens[1])
		if err != nil {
			t.Fatal(err)
		}
		origin := httptest.NewServer(pair)
		defer origin.Close()
		dialQuick = origin.URL
	}
	var private, public [2][32]byte
	for i := range private {
		if _, err := rand.Read(private[i][:]); err != nil {
			t.Fatal(err)
		}
		key, err := curve25519.X25519(private[i][:], curve25519.Basepoint)
		if err != nil {
			t.Fatal(err)
		}
		copy(public[i][:], key)
	}
	var engines [2]*device.Device
	var binds [2]*sharedUDPBind
	var tuns [2]*tuntest.ChannelTUN
	for i := 0; i < 2; i++ {
		bind := newSharedUDPBind(&egressTestBind{muxTestBind: newMuxTestBind()})
		bind.ipv4EgressIndex = func() uint32 { return 1 }
		bind.relaySettings = &relaySettings{address: l.Addr().String(), token: tokens[i], dial: func(ctx context.Context, address string, token relay.Token) (*relay.Stream, error) {
			return relay.Dial(ctx, address, token, clientTLS, nil)
		}}
		if quick {
			bind.relaySettings = &relaySettings{address: dialQuick, token: tokens[i], localHTTP: true}
		}
		binds[i] = bind
		tuns[i] = tuntest.NewChannelTUN()
		engine := device.NewDevice(tuns[i].TUN(), bind, device.NewLogger(device.LogLevelSilent, ""))
		defer engine.Close()
		engines[i] = engine
		config := fmt.Sprintf("private_key=%s\nlisten_port=0\nreplace_peers=true\npublic_key=%s\nprotocol_version=1\nreplace_allowed_ips=true\nallowed_ip=10.77.0.%d/32\n", hex.EncodeToString(private[i][:]), hex.EncodeToString(public[i^1][:]), (i^1)+1)
		// Phone initiates over relay. Host learns the virtual WireGuard
		// endpoint from the authenticated handshake, not from configuration.
		if i == 1 {
			config += "endpoint=" + relayPeerAddr.String() + "\n"
		}
		if err := engine.IpcSet(config); err != nil {
			t.Fatal(err)
		}
		if err := engine.Up(); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(4 * time.Second)
	for _, b := range binds {
		for {
			b.mu.Lock()
			c := b.relay
			b.mu.Unlock()
			if c != nil {
				c.mu.Lock()
				online := c.stream != nil
				c.mu.Unlock()
				if online {
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatal("relay session did not authenticate")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	phoneKey := hex.EncodeToString(public[1][:])
	phoneSnapshot := "replace_peers=true\npublic_key=" + phoneKey + "\nprotocol_version=1\nreplace_allowed_ips=true\nallowed_ip=10.77.0.2/32\n"
	directPeer := "public_key=" + tunnelTestKey(97) + "\nprotocol_version=1\nendpoint=192.168.10.97:51820\nreplace_allowed_ips=true\nallowed_ip=10.77.0.97/32\n"
	rotated := strings.Replace(directPeer, ":51820", ":51821", 1)
	var originalHandshake time.Time
	for index, direction := range [][2]int{{1, 0}, {0, 1}, {0, 1}, {0, 1}} {
		if index > 0 {
			changes := [][2]string{
				{phoneSnapshot, phoneSnapshot + directPeer},
				{phoneSnapshot + directPeer, phoneSnapshot + rotated},
				{phoneSnapshot + rotated, phoneSnapshot},
			}
			old, next := changes[index-1][0], changes[index-1][1]
			if err := engines[0].IpcSet(wireGuardPeerConfigDelta(old, next)); err != nil {
				t.Fatal(err)
			}
			at, seen, err := newWireGuardHandshakeSource(engines[0]).LatestAuthenticatedHandshake(phoneKey)
			if err != nil || !seen || !at.Equal(originalHandshake) {
				t.Fatal("updating another peer cleared the existing relay handshake")
			}
		}
		from, to := direction[0], direction[1]
		src := netip.AddrFrom4([4]byte{10, 77, 0, byte(from + 1)})
		dst := netip.AddrFrom4([4]byte{10, 77, 0, byte(to + 1)})
		packet := tuntest.Ping(dst, src)
		select {
		case tuns[from].Outbound <- packet:
		case <-time.After(time.Second):
			t.Fatal("queue timed out")
		}
		select {
		case received := <-tuns[to].Inbound:
			if !bytes.Equal(packet, received) {
				t.Fatal("unexpected tunneled IPv4 packet")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no decrypted WireGuard payload through relay")
		}
		if index == 0 {
			at, seen, err := newWireGuardHandshakeSource(engines[0]).LatestAuthenticatedHandshake(phoneKey)
			if err != nil || !seen || at.IsZero() {
				t.Fatal("no authenticated handshake after relayed traffic")
			}
			originalHandshake = at
		}
	}
	hostState, err := engines[0].IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hostState, "endpoint="+relayPeerAddr.String()+"\n") {
		t.Fatal("host did not learn authenticated relay endpoint")
	}
	_, _, seen, err := latestAuthenticatedPeerEndpointFromUAPI(hostState, phoneKey)
	if seen || err != nil {
		t.Fatalf("relay endpoint was not excluded from direct discovery: found=%v err=%v", seen, err)
	}
}

func TestUnavailableRelayNeverReportsDelivery(t *testing.T) {
	bind := newSharedUDPBind(newMuxTestBind())
	if err := bind.Send([][]byte{{1}}, relayEndpoint{}); err == nil {
		t.Fatal("relay traffic was reported sent without a carrier")
	}
	c := openRelayCarrier(relaySettings{}, 1)
	defer c.close()
	bind.relay = c
	if err := bind.Send([][]byte{{1}}, relayEndpoint{}); err == nil {
		t.Fatal("relay traffic was reported sent without an authenticated TLS stream")
	}
}

func TestRelayTCPPhysicalSocketOption(t *testing.T) {
	if os.Getenv("LOCALNET_TEST_WIRED_EGRESS") != "1" {
		t.Skip("requires a physical Windows Ethernet uplink")
	}
	idx := windowsWiredEgressIndex()
	if idx == 0 {
		t.Fatal("no unique active Ethernet uplink")
	}
	var actual uint32
	lc := net.ListenConfig{Control: peerPunchSocketControl(idx, func(fd uintptr, index uint32) error {
		if err := setPeerPunchUnicastInterface(fd, index); err != nil {
			return err
		}
		value, err := windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31)
		actual = uint32(value)
		return err
	})}
	l, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if actual != idx {
		t.Fatalf("Windows TCP IPv4 interface = %d, want %d", actual, idx)
	}
	t.Logf("real TCP socket accepted Ethernet interface %d; no packets sent", actual)
}

func TestRelaySettingsIgnoreLegacyHTTPUnlessEnabled(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ProgramData", root)
	t.Setenv("LOCALNET_ENABLE_LEGACY_HTTP_RELAY", "")
	legacy := filepath.Join(root, "LocalNetQuickTest")
	if err := os.MkdirAll(filepath.Join(legacy, "relay.conf"), 0700); err != nil {
		t.Fatal(err)
	}
	if settings, err := loadRelaySettings(); settings != nil || err != nil {
		t.Fatalf("default load should ignore the legacy config: settings present %v; error %v", settings != nil, err)
	}
	t.Setenv("LOCALNET_ENABLE_LEGACY_HTTP_RELAY", "1")
	if settings, err := loadRelaySettings(); settings != nil || err == nil {
		t.Fatal("only explicit legacy opt-in should inspect the invalid legacy config")
	}
}
