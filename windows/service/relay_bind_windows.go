//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/conn"
	"localnet/windows-service/internal/relay"
)

// This endpoint exists only inside WireGuard. It is never dialled over UDP,
// advertised via invitations, or persisted as an Internet candidate.
var relayPeerAddr = netip.MustParseAddrPort("127.0.0.1:65534")

type relayEndpoint struct{}

func (relayEndpoint) ClearSrc()           {}
func (relayEndpoint) SrcToString() string { return "" }
func (relayEndpoint) DstToString() string { return relayPeerAddr.String() }
func (relayEndpoint) DstIP() netip.Addr   { return relayPeerAddr.Addr() }
func (relayEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (relayEndpoint) DstToBytes() []byte  { b, _ := relayPeerAddr.MarshalBinary(); return b }

type relaySettings struct {
	address   string
	token     relay.Token
	localHTTP bool
	webHTTPS  bool
	dial      func(context.Context, string, relay.Token) (*relay.Stream, error)
}

// The optional credentials belong to the administrator-protected LocalNet
// ProgramData directory. They are never added to public pairing metadata.
func loadRelaySettings() (*relaySettings, error) {
	root := os.Getenv("ProgramData")
	if root == "" {
		return nil, errors.New("ProgramData is unavailable")
	}
	path := filepath.Join(root, "LocalNet", "relay.conf")
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		if os.Getenv("LOCALNET_ENABLE_LEGACY_HTTP_RELAY") == "1" {
			return loadQuickRelaySettings(root)
		}
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read LocalNet relay configuration: %w", err)
	}
	defer f.Close()
	if err := verifySystemOnlyPath(path, identityFileDACL); err != nil {
		return nil, fmt.Errorf("relay configuration must be protected for LocalSystem: %w", err)
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 512 {
		return nil, errors.New("invalid LocalNet relay configuration file")
	}
	var data [513]byte
	n, err := f.Read(data[:])
	if err != nil || n > 512 {
		return nil, errors.New("invalid LocalNet relay configuration file")
	}
	lines := strings.Fields(string(data[:n]))
	if len(lines) != 2 {
		return nil, errors.New("relay configuration expects host:port and the host token")
	}
	if relay.ValidateHTTPSOrigin(lines[0]) {
		token, err := relay.ParseToken(lines[1])
		if err != nil {
			return nil, err
		}
		return &relaySettings{address: lines[0], token: token, webHTTPS: true}, nil
	}
	host, port, err := net.SplitHostPort(lines[0])
	num, numErr := strconv.ParseUint(port, 10, 16)
	if err != nil || numErr != nil || num == 0 || host == "" {
		return nil, errors.New("invalid relay host:port")
	}
	token, err := relay.ParseToken(lines[1])
	if err != nil {
		return nil, err
	}
	return &relaySettings{address: lines[0], token: token}, nil
}

type packetStream interface {
	Send([]byte) error
	Receive([]byte) (int, error)
	Heartbeat(context.Context)
	Close() error
}

type relayCarrier struct {
	settings relaySettings
	ethernet uint32
	cancel   context.CancelFunc
	ctx      context.Context
	mu       sync.Mutex
	stream   packetStream
}

func openRelayCarrier(settings relaySettings, ethernet uint32) *relayCarrier {
	ctx, cancel := context.WithCancel(context.Background())
	return &relayCarrier{settings: settings, ethernet: ethernet, ctx: ctx, cancel: cancel}
}

func (c *relayCarrier) close() {
	c.cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stream != nil {
		_ = c.stream.Close()
	}
}

func (c *relayCarrier) run(deliver func([]byte)) {
	dialer := &net.Dialer{Timeout: 5 * time.Second, Control: peerPunchSocketControl(c.ethernet, setPeerPunchUnicastInterface)}
	var buffer [relay.MaxDatagram]byte
	backoff := time.Second
	for c.ctx.Err() == nil {
		var stream packetStream
		var err error
		switch {
		case c.settings.dial != nil:
			stream, err = c.settings.dial(c.ctx, c.settings.address, c.settings.token)
		case c.settings.localHTTP:
			stream, err = relay.DialHTTP(c.ctx, c.settings.address, c.settings.token)
		case c.settings.webHTTPS:
			stream, err = relay.DialWebSocketBound(c.ctx, c.settings.address, c.settings.token, dialer)
			if errors.Is(err, relay.ErrWebSocketUnavailable) {
				stream, err = relay.DialHTTPSBound(c.ctx, c.settings.address, c.settings.token, dialer)
			}
		default:
			stream, err = relay.Dial(c.ctx, c.settings.address, c.settings.token, nil, dialer)
		}
		if err == nil {
			backoff = time.Second
			c.mu.Lock()
			if c.ctx.Err() != nil {
				c.mu.Unlock()
				_ = stream.Close()
				return
			}
			c.stream = stream
			c.mu.Unlock()
			pingCtx, cancel := context.WithCancel(c.ctx)
			go stream.Heartbeat(pingCtx)
			for {
				n, err := stream.Receive(buffer[:])
				if err != nil {
					break
				}
				deliver(buffer[:n])
			}
			cancel()
			_ = stream.Close()
			c.mu.Lock()
			c.stream = nil
			c.mu.Unlock()
		}
		timer := time.NewTimer(backoff)
		select {
		case <-c.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if backoff < 16*time.Second {
			backoff *= 2
		}
	}
}

func (c *relayCarrier) send(buffers [][]byte) error {
	c.mu.Lock()
	stream := c.stream
	c.mu.Unlock()
	if stream == nil {
		return errors.New("LocalNet relay not connected")
	}
	for _, datagram := range buffers {
		if err := stream.Send(datagram); err != nil {
			if !errors.Is(err, relay.ErrHTTPDatagramDropped) {
				_ = stream.Close()
			}
			return err
		}
	}
	return nil
}

func (bind *sharedUDPBind) openRelay(generation uint64, index uint32, closed <-chan struct{}) conn.ReceiveFunc {
	if bind.relaySettings == nil || (index == 0 && !bind.relaySettings.localHTTP) {
		return nil
	}
	carrier := openRelayCarrier(*bind.relaySettings, index)
	bind.relay = carrier
	packets := make(chan []byte, 64)
	first := func(packet []byte) {
		if bind.dispatchQREnrollment(generation, packet, relayPeerAddr.String()) {
			return
		}
		copyPacket := append([]byte(nil), packet...)
		select {
		case <-closed:
		case packets <- copyPacket:
		default:
		}
	}
	go carrier.run(first)
	return func(dst [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		select {
		case <-closed:
			return 0, net.ErrClosed
		case packet := <-packets:
			select {
			case <-closed:
				return 0, net.ErrClosed
			default:
			}
			if len(dst) == 0 || len(sizes) == 0 || len(endpoints) == 0 || len(packet) > len(dst[0]) {
				return 0, nil
			}
			copy(dst[0], packet)
			sizes[0] = len(packet)
			endpoints[0] = relayEndpoint{}
			return 1, nil
		}
	}
}

const quickDirectoryDACL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
const quickFileDACL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"

func verifyQuickRelayACL(path, dacl string, dir bool) error {
	attributes, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(path))
	if err != nil {
		return err
	}
	if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != dir {
		return errors.New("invalid quick relay configuration path type")
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || (owner.String() != "S-1-5-18" && owner.String() != "S-1-5-32-544") {
		return errors.New("quick relay configuration must belong to SYSTEM or Administrators")
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("quick relay config ACL is not protected")
	}
	text := sd.String()
	index := strings.Index(text, "D:")
	if index < 0 || !matchesSystemOnlyDACL(text[index:], dacl) {
		return errors.New("unexpected quick relay config ACL")
	}
	return nil
}

func loadQuickRelaySettings(root string) (*relaySettings, error) {
	dir := filepath.Join(root, "LocalNetQuickTest")
	path := filepath.Join(dir, "relay.conf")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if err := verifyQuickRelayACL(dir, quickDirectoryDACL, true); err != nil {
		return nil, err
	}
	if err := verifyQuickRelayACL(path, quickFileDACL, false); err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128 {
		return nil, errors.New("invalid quick relay config")
	}
	bytes, err := os.ReadFile(path)
	if err != nil || len(bytes) > 128 {
		return nil, errors.New("cannot read quick relay config")
	}
	token, err := relay.ParseToken(strings.TrimSpace(string(bytes)))
	if err != nil {
		return nil, err
	}
	return &relaySettings{address: "http://127.0.0.1:8769", token: token, localHTTP: true}, nil
}
