package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"net/http/httptest"
	"sort"
	"sync/atomic"
	"testing"
	"time"
)

// TestLocalWSStreamProfile measures the WSS forwarding implementation, not
// Internet performance. The listeners and all auth data are test-local.
func TestLocalWSStreamProfile(t *testing.T) {
	if testing.Short() {
		t.Skip("paced streaming profile")
	}
	hostKey, phoneKey := Token{41}, Token{42}
	pair, err := NewLimitedHTTPPair(hostKey, phoneKey, 16<<20)
	if err != nil {
		t.Fatal(err)
	}
	edge := httptest.NewTLSServer(pair)
	defer edge.Close()
	roots := x509.NewCertPool()
	roots.AddCert(edge.Certificate())
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	host, err := dialWebSocket(ctx, edge.URL, hostKey, nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	phone, err := dialWebSocket(ctx, edge.URL, phoneKey, nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer phone.Close()

	const size, packets, batch, controls = 1200, 3600, 9, 100
	type readResult struct {
		count int
		rtt   []time.Duration
		err   error
	}
	start := time.Now()
	// Control timestamps use the monotonic clock of this local test process.
	var stamps [controls]atomic.Int64
	hostRead, phoneRead := make(chan readResult, 1), make(chan readResult, 1)
	go func() {
		var result readResult
		var buf [MaxDatagram]byte
		for i := 0; i < controls; i++ {
			n, err := host.Receive(buf[:])
			if err != nil || n != 5 || buf[0] != 2 {
				result.err = fmt.Errorf("control receive: n=%d err=%v", n, err)
				break
			}
			seq := int(binary.BigEndian.Uint32(buf[1:5]))
			if seq < 0 || seq >= controls {
				result.err = fmt.Errorf("invalid control index: %d", seq)
				break
			}
			result.rtt = append(result.rtt, time.Since(start)-time.Duration(stamps[seq].Load()))
		}
		hostRead <- result
	}()
	go func() {
		var result readResult
		var buf [MaxDatagram]byte
		last := -1
		for {
			n, err := phone.Receive(buf[:])
			if err != nil {
				result.err = err
				break
			}
			if n == 1 && buf[0] == 3 {
				break
			}
			if n != size || buf[0] != 1 {
				result.err = fmt.Errorf("bad stream packet size: %d", n)
				break
			}
			seq := int(binary.BigEndian.Uint32(buf[1:5]))
			if seq <= last || seq >= packets {
				result.err = fmt.Errorf("unexpected stream sequence: %d", seq)
				break
			}
			last = seq
			result.count++
		}
		phoneRead <- result
	}()
	controlWrite := make(chan error, 1)
	go func() {
		var buf [5]byte
		buf[0] = 2
		for i := 0; i < controls; i++ {
			if wait := time.Until(start.Add(time.Duration(i+1) * 40 * time.Millisecond)); wait > 0 {
				time.Sleep(wait)
			}
			binary.BigEndian.PutUint32(buf[1:5], uint32(i))
			stamps[i].Store(time.Since(start).Nanoseconds())
			if err := phone.Send(buf[:]); err != nil {
				controlWrite <- err
				return
			}
		}
		controlWrite <- nil
	}()
	var frame [size]byte
	frame[0] = 1
	for i := 0; i < packets; i++ {
		if i%batch == 0 {
			if wait := time.Until(start.Add(time.Duration(i/batch) * 10 * time.Millisecond)); wait > 0 {
				time.Sleep(wait)
			}
		}
		binary.BigEndian.PutUint32(frame[1:5], uint32(i))
		if err := host.Send(frame[:]); err != nil {
			t.Fatal(err)
		}
	}
	if err := host.Send([]byte{3}); err != nil {
		t.Fatal(err)
	}
	down := <-phoneRead
	elapsed := time.Since(start)
	if err := <-controlWrite; err != nil {
		t.Fatal(err)
	}
	up := <-hostRead
	if down.err != nil || up.err != nil || down.count < packets*99/100 || len(up.rtt) != controls {
		t.Fatalf("downlink %d/%d (%v); controls %d/%d (%v)", down.count, packets, down.err, len(up.rtt), controls, up.err)
	}
	sort.Slice(up.rtt, func(i, j int) bool { return up.rtt[i] < up.rtt[j] })
	t.Logf("loopback TLS: downlink %d/%d, %.2f Mbps; controls %d/%d, one-way p95 %v",
		down.count, packets, float64(down.count*size*8)/elapsed.Seconds()/1e6,
		len(up.rtt), controls, up.rtt[94].Round(time.Microsecond))
}
