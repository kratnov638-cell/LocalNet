//go:build windows

package main

import (
	"errors"
	"os"
	"reflect"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
)

func TestWiredEgressSelection(t *testing.T) {
	adapter := controlAdapterDiagnostic{Index: 2, LUID: "000000000000002a", Type: "ethernet", OperStatus: "up", IPv4: []string{"192.168.1.5/24"}, hardwareInterface: true}
	route := controlRouteDiagnostic{Prefix: "0.0.0.0/0", InterfaceIndex: 2, InterfaceLUID: adapter.LUID, NextHop: "192.168.1.1", Metric: 30}
	virtual := adapter
	virtual.Index, virtual.LUID, virtual.hardwareInterface = 42, "0000000000000042", false
	virtualRoute := route
	virtualRoute.InterfaceIndex, virtualRoute.InterfaceLUID, virtualRoute.Metric = virtual.Index, virtual.LUID, 0
	if got := wiredEgressIndex([]controlAdapterDiagnostic{virtual, adapter}, []controlRouteDiagnostic{virtualRoute, route}); got != 2 {
		t.Fatalf("selected interface %d, want Ethernet 2", got)
	}
	for name, modify := range map[string]func(*controlAdapterDiagnostic, *controlRouteDiagnostic){
		"stale LUID":        func(a *controlAdapterDiagnostic, r *controlRouteDiagnostic) { r.InterfaceLUID = "bad" },
		"no gateway":        func(a *controlAdapterDiagnostic, r *controlRouteDiagnostic) { r.NextHop = "0.0.0.0" },
		"not default":       func(a *controlAdapterDiagnostic, r *controlRouteDiagnostic) { r.Prefix = "192.168.1.0/24" },
		"down":              func(a *controlAdapterDiagnostic, r *controlRouteDiagnostic) { a.OperStatus = "down" },
		"no usable address": func(a *controlAdapterDiagnostic, r *controlRouteDiagnostic) { a.IPv4 = []string{"169.254.1.5/16"} },
		"Wi-Fi":             func(a *controlAdapterDiagnostic, r *controlRouteDiagnostic) { a.Type = "wifi" },
		"filter":            func(a *controlAdapterDiagnostic, r *controlRouteDiagnostic) { a.filterInterface = true },
	} {
		t.Run(name, func(t *testing.T) {
			a, r := adapter, route
			modify(&a, &r)
			if got := wiredEgressIndex([]controlAdapterDiagnostic{a}, []controlRouteDiagnostic{r}); got != 0 {
				t.Fatalf("unexpected Ethernet index %d", got)
			}
		})
	}
	virtual.hardwareInterface = true
	if got := wiredEgressIndex([]controlAdapterDiagnostic{virtual, adapter}, []controlRouteDiagnostic{virtualRoute, route}); got != 0 {
		t.Fatalf("ambiguous Ethernet returned %d", got)
	}
}

type egressTestBind struct {
	*muxTestBind
	pinned []uint32
	err    error
}

func (b *egressTestBind) BindSocketToInterface4(index uint32, blackhole bool) error {
	if !b.open || blackhole {
		return errors.New("invalid egress binding state")
	}
	b.pinned = append(b.pinned, index)
	return b.err
}

func (b *egressTestBind) BindSocketToInterface6(uint32, bool) error {
	return errors.New("IPv6 binding was not expected")
}

func TestSharedBindPinsActiveSocketOnEveryOpen(t *testing.T) {
	inner := &egressTestBind{muxTestBind: newMuxTestBind()}
	bind := newSharedUDPBind(inner)
	var index uint32 = 2
	bind.ipv4EgressIndex = func() uint32 { return index }
	for _, next := range []uint32{2, 0, 7} {
		index = next
		if _, _, err := bind.Open(0); err != nil {
			t.Fatal(err)
		}
		if err := bind.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(inner.pinned, []uint32{2, 7}) {
		t.Fatalf("unexpected pin sequence %v", inner.pinned)
	}
}

func TestSharedBindClosesSocketIfPinningFails(t *testing.T) {
	fail := errors.New("setsockopt failed")
	inner := &egressTestBind{muxTestBind: newMuxTestBind(), err: fail}
	bind := newSharedUDPBind(inner)
	bind.ipv4EgressIndex = func() uint32 { return 2 }
	if receivers, port, err := bind.Open(0); !errors.Is(err, fail) || receivers != nil || port != 0 || inner.open || bind.open {
		t.Fatalf("pinning failure did not leave the bind closed: port %d, error %v", port, err)
	}
	inner.err = nil
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}
}

// This probe is opt-in because it requires a real wired Windows uplink.
// It opens a preflight socket but does not send any packets.
func TestWiredEgressNativeSocket(t *testing.T) {
	if os.Getenv("LOCALNET_TEST_WIRED_EGRESS") != "1" {
		t.Skip("set LOCALNET_TEST_WIRED_EGRESS=1 to check the native socket")
	}
	index := windowsWiredEgressIndex()
	if index == 0 {
		t.Fatal("no unique active physical Ethernet interface with an IPv4 default gateway")
	}
	bind := newSharedUDPBind(conn.NewDefaultBind())
	bind.ipv4EgressIndex = func() uint32 { return index }
	_, port, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := bind.Close(); err != nil {
			t.Error(err)
		}
	})
	if port == 0 {
		t.Fatal("WireGuard bind did not allocate a UDP port")
	}
	t.Logf("native WireGuard bind accepted IPv4 interface index %d", index)
}
