package main

import (
	"net/netip"
	"testing"
)

func TestChooseOverlayPrefixSkipsConflictsAndAllowsDefaultRoutes(t *testing.T) {
	routes := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("0.0.0.0/1"),
		netip.MustParsePrefix("128.0.0.0/1"),
		netip.MustParsePrefix("10.77.0.0/24"),
	}
	got, err := chooseOverlayPrefix(routes)
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.MustParsePrefix("10.78.0.0/24"); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestChooseOverlayPrefixAvoidsBroaderPrivateRoutes(t *testing.T) {
	routes := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	got, err := chooseOverlayPrefix(routes)
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.MustParsePrefix("172.30.240.0/24"); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestChooseOverlayPrefixFailsWhenEveryCandidateConflicts(t *testing.T) {
	routes := make([]netip.Prefix, len(overlayPrefixCandidates))
	copy(routes, overlayPrefixCandidates)
	if _, err := chooseOverlayPrefix(routes); err != errNoOverlayPrefixAvailable {
		t.Fatalf("got error %v, want %v", err, errNoOverlayPrefixAvailable)
	}
}
