//go:build windows

package main

import "testing"

func TestWindowsGUIDHexRoundTrip(t *testing.T) {
	const expected = "00112233445566778899aabbccddeeff"
	guid, err := windowsGUIDFromHex(expected)
	if err != nil {
		t.Fatal(err)
	}
	if actual := windowsGUIDToHex(guid); actual != expected {
		t.Fatalf("GUID round trip = %q, want %q", actual, expected)
	}
}

func TestWindowsGUIDFromHexRejectsMalformedValues(t *testing.T) {
	for _, value := range []string{"", "0011", "00112233445566778899aabbccddeefg", "00112233445566778899aabbccddeeff00"} {
		if _, err := windowsGUIDFromHex(value); err == nil {
			t.Fatalf("malformed GUID %q was accepted", value)
		}
	}
}
