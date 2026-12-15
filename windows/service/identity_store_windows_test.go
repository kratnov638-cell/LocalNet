//go:build windows

package main

import (
	"bytes"
	"testing"

	"golang.org/x/sys/windows"
)

func TestLocalIdentityRecordRoundTrip(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()

	record := encodeIdentityRecord(identity)
	decoded, err := decodeIdentityRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	defer decoded.zeroPrivateKey()
	if decoded.DeviceID != identity.DeviceID || decoded.PrivateKey != identity.PrivateKey || decoded.PublicKey != identity.PublicKey {
		t.Fatal("identity record did not preserve the generated key pair")
	}
	if decoded.controlView().Fingerprint != identity.controlView().Fingerprint {
		t.Fatal("identity fingerprint changed after decoding")
	}
	if got := identity.controlView().Fingerprint; len(got) != 32 || got != fingerprintPublicKey(identity.PublicKey[:]) {
		t.Fatalf("identity and peer fingerprints are not the same 128-bit value: %q", got)
	}
}

func TestDPAPIProtectUnprotectRoundTrip(t *testing.T) {
	plaintext := []byte("LocalNet DPAPI in-memory test; no key file is created")
	protected, err := dpapiProtect(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(protected)
	decoded, err := dpapiUnprotect(protected)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(decoded)
	if !bytes.Equal(decoded, plaintext) {
		t.Fatal("DPAPI round trip changed the plaintext")
	}
}

func TestProtectedIdentityEnvelopeRoundTrip(t *testing.T) {
	identity, err := generateLocalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.zeroPrivateKey()
	plaintext := encodeIdentityRecord(identity)
	defer clear(plaintext)
	envelope, err := protectIdentityRecord(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(envelope)
	decoded, err := decodeProtectedIdentity(envelope)
	if err != nil {
		t.Fatal(err)
	}
	defer decoded.zeroPrivateKey()
	if decoded.DeviceID != identity.DeviceID || decoded.PublicKey != identity.PublicKey {
		t.Fatal("protected identity envelope did not preserve identity")
	}
}

func TestIdentitySecurityDescriptorTemplates(t *testing.T) {
	for _, expected := range []string{identityDirectoryDACL, identityFileDACL} {
		descriptor, err := windows.SecurityDescriptorFromString(expected)
		if err != nil {
			t.Fatalf("invalid security descriptor %q: %v", expected, err)
		}
		sddl := descriptor.String()
		index := bytes.Index([]byte(sddl), []byte("D:"))
		if index < 0 || sddl[index:] != expected {
			t.Fatalf("security descriptor did not round-trip: got %q, want DACL %q", sddl, expected)
		}
	}
}

func TestMatchesSystemOnlyDACLAllowsAutoInheritedControlFlag(t *testing.T) {
	tests := []struct {
		name     string
		actual   string
		expected string
		want     bool
	}{
		{
			name:     "exact descriptor",
			actual:   "D:P(A;OICI;FA;;;SY)",
			expected: "D:P(A;OICI;FA;;;SY)",
			want:     true,
		},
		{
			name:     "Windows auto-inherited control bit",
			actual:   "D:PAI(A;OICI;FA;;;SY)",
			expected: "D:P(A;OICI;FA;;;SY)",
			want:     true,
		},
		{
			name:     "additional principal is rejected",
			actual:   "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
			expected: "D:P(A;OICI;FA;;;SY)",
			want:     false,
		},
		{
			name:     "weaker SYSTEM permissions are rejected",
			actual:   "D:PAI(A;OICI;GRGW;;;SY)",
			expected: "D:P(A;OICI;FA;;;SY)",
			want:     false,
		},
		{
			name:     "unexpected control flag is rejected",
			actual:   "D:PAR(A;OICI;FA;;;SY)",
			expected: "D:P(A;OICI;FA;;;SY)",
			want:     false,
		},
		{
			name:     "unprotected DACL is rejected",
			actual:   "D:AI(A;OICI;FA;;;SY)",
			expected: "D:P(A;OICI;FA;;;SY)",
			want:     false,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := matchesSystemOnlyDACL(test.actual, test.expected); got != test.want {
				t.Fatalf("matchesSystemOnlyDACL(%q, %q) = %t, want %t", test.actual, test.expected, got, test.want)
			}
		})
	}
}
