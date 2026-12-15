//go:build windows

package main

import (
	"golang.org/x/sys/windows"
	"testing"
)

func TestOwnerRegistryRejectsBroadOrUnprotectedACL(t *testing.T) {
	for _, tc := range []struct {
		sddl      string
		wantValid bool
	}{
		{ownerRegistrySDDL, true},
		{"O:BAD:(A;;KA;;;SY)(A;;KA;;;BA)", false},
		{"O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KA;;;BU)", false},
		{"O:BUD:P(A;;KA;;;SY)(A;;KA;;;BA)", false},
		{"O:BAD:P(A;;KA;;;SY)(A;;KA;;;SY)", false},
	} {
		desc, err := windows.SecurityDescriptorFromString(tc.sddl)
		if err != nil {
			t.Fatal(err)
		}
		if valid := validateOwnerRegistryDescriptor(desc) == nil; valid != tc.wantValid {
			t.Errorf("%s valid=%v, expected %v", tc.sddl, valid, tc.wantValid)
		}
	}
}
