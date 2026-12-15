//go:build windows

package main

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

func TestKnownPilotMigrationRequiresExactIdentity(t *testing.T) {
	baseline := mgr.Config{ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, ServiceStartName: "LocalSystem", BinaryPathName: pilotServiceImage}
	if err := validateKnownPilotService(baseline, strings.ToLower(pilotServiceDigest)); err != nil {
		t.Fatal(err)
	}
	quoted := baseline
	quoted.BinaryPathName = `"` + strings.ToLower(pilotServiceImage) + `"`
	quoted.ServiceStartName = `NT AUTHORITY\SYSTEM`
	if err := validateKnownPilotService(quoted, pilotServiceDigest); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, image, account string
		serviceType          uint32
		digest               string
	}{
		{"other image", `C:\Users\Public\localnet-service-next.exe`, "LocalSystem", baseline.ServiceType, pilotServiceDigest},
		{"arguments", `"` + pilotServiceImage + `" --portable-preview`, "LocalSystem", baseline.ServiceType, pilotServiceDigest},
		{"unbalanced quotes", `"` + pilotServiceImage, "LocalSystem", baseline.ServiceType, pilotServiceDigest},
		{"dot segments", `C:\LocalNet\target\release\..\release\localnet-service-next.exe`, "LocalSystem", baseline.ServiceType, pilotServiceDigest},
		{"wrong account", pilotServiceImage, `NT AUTHORITY\NETWORK SERVICE`, baseline.ServiceType, pilotServiceDigest},
		{"wrong type", pilotServiceImage, "LocalSystem", windows.SERVICE_WIN32_SHARE_PROCESS, pilotServiceDigest},
		{"wrong digest", pilotServiceImage, "LocalSystem", baseline.ServiceType, strings.Repeat("0", 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := mgr.Config{BinaryPathName: tc.image, ServiceStartName: tc.account, ServiceType: tc.serviceType}
			if err := validateKnownPilotService(cfg, tc.digest); err == nil {
				t.Fatal("unapproved service accepted")
			}
		})
	}
}

func TestPilotDigestUsesFileContents(t *testing.T) {
	digest, err := pilotDigest(strings.NewReader("abc"))
	if err != nil || digest != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("unexpected hash %s (%v)", digest, err)
	}
}
