//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func TestLocalNetServiceRecoveryPolicyRetriesThenStops(t *testing.T) {
	actions := localNetServiceRecoveryActions()
	if len(actions) != 3 {
		t.Fatalf("recovery action count = %d, want 3", len(actions))
	}
	want := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.NoAction},
	}
	for i := range want {
		if actions[i] != want[i] {
			t.Fatalf("recovery action %d = %#v, want %#v", i, actions[i], want[i])
		}
	}
}

func TestValidateLocalNetServiceIdentity(t *testing.T) {
	const image = `C:\Program Files\LocalNet\localnet-service.exe`
	base := mgr.Config{BinaryPathName: `"C:\Program Files\LocalNet\localnet-service.exe"`, ServiceStartName: "LocalSystem"}
	if err := validateLocalNetServiceIdentity(base, image); err != nil {
		t.Fatalf("valid LocalSystem service rejected: %v", err)
	}
	base.ServiceStartName = `NT AUTHORITY\SYSTEM`
	if err := validateLocalNetServiceIdentity(base, image); err != nil {
		t.Fatalf("SYSTEM account alias rejected: %v", err)
	}
	base.ServiceStartName = "LocalService"
	if err := validateLocalNetServiceIdentity(base, image); err == nil {
		t.Fatal("mismatched service account was accepted")
	}
	base.ServiceStartName = "LocalSystem"
	base.BinaryPathName = `"C:\Other\localnet-service.exe"`
	if err := validateLocalNetServiceIdentity(base, image); err == nil {
		t.Fatal("mismatched service image was accepted")
	}
}

func TestRepairLocalNetServiceStartType(t *testing.T) {
	config := mgr.Config{StartType: mgr.StartManual, DelayedAutoStart: true, ServiceStartName: "LocalSystem"}
	updates := 0
	var got mgr.Config
	if err := repairLocalNetServiceStartType(config, func(updated mgr.Config) error {
		updates++
		got = updated
		return nil
	}); err != nil {
		t.Fatalf("repair failed: %v", err)
	}
	if updates != 1 || got.StartType != mgr.StartAutomatic || got.DelayedAutoStart {
		t.Fatalf("updates=%d config=%#v; want one immediate automatic update", updates, got)
	}
	if err := repairLocalNetServiceStartType(got, func(mgr.Config) error {
		updates++
		return nil
	}); err != nil {
		t.Fatalf("idempotent repair failed: %v", err)
	}
	if updates != 1 {
		t.Fatalf("already-correct configuration triggered %d updates", updates-1)
	}
	wantErr := errors.New("SCM config write denied")
	if err := repairLocalNetServiceStartType(config, func(mgr.Config) error { return wantErr }); !errors.Is(err, wantErr) {
		t.Fatalf("update error = %v, want %v", err, wantErr)
	}
	if err := repairLocalNetServiceStartType(config, nil); err == nil {
		t.Fatal("missing updater did not fail closed")
	}
}

func TestFormatLocalNetServiceStatusJSON(t *testing.T) {
	tests := []struct {
		name   string
		record localNetServiceStatusRecord
		want   map[string]any
	}{
		{name: "absent", record: localNetServiceStatusRecord{Service: serviceName, State: "absent"}, want: map[string]any{
			"installed": false, "service": serviceName, "state": "absent", "state_code": float64(0),
			"start_type": "", "start_type_code": float64(0), "delayed_auto_start": false, "account": "", "image": "",
		}},
		{name: "installed", record: localNetServiceStatusRecord{Installed: true, Service: serviceName, State: "running", StateCode: uint32(svc.Running), StartType: "automatic", StartTypeCode: mgr.StartAutomatic, DelayedAutoStart: false, Account: "LocalSystem", Image: `"C:\LocalNet\service.exe"`}, want: map[string]any{
			"installed": true, "service": serviceName, "state": "running", "state_code": float64(svc.Running),
			"start_type": "automatic", "start_type_code": float64(mgr.StartAutomatic), "delayed_auto_start": false, "account": "LocalSystem", "image": `"C:\LocalNet\service.exe"`,
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encoded, err := formatLocalNetServiceStatusJSON(tt.record)
			if err != nil {
				t.Fatalf("format status: %v", err)
			}
			var got map[string]any
			if err := json.Unmarshal(encoded, &got); err != nil {
				t.Fatalf("invalid JSON %q: %v", encoded, err)
			}
			for key, want := range tt.want {
				if got[key] != want {
					t.Errorf("%s = %#v, want %#v", key, got[key], want)
				}
			}
		})
	}
}

func TestLocalNetServiceStartConfigurationIsAutomatic(t *testing.T) {
	config := mgr.Config{
		StartType:        mgr.StartManual,
		DelayedAutoStart: true,
		ServiceStartName: "LocalSystem",
	}
	normalized, changed := ensureLocalNetAutomaticStart(config)
	if !changed || normalized.StartType != mgr.StartAutomatic || normalized.DelayedAutoStart {
		t.Fatalf("normalized LocalNet service config = %#v, changed=%t; want immediate automatic startup", normalized, changed)
	}
	if normalized.ServiceStartName != config.ServiceStartName {
		t.Fatalf("normalization changed service account from %q to %q", config.ServiceStartName, normalized.ServiceStartName)
	}
	unchanged, changed := ensureLocalNetAutomaticStart(normalized)
	if changed || unchanged.StartType != normalized.StartType || unchanged.DelayedAutoStart != normalized.DelayedAutoStart ||
		unchanged.ServiceStartName != normalized.ServiceStartName || unchanged.BinaryPathName != normalized.BinaryPathName {
		t.Fatalf("automatic startup normalization is not idempotent: %#v changed=%t", unchanged, changed)
	}
}
