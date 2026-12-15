package main

import (
	"testing"
)

func TestControlPipeRefreshesOnlyForRelevantSessionEvents(t *testing.T) {
	const (
		wtsConsoleConnect    = 0x1
		wtsConsoleDisconnect = 0x2
		wtsRemoteConnect     = 0x3
		wtsRemoteDisconnect  = 0x4
		wtsSessionLogon      = 0x5
		wtsSessionLogoff     = 0x6
		wtsSessionLock       = 0x7
		wtsSessionUnlock     = 0x8
		wtsRemoteControl     = 0x9
	)
	for _, event := range []uint32{
		wtsSessionLogon,
		wtsSessionLogoff,
		wtsConsoleConnect,
		wtsConsoleDisconnect,
		wtsRemoteConnect,
		wtsRemoteDisconnect,
		wtsSessionUnlock,
	} {
		if !shouldRefreshControlPipe(event) {
			t.Errorf("expected session event %d to refresh control pipe", event)
		}
	}
	for _, event := range []uint32{wtsSessionLock, wtsRemoteControl, 0xffffffff} {
		if shouldRefreshControlPipe(event) {
			t.Errorf("unexpectedly refreshed control pipe for event %d", event)
		}
	}
}
