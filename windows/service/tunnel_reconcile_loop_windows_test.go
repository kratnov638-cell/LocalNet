//go:build windows

package main

import (
	"context"
	"sync"
	"testing"
	"time"
)

type fakeTunnelReconcileTarget struct {
	mu    sync.Mutex
	state string
	calls chan time.Time
}

func (target *fakeTunnelReconcileTarget) Status() (string, int, string) {
	target.mu.Lock()
	defer target.mu.Unlock()
	return target.state, 0, ""
}

func (target *fakeTunnelReconcileTarget) Reconcile(now time.Time) (int, error) {
	select {
	case target.calls <- now:
	default:
	}
	return 0, nil
}

func TestTunnelReconcileLoopReconcilesRunningTunnelUntilCanceled(t *testing.T) {
	target := &fakeTunnelReconcileTarget{state: "running", calls: make(chan time.Time, 2)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runTunnelReconcileLoop(ctx, target, 5*time.Millisecond)
		close(done)
	}()

	select {
	case reconciledAt := <-target.calls:
		if reconciledAt.IsZero() {
			t.Fatal("reconcile loop passed a zero timestamp")
		}
	case <-time.After(time.Second):
		t.Fatal("running tunnel was not reconciled")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reconcile loop did not stop after cancellation")
	}
}

func TestTunnelReconcileLoopSkipsStoppedTunnel(t *testing.T) {
	target := &fakeTunnelReconcileTarget{state: "stopped", calls: make(chan time.Time, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runTunnelReconcileLoop(ctx, target, 5*time.Millisecond)
		close(done)
	}()

	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reconcile loop did not stop after cancellation")
	}
	select {
	case <-target.calls:
		t.Fatal("stopped tunnel was reconciled")
	default:
	}
}

func TestTunnelReconcileLoopRejectsInvalidInputs(t *testing.T) {
	target := &fakeTunnelReconcileTarget{state: "running", calls: make(chan time.Time, 1)}
	runTunnelReconcileLoop(nil, target, time.Second)
	runTunnelReconcileLoop(context.Background(), nil, time.Second)
	runTunnelReconcileLoop(context.Background(), target, 0)
	select {
	case <-target.calls:
		t.Fatal("invalid loop input unexpectedly reconciled")
	default:
	}
}
