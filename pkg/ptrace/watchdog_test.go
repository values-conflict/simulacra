//go:build linux

package ptrace

import (
	"errors"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// newTestProc builds a minimal, real (non-fork, non-ptrace) Process+Simulation
// pair purely in-memory, for unit-testing supervisor logic that only touches
// bookkeeping state.
func newTestProc(t *testing.T, hostPID int) (*simulation.Simulation, *simulation.Process) {
	t.Helper()
	sim, err := simulation.NewSimulation(simulation.Config{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	rlimits := &simulation.SharedRlimits{}
	creds := &simulation.SharedCreds{}
	proc := simulation.NewProcess(hostPID, hostPID, 1, sim.RootPIDNS, rlimits, creds)
	sim.AddProcess(hostPID, proc)
	return sim, proc
}

func TestWatchdogCheckStalledDetectsStall(t *testing.T) {
	sim, proc := newTestProc(t, 1234)
	proc.Thread().WatchdogTs.Store(time.Now().Add(-2 * time.Second).UnixMilli())

	s := &supervisor{sim: sim, fatalCh: make(chan error, 1)}
	ch := make(chan ptraceEvent, 1)
	ch <- ptraceEvent{} // non-empty: simulates a buffered-but-unprocessed event
	s.dispatchCh.Store(1234, ch)

	if !s.watchdogCheckStalled() {
		t.Fatal("expected watchdogCheckStalled to report a stall")
	}
	select {
	case err := <-s.fatalCh:
		if !errors.Is(err, simulation.ErrWatchdogStalled) {
			t.Fatalf("fatalCh error = %v, want wrapping ErrWatchdogStalled", err)
		}
	default:
		t.Fatal("expected an error on fatalCh")
	}
}

func TestWatchdogCheckStalledIgnoresFreshThread(t *testing.T) {
	sim, proc := newTestProc(t, 1234)
	proc.Thread().WatchdogTs.Store(time.Now().UnixMilli())

	s := &supervisor{sim: sim, fatalCh: make(chan error, 1)}
	ch := make(chan ptraceEvent, 1)
	ch <- ptraceEvent{}
	s.dispatchCh.Store(1234, ch)

	if s.watchdogCheckStalled() {
		t.Fatal("expected watchdogCheckStalled to report no stall for a fresh thread")
	}
	select {
	case err := <-s.fatalCh:
		t.Fatalf("unexpected error on fatalCh: %v", err)
	default:
	}
}

func TestWatchdogCheckStalledIgnoresEmptyChannel(t *testing.T) {
	sim, proc := newTestProc(t, 1234)
	proc.Thread().WatchdogTs.Store(time.Now().Add(-2 * time.Second).UnixMilli())

	s := &supervisor{sim: sim, fatalCh: make(chan error, 1)}
	// dispatchCh present but empty: the B_pid goroutine is idle, not stalled.
	s.dispatchCh.Store(1234, make(chan ptraceEvent, 1))

	if s.watchdogCheckStalled() {
		t.Fatal("expected watchdogCheckStalled to ignore a thread with an empty dispatchCh")
	}
}
