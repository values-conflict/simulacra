//go:build linux

package ptrace

import (
	"errors"
	"strings"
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
	creds := &simulation.SharedCreds{VirtualCaps: simulation.Capabilities{Effective: simulation.AllCaps, Permitted: simulation.AllCaps, Bounding: simulation.AllCaps}} // a root, as its identity says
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

	if s.watchdogCheckStalled() {
		t.Fatal("watchdogCheckStalled reported a stall at the first sighting, which a goroutine that is idle and has just been sent an event looks the same as")
	}
	if !s.watchdogCheckStalled() {
		t.Fatal("expected watchdogCheckStalled to report a stall at the second sighting of the same stamp")
	}
	select {
	case err := <-s.fatalCh:
		if !errors.Is(err, simulation.ErrWatchdogStalled) {
			t.Fatalf("fatalCh error = %v, want wrapping ErrWatchdogStalled", err)
		}
		if !strings.Contains(err.Error(), "pid 1234, with 1 events waiting") {
			t.Fatalf("fatalCh error = %q, want it to say which goroutine and what was waiting", err)
		}
	default:
		t.Fatal("expected an error on fatalCh")
	}
}

// A goroutine that has been idle for longer than a second has an old stamp, and for as long as it takes to be scheduled after an event is queued for it, it has an event waiting too: that is what a check that falls there sees (a host that is busy makes it long enough to be hit), and it is not a stall, which is a goroutine that has not moved by the next check.
func TestWatchdogCheckStalledIgnoresIdleGoroutineThatWasSentAnEvent(t *testing.T) {
	sim, proc := newTestProc(t, 1234)
	proc.Thread().WatchdogTs.Store(time.Now().Add(-5 * time.Second).UnixMilli())

	s := &supervisor{sim: sim, fatalCh: make(chan error, 1)}
	ch := make(chan ptraceEvent, 2)
	ch <- ptraceEvent{}
	s.dispatchCh.Store(1234, ch)

	if s.watchdogCheckStalled() {
		t.Fatal("reported a stall at the first sighting")
	}
	<-ch // the goroutine takes the event, handles it, and goes round its loop (a stamp that is old by a second, as the handler was slow)
	proc.Thread().WatchdogTs.Store(time.Now().Add(-1100 * time.Millisecond).UnixMilli())
	ch <- ptraceEvent{} // and the next is queued
	if s.watchdogCheckStalled() {
		t.Fatal("reported a stall for a goroutine whose stamp has changed since it was last seen")
	}
	<-ch // taken, and the stamp is now
	proc.Thread().WatchdogTs.Store(time.Now().UnixMilli())
	ch <- ptraceEvent{}
	if s.watchdogCheckStalled() {
		t.Fatal("reported a stall for a goroutine that has just moved")
	}
	select {
	case err := <-s.fatalCh:
		t.Fatalf("unexpected error on fatalCh: %v", err)
	default:
	}
}

// What is seen at one check is forgotten at the next that does not see it: a goroutine that was seen, moved, and is then stuck at the stamp it had before is to be seen twice again.
func TestWatchdogCheckStalledForgetsWhatIsNotSeenAgain(t *testing.T) {
	sim, proc := newTestProc(t, 1234)
	stale := time.Now().Add(-2 * time.Second).UnixMilli()
	proc.Thread().WatchdogTs.Store(stale)

	s := &supervisor{sim: sim, fatalCh: make(chan error, 1)}
	ch := make(chan ptraceEvent, 1)
	ch <- ptraceEvent{}
	s.dispatchCh.Store(1234, ch)

	if s.watchdogCheckStalled() { // seen
		t.Fatal("reported a stall at the first sighting")
	}
	<-ch                          // taken: nothing waits
	if s.watchdogCheckStalled() { // not seen, so forgotten
		t.Fatal("reported a stall for a goroutine with nothing waiting")
	}
	ch <- ptraceEvent{} // queued again, at the same stamp (a goroutine that was idle all the while)
	if s.watchdogCheckStalled() {
		t.Fatal("reported a stall at a sighting that was the first since the goroutine had nothing waiting")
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
