//go:build linux

package ptrace

import (
	"context"
	"errors"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/internal/fault"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// A request whose answer comes in the moment that the tracer goes is answered, and not made ESRCH: the tracer had made the request, and what the goroutine is told is what the kernel said.  Which of the two the goroutine sees first is a race that neither is the wrong end of, so each is made many times, and the answer is wanted in some of them and never anything but the answer or ESRCH.
func TestCoreRequestAnsweredAsTheTracerGoesIsTheAnswer(t *testing.T) {
	answered := 0
	for range 500 {
		s := &supervisor{ptraceReqCh: make(chan ptraceReq, 1), runnerDone: make(chan struct{})}
		close(s.runnerDone)
		resultCh := make(chan error, 1)
		resultCh <- syscall.EIO
		err := s.sendPtraceReq(ptraceReq{op: unix.PTRACE_SYSCALL, resultCh: resultCh})
		switch {
		case errors.Is(err, syscall.EIO):
			answered++
		case !errors.Is(err, syscall.ESRCH):
			t.Fatalf("answered %v, want the answer (EIO) or ESRCH", err)
		}
	}
	if answered == 0 {
		t.Error("an answer that was there as the tracer went was never given")
	}
}

// A request that a plan fails is not made, and nor is the one that was to follow it; the goroutine is told the error.
func TestCoreRequestThatAPlanFailsIsNotMade(t *testing.T) {
	var asked []uintptr
	defer fault.Use(func(p fault.Point, pid int, op uintptr) error {
		asked = append(asked, op)
		if op == unix.PTRACE_GETEVENTMSG {
			return syscall.EIO
		}
		return nil
	})()
	s := &supervisor{}
	req := ptraceReq{
		op: unix.PTRACE_GETEVENTMSG, pid: coreGoneTask, // not made: the plan's answer is
		then:     &ptraceReq{op: unix.PTRACE_SYSCALL, pid: coreGoneTask},
		resultCh: make(chan error, 1),
	}
	s.execPtraceReq(req)
	if err := <-req.resultCh; !errors.Is(err, syscall.EIO) {
		t.Errorf("answered %v, want the plan's EIO", err)
	}
	if len(asked) != 1 {
		t.Errorf("the plan was asked about %v, want the first request only", asked)
	}
}

// A stop of a task that has no goroutine yet is kept for the goroutine that is made for it, which handles it before any that come after: here the first is the task's exit, and the one after it retires the goroutine.
func TestCoreStopOfATaskNotYetBornIsKeptForIt(t *testing.T) {
	sim, proc := newTestProc(t, 77)
	proc.Thread().BootstrapComplete = true
	s := &supervisor{sim: sim, done: make(chan struct{})}
	s.dispatchStop(stop{pid: 77, wstatus: 0}) // exited, with status 0
	pending, ok := s.pendingStops.Load(77)
	if !ok || len(pending.(chan ptraceEvent)) != 1 {
		t.Fatalf("the stop of a task with no goroutine is not kept: %v", pending)
	}

	eventCh, doneC := make(chan ptraceEvent, 1), make(chan struct{})
	eventCh <- ptraceEvent{} // the zero event, which retires the goroutine
	s.dispatchCh.Store(77, eventCh)
	s.doneCh.Store(77, doneC)
	ended := make(chan struct{})
	go func() {
		s.runBPid(context.Background(), 77, proc)
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the goroutine of a task that was retired by what was kept for it does not end")
	}
	if _, still := s.pendingStops.Load(77); still {
		t.Error("what was kept for the task is kept still")
	}
	select {
	case <-s.done:
	default:
		t.Error("the stop that was kept was not handled: the process that exited is still there")
	}
}

// An event that no case of the dispatcher is for, as one of a kind that the supervisor has not asked the kernel for is, is let go on and nothing more.
func TestCoreUnknownPtraceEventIsResumed(t *testing.T) {
	sim, proc := newTestProc(t, coreGoneTask)
	s := &supervisor{sim: sim}
	tracer := coreServeFakeTracer(t, s, func(ptraceReq) error { return nil })

	s.handlePtraceEvent(context.Background(), coreGoneTask, proc, proc.Thread(), 0, unix.PTRACE_EVENT_SECCOMP)

	if n := tracer.resumed(coreGoneTask); n != 1 || len(tracer.ops()) != 1 {
		t.Errorf("ops %v, want the task resumed once and nothing else", tracer.ops())
	}
}

// A syscall that the supervisor cannot read (a request that fails with anything but the task being gone, which no kernel that has what the supervisor needs does) must not run, and the run is ended with the reason: the error goes to the one that waits for the run, and the task is left stopped, to die with the tracer.
func TestCoreSyscallThatCannotBeReadEndsTheRun(t *testing.T) {
	sim, proc := newTestProc(t, coreGoneTask)
	s := &supervisor{sim: sim, fatalCh: make(chan error, 1)}
	tracer := coreServeFakeTracer(t, s, func(ptraceReq) error { return syscall.EIO })

	s.handleSyscallEntry(context.Background(), coreGoneTask, proc, proc.Thread())

	select {
	case err := <-s.fatalCh:
		if !errors.Is(err, syscall.EIO) || !strings.Contains(err.Error(), "cannot read a guest syscall") {
			t.Errorf("fatal error %v, want the one that says what could not be read", err)
		}
	default:
		t.Fatal("no fatal error")
	}
	if n := tracer.resumed(coreGoneTask); n != 0 {
		t.Errorf("the task was resumed %d times, want it left stopped", n)
	}
}

// The watchdog loop ends the run of a goroutine that has stopped, with the error of the stall, at the check that sees it twice.
func TestCoreWatchdogLoopReportsAStall(t *testing.T) {
	coreCapturedLog(t) // what the watchdog says of every goroutine is long
	sim, proc := newTestProc(t, 1234)
	proc.Thread().WatchdogTs.Store(time.Now().Add(-2 * time.Second).UnixMilli())
	s := &supervisor{sim: sim, fatalCh: make(chan error, 1)}
	ch := make(chan ptraceEvent, 1)
	ch <- ptraceEvent{}
	s.dispatchCh.Store(1234, ch)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan struct{})
	go func() {
		s.watchdog(ctx)
		close(ended)
	}()
	select {
	case err := <-s.fatalCh:
		if !errors.Is(err, simulation.ErrWatchdogStalled) {
			t.Errorf("fatal error %v, want the stall", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a goroutine that has stopped was not reported")
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("the watchdog goes on after the stall that it has reported")
	}
}

// A thread whose unshare of its descriptor table or its working directory the kernel carried out (the call returned 0) stops sharing it in the supervisor's record too, and the other threads keep what they had; one that unshares neither goes on sharing both.
func TestCoreUnshareThatTheKernelCarriedOutIsMirrored(t *testing.T) {
	for _, tt := range []struct {
		name          string
		flags         uint64
		files, folder bool // what is its own after the call
	}{
		{"descriptors", unix.CLONE_FILES, true, false},
		{"working directory", unix.CLONE_FS, false, true},
		{"both", unix.CLONE_FILES | unix.CLONE_FS, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sim, leader := newTestProc(t, coreGoneTask)
			leader.SetCWD("/leader")
			const tid = coreGoneTask + 1
			vtid, err := sim.RootPIDNS.AllocPID()
			if err != nil {
				t.Fatal(err)
			}
			thread := simulation.NewThreadEntry(tid, leader, vtid, unix.CLONE_THREAD|unix.CLONE_FILES|unix.CLONE_FS)
			s := &supervisor{sim: sim}
			coreServeFakeTracer(t, s, func(ptraceReq) error { return nil })

			// the exit stop of the call, at which the registers say that it returned 0
			thread.Thread().PendingUnshare = tt.flags
			s.handleSyscallExit(tid, thread, thread.Thread())

			thread.SetFD(5, simulation.NewPassthroughFDEntry(5, "/a", 0))
			if _, seen := leader.GetFD(5); seen == tt.files {
				t.Errorf("a descriptor that the thread opened is seen by the leader: %t, with the table its own: %t", seen, tt.files)
			}
			thread.SetCWD("/thread")
			if shared := leader.CWD() == "/thread"; shared == tt.folder {
				t.Errorf("a directory that the thread moved to is the leader's: %t, with the directory its own: %t", shared, tt.folder)
			}
		})
	}
}

// A descriptor that an open is given, and that the table has an entry for already (the guest was started with that one closed, so that the kernel gave its number to a file while the table took it for one that it was started with), is the file's: the entry of the old one is let go of, and the new one takes its place.
func TestCoreOpenThatIsGivenANumberTheTableHasReplacesTheEntry(t *testing.T) {
	sim, proc := newTestProc(t, coreGoneTask)
	thread := proc.Thread()
	if _, has := proc.GetFD(0); !has {
		t.Fatal("the table of a new process has no entry for 0")
	}
	thread.PendingOpenRecord = true
	thread.PendingOpenVFSPath = "/the/file"
	s := &supervisor{sim: sim}

	// the registers of the exit stop say that the open returned 0 (what a fresh set has)
	s.finishVFSExit(coreGoneTask, proc, thread, &ptraceRegs{})

	entry, has := proc.GetFD(0)
	if !has || entry.VFSPath != "/the/file" {
		t.Errorf("the entry for 0 is %+v, %t; want the file's", entry, has)
	}
}
