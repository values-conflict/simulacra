//go:build linux

package ptrace

import (
	"context"
	"os"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// coreGoneTask is the ID of a task that no kernel has (above the largest that a kernel hands out), as the task is that a fork event's parent was a moment ago.
const coreGoneTask = 1 << 30

// A fork event whose message is not the ID of a task that a process can be made for is dropped, and the task that had the event goes on: the goroutine that would be made for a child that is not one would never end, and the run with it.  The kernel does not give such a message for a task that is still at the event (what the siginfo asked after the message is for), so these are the answers that the supervisor gives to one that gets through anyway.
func TestCoreForkEventThatNamesNoChildIsDropped(t *testing.T) {
	notOurs := os.Getpid() // a process that the test is, and nothing traces
	for _, tt := range []struct {
		name    string
		message uintptr
		orphan  bool // the task is one that a group's kill took already
		logged  string
	}{
		{"no child", 0, false, "fork event with no child"},
		{"a thread of a group that is being killed", 4242, true, ""},
		{"a task that this supervisor does not trace", uintptr(notOurs), false, "fork event names a task that this supervisor does not trace"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			log := coreCapturedLog(t)
			sim, proc := newTestProc(t, coreGoneTask)
			s := &supervisor{sim: sim}
			if tt.orphan {
				s.orphans.Store(int(tt.message), struct{}{})
			}
			tracer := coreServeFakeTracer(t, s, func(r ptraceReq) error {
				switch r.op {
				case unix.PTRACE_GETEVENTMSG:
					coreEventMessage(r, tt.message)
				case unix.PTRACE_GETSIGINFO:
					coreStoppedAt(r, unix.PTRACE_EVENT_FORK)
				}
				return nil
			})

			s.handleForkClone(context.Background(), coreGoneTask, proc, proc.Thread())

			if n := tracer.resumed(coreGoneTask); n != 1 {
				t.Errorf("the parent was resumed %d times, want once (ops %v)", n, tracer.ops())
			}
			if tt.logged != "" && !strings.Contains(log.String(), tt.logged) {
				t.Errorf("not logged: %q in\n%s", tt.logged, log.String())
			}
			if _, made := s.dispatchCh.Load(int(tt.message)); made {
				t.Error("a goroutine was made for the child")
			}
			if _, made := s.sim.LoadProcess(int(tt.message)); made {
				t.Error("a process was made for the child")
			}
		})
	}
}

// What the supervisor finds the event stop to be after it has read the message decides whether the message is a child's: a task that is at its exit event, as one is that a kill woke from the fork event's stop, has its exit status in the message, and a task that is gone has no stop at all.
func TestCoreForkEventThatIsNoLongerTheTasksIsDropped(t *testing.T) {
	for _, tt := range []struct {
		name string
		ask  func(r ptraceReq) error
	}{
		{"at its exit event", func(r ptraceReq) error {
			switch r.op {
			case unix.PTRACE_GETEVENTMSG:
				coreEventMessage(r, 9) // the status of a task that was killed
			case unix.PTRACE_GETSIGINFO:
				coreStoppedAt(r, unix.PTRACE_EVENT_EXIT)
			}
			return nil
		}},
		{"gone", func(r ptraceReq) error {
			switch r.op {
			case unix.PTRACE_GETEVENTMSG:
				coreEventMessage(r, 9)
				return nil
			}
			return syscall.ESRCH
		}},
		{"with no message to read", func(r ptraceReq) error { return syscall.ESRCH }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sim, proc := newTestProc(t, coreGoneTask)
			s := &supervisor{sim: sim}
			tracer := coreServeFakeTracer(t, s, tt.ask)

			s.handleForkClone(context.Background(), coreGoneTask, proc, proc.Thread())

			if n := tracer.resumed(coreGoneTask); n != 1 {
				t.Errorf("the task was resumed %d times, want once (ops %v)", n, tracer.ops())
			}
			if _, made := s.dispatchCh.Load(9); made {
				t.Error("a goroutine was made for the exit status")
			}
		})
	}
}
