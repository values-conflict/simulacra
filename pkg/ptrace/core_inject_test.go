//go:build linux

package ptrace

import (
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// The signals that a task has blocked are saved once for a window in which it is rewound onto its syscall instruction, whatever number of calls it takes: a second rewind in the window (a replay that follows calls) must not read the mask again, which would be the all-ones that the first made, and save that as the task's own.
func TestCoreBlockSignalsOnceForAWindow(t *testing.T) {
	_, proc := newTestProc(t, coreGoneTask)
	thread := proc.Thread()
	thread.SavedSigmask, thread.SigmaskSaved = 0x5, true
	s := &supervisor{}
	tracer := coreServeFakeTracer(t, s, func(ptraceReq) error { return nil })

	s.blockSignals(coreGoneTask, thread)

	if ops := tracer.ops(); len(ops) != 0 {
		t.Errorf("a task whose mask was saved was asked about its mask again: %v", ops)
	}
	if thread.SavedSigmask != 0x5 || !thread.SigmaskSaved {
		t.Errorf("the saved mask is %#x (saved: %t), want 0x5 kept", thread.SavedSigmask, thread.SigmaskSaved)
	}
}

// A mask that cannot be put back is logged, unless the task is gone, which is why it cannot: a task that has died has nothing to put it back in, and that is not an error of the supervisor's.
func TestCoreUnblockSignalsLogsAMaskThatCannotBePutBack(t *testing.T) {
	for _, tt := range []struct {
		name   string
		errno  syscall.Errno
		logged bool
	}{
		{"the task is gone", syscall.ESRCH, false},
		{"another failure", syscall.EIO, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			log := coreCapturedLog(t)
			_, proc := newTestProc(t, coreGoneTask)
			thread := proc.Thread()
			thread.SavedSigmask, thread.SigmaskSaved = 0x5, true
			s := &supervisor{}
			coreServeFakeTracer(t, s, func(r ptraceReq) error {
				if r.op != unix.PTRACE_SETSIGMASK || *(*uint64)(r.dataPtr) != 0x5 {
					t.Errorf("asked for operation %d (mask %#x), want the saved mask put back", r.op, *(*uint64)(r.dataPtr))
				}
				return tt.errno
			})

			s.unblockSignals(coreGoneTask, thread)

			if thread.SigmaskSaved {
				t.Error("the mask is still taken for saved")
			}
			if got := strings.Contains(log.String(), "cannot put a task's signal mask back"); got != tt.logged {
				t.Errorf("logged: %t, want %t\n%s", got, tt.logged, log.String())
			}
		})
	}
}

// The calls that are made in a new image's first moments fail without anything of the guest's failing: the initial process that cannot be made the kernel's subreaper says so and is not the one that adopts orphans, and a task name that the kernel refuses is a line in the log at the debug level.
func TestCoreInjectedCallsThatFail(t *testing.T) {
	t.Run("subreaper", func(t *testing.T) {
		log := coreCapturedLog(t)
		sim, _ := newTestProc(t, coreGoneTask)
		s := &supervisor{sim: sim}
		s.subreaperCall().finish(-int64(syscall.EPERM))
		if !strings.Contains(log.String(), "cannot make the initial process a child subreaper") {
			t.Errorf("not logged:\n%s", log.String())
		}
	})
	t.Run("no new privileges", func(t *testing.T) {
		log := coreCapturedLog(t)
		s := &supervisor{}
		call := s.noNewPrivsCall()
		nr, args, ok := call.prepare(nil)
		if !ok || nr != unix.SYS_PRCTL || args[0] != unix.PR_SET_NO_NEW_PRIVS || args[1] != 1 {
			t.Errorf("the call is %d %v, want prctl(PR_SET_NO_NEW_PRIVS, 1)", nr, args)
		}
		call.finish(0)
		if log.String() != "" {
			t.Errorf("a call that worked said %q", log.String())
		}
		call.finish(-int64(syscall.EPERM))
		if !strings.Contains(log.String(), "cannot set the kernel's flag") {
			t.Errorf("not logged:\n%s", log.String())
		}
	})
	t.Run("task name", func(t *testing.T) {
		log := coreCapturedLog(t)
		sim, proc := newTestProc(t, coreGoneTask)
		s := &supervisor{sim: sim}
		s.commCall(coreGoneTask, proc, "a-name").finish(-int64(syscall.EFAULT))
		if !strings.Contains(log.String(), "cannot set the task name") {
			t.Errorf("not logged:\n%s", log.String())
		}
	})
}
