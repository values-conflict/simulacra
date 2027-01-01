//go:build linux

package ptrace

import (
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// prlimit of a task that the kernel has said is gone is ESRCH, as the kernel says of it, in the while before the task is retired from the tables that the answer is given from: a parent that has waited for a child is told so at once.
func TestPrlimitOfATaskThatHasEndedIsESRCH(t *testing.T) {
	sim, parent := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	vpid, _ := sim.RootPIDNS.Assign(socksGone(t))
	child := simulation.NewChildProcess(socksGone(t), parent, vpid, 0)
	sim.AddProcess(child.HostPID(), child)

	ask := func() int64 {
		ctx := socksCtx(sim, parent, unix.SYS_PRLIMIT64, uintptr(child.VirtualPID()), unix.RLIMIT_NOFILE, 0, 0)
		s.handlePrlimit64(ctx, &ptraceRegs{})
		return socksAnswered(t, ctx)
	}
	if got := ask(); got != 0 {
		t.Fatalf("prlimit of a task that is there = %d, want success", got)
	}
	child.MarkEnded()
	if got := ask(); got != -int64(syscall.ESRCH) {
		t.Errorf("prlimit of a task that has ended = %d, want ESRCH", got)
	}
}
