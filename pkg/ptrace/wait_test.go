//go:build linux

package ptrace

import (
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

func TestCloneArgs(t *testing.T) {
	tests := []struct {
		name string
		regs syscall.PtraceRegs
		want uint64
	}{
		{"clone", syscall.PtraceRegs{Orig_rax: unix.SYS_CLONE, Rdi: unix.CLONE_FILES}, unix.CLONE_FILES},
		{"fork ignores RDI", syscall.PtraceRegs{Orig_rax: unix.SYS_FORK, Rdi: unix.CLONE_FILES}, 0},
		{"vfork ignores RDI", syscall.PtraceRegs{Orig_rax: unix.SYS_VFORK, Rdi: unix.CLONE_THREAD}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, _, _ := cloneArgs(&tt.regs); got != tt.want {
				t.Errorf("cloneArgs flags = %#x, want %#x", got, tt.want)
			}
		})
	}
}

// an interrupted wait restarts from the registers left at the exit stop: were the host PID still there, the restart would translate it a second time and fail ECHILD
func TestWaitRestoresArgumentOnRestart(t *testing.T) {
	const erestartsys = 512
	tests := []struct {
		name string
		nr   uintptr
		args [6]uintptr
		regs syscall.PtraceRegs
		arg  func(*syscall.PtraceRegs) uint64
	}{
		{"wait4", unix.SYS_WAIT4, [6]uintptr{2}, syscall.PtraceRegs{Rdi: 2}, func(r *syscall.PtraceRegs) uint64 { return r.Rdi }},
		{"waitid", unix.SYS_WAITID, [6]uintptr{unix.P_PID, 2}, syscall.PtraceRegs{Rdi: unix.P_PID, Rsi: 2}, func(r *syscall.PtraceRegs) uint64 { return r.Rsi }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sim, parent := newTestProc(t, 1234)
			simulation.NewChildProcess(5678, parent, 2, 0)
			s := &supervisor{sim: sim}
			ctx := &simulation.SyscallCtx{Sim: sim, Process: parent, Thread: parent.Thread(), Nr: tt.nr, Args: tt.args}

			regs := tt.regs
			s.handleWait(ctx, &regs)
			if got := tt.arg(&regs); got != 5678 {
				t.Fatalf("PID argument at entry = %d, want host PID 5678", got)
			}

			interrupted := int64(-erestartsys)
			regs.Rax = uint64(interrupted)
			s.restoreRewrites(1234, ctx.Thread, &regs)
			s.finishWait(1234, sim.RootPIDNS, ctx.Thread.PendingWait, &regs)
			if got := tt.arg(&regs); got != 2 {
				t.Errorf("PID argument at exit = %d, want the guest's 2", got)
			}
			if int64(regs.Rax) != interrupted {
				t.Errorf("return value = %d, want %d untouched", int64(regs.Rax), interrupted)
			}
		})
	}
}
