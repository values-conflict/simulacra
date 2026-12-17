//go:build linux

package ptrace

import (
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// cloneRow is one fork-family syscall and the flags cloneArgs must find in its registers.
type cloneRow struct {
	name string
	nr   uint64
	arg0 uint64
	want uint64
}

func TestCloneArgs(t *testing.T) {
	tests := []cloneRow{
		{"clone", unix.SYS_CLONE, unix.CLONE_FILES, unix.CLONE_FILES},
	}
	tests = append(tests, forkFamilyRows...)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var regs ptraceRegs
			regs.setNr(tt.nr)
			*regs.arg(0) = tt.arg0
			if got, _, _ := cloneArgs(&regs); got != tt.want {
				t.Errorf("cloneArgs flags = %#x, want %#x", got, tt.want)
			}
		})
	}
}

// an interrupted wait restarts from the registers left at the exit stop: were the host PID still there, the restart would translate it a second time and fail ECHILD
func TestWaitRestoresArgumentOnRestart(t *testing.T) {
	const erestartsys = 512
	tests := []struct {
		name  string
		nr    uintptr
		args  [6]uintptr
		which int // the argument that holds the PID
	}{
		{"wait4", unix.SYS_WAIT4, [6]uintptr{2}, 0},
		{"waitid", unix.SYS_WAITID, [6]uintptr{unix.P_PID, 2}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sim, parent := newTestProc(t, 1234)
			simulation.NewChildProcess(5678, parent, 2, 0)
			s := &supervisor{sim: sim}
			ctx := &simulation.SyscallCtx{Sim: sim, Process: parent, Thread: parent.Thread(), Nr: tt.nr, Args: tt.args}

			var regs ptraceRegs
			for i, v := range tt.args {
				*regs.arg(i) = uint64(v)
			}
			s.handleWait(ctx, &regs)
			if got := *regs.arg(tt.which); got != 5678 {
				t.Fatalf("PID argument at entry = %d, want host PID 5678", got)
			}

			interrupted := int64(-erestartsys)
			regs.setResult(uint64(interrupted))
			s.restoreRewrites(1234, ctx.Thread, &regs)
			s.finishWait(1234, sim.RootPIDNS, ctx.Thread.PendingWait, &regs)
			if regs.argSurvivesExit(tt.which) {
				if got := *regs.arg(tt.which); got != 2 {
					t.Errorf("PID argument at exit = %d, want the guest's 2", got)
				}
			} else if want := (simulation.SavedArg{Index: tt.which, Value: 2}); !ctx.Thread.HasRestartArg || ctx.Thread.RestartArg != want {
				// where the argument shares its register with the result (arm64's x0), the exit stop cannot put it back, and the signal stop before the restart is to
				t.Errorf("restart argument = %+v (set: %v), want %+v", ctx.Thread.RestartArg, ctx.Thread.HasRestartArg, want)
			}
			if int64(regs.result()) != interrupted {
				t.Errorf("return value = %d, want %d untouched", int64(regs.result()), interrupted)
			}
		})
	}
}
