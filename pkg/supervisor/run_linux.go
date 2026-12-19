//go:build linux && !posix_trap

package supervisor

import (
	"context"
	"log/slog"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/ptrace"
	"github.com/values-conflict/simulacra/pkg/simulation"
)

var dumpableOnce sync.Once

// protectSupervisor makes this process non-dumpable, once, so that its guests cannot reach into it through /proc: with the host's PID visible to them in /proc/self/status, a guest could open /proc/PID/mem of the supervisor and write its memory, wherever the kernel's ptrace scope lets a same-user process (the default, Yama 0) and the target is dumpable.  A guest's own dumpable flag is back to 1 from its execve on, and what it sees is virtual, so only the supervisor is affected; so is every process that runs a simulation, for the rest of its life.
func protectSupervisor() {
	dumpableOnce.Do(func() {
		// ISOLATION: native prctl on the supervisor process itself.
		// Checked against: the isolation invariant -- it only removes the ability of other processes to read or write this one.
		// Safe because: it is per-process, and guests regain the default at execve.
		unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) //nolint:errcheck // best effort: the supervisor works either way
	})
}

func runSim(ctx context.Context, sim *simulation.Simulation, binary string, args []string, hostBinary bool) (*simulation.RunResult, error) {
	// failsafe / belt-and-suspenders: ensure both invariants hold before any guest fork, regardless of whether Bootstrap() was called
	// - captureRlimits: no-op if Bootstrap() already ran it; otherwise captures at-this-moment values, which may include a prior raise -- degraded but far better than returning zeros to guests
	// - setupUmask: the umask the process started with is recorded as the guest's, and the supervisor's own becomes 0.  Without the 0 the kernel double-masks the modes of files the supervisor creates for the guest in Phase 2+ VFS operations (mode & ~virtualUmask, then the kernel applies the supervisor's umask too, producing 0644 instead of the intended 0666)
	captureRlimits()
	setupUmask()
	protectSupervisor()

	slog.InfoContext(ctx, "execution mode: ptrace (every syscall stops in the supervisor)")
	run := ptrace.Run
	if hostBinary {
		run = ptrace.RunHostBinary
	}
	result, err := run(ctx, sim, preRaiseRlimits, startupUmask, binary, args) // read only after captureRlimits
	sim.Close()                                                               // what the layers kept back is written, and what they hold is let go
	return result, err
}
