//go:build linux && !posix_trap

package supervisor

import (
	"context"
	"log/slog"

	"github.com/values-conflict/simulacra/pkg/ptrace"
	"github.com/values-conflict/simulacra/pkg/simulation"
)

func runSim(ctx context.Context, sim *simulation.Simulation, binary string, args []string) (*simulation.RunResult, error) {
	// failsafe / belt-and-suspenders: ensure both invariants hold before any guest fork, regardless of whether Bootstrap() was called
	// - captureRlimits: no-op if Bootstrap() already ran it; otherwise captures at-this-moment values, which may include a prior raise -- degraded but far better than returning zeros to guests
	// - setupUmask: the umask the process started with is recorded as the guest's, and the supervisor's own becomes 0.  Without the 0 the kernel double-masks the modes of files the supervisor creates for the guest in Phase 2+ VFS operations (mode & ~virtualUmask, then the kernel applies the supervisor's umask too, producing 0644 instead of the intended 0666)
	captureRlimits()
	setupUmask()

	slog.InfoContext(ctx, "execution mode: ptrace (every syscall stops in the supervisor)")
	return ptrace.Run(ctx, sim, preRaiseRlimits, startupUmask, binary, args) // read only after captureRlimits
}
