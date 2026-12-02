//go:build linux && !posix_trap

package supervisor

import (
	"context"
	"log/slog"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/ptrace"
	"github.com/values-conflict/simulacra/pkg/simulation"
)

func runSim(ctx context.Context, sim *simulation.Simulation, binary string, args []string) (*simulation.RunResult, error) {
	// failsafe / belt-and-suspenders: ensure both invariants hold before any guest fork, regardless of whether Bootstrap() was called
	// - captureRlimits: no-op if Bootstrap() already ran it; otherwise captures at-this-moment values, which may include a prior raise -- degraded but far better than returning zeros to guests
	// - umask(0): without this the kernel double-masks guest file-creation modes in Phase 2+ VFS operations (mode & ~virtualUmask, then kernel re-applies the supervisor's umask, producing 0644 instead of the intended 0666)
	captureRlimits()
	unix.Umask(0)

	slog.InfoContext(ctx, "execution mode: ptrace (every syscall stops in the supervisor)")
	return ptrace.Run(ctx, sim, preRaiseRlimits, binary, args) // read only after captureRlimits
}
