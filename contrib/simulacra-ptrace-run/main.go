// simulacra-ptrace-run is a deliberately degraded example of using the supervisor library without calling supervisor.Bootstrap().  It exists as a regression guard: the library must remain functional (not just gracefully degraded) when Bootstrap() is omitted, across every phase.
//
// What this binary intentionally does NOT have vs. simulacra itself:
//
//   - No rlimit pre-raise capture: guests see the host's current RLIMIT_NOFILE rather than the pre-supervisor-raise baseline.  Programs that size connection pools or fd tables from getrlimit() may misconfigure.
//
//   - No seccomp-unotify fast path (Phase 5+): every guest syscall pays the full PTRACE_SYSCALL round-trip cost.  This is a silent performance regression of roughly 2-5× at high syscall rates.
//
//   - No RegisterFunc dispatch: _SIMULACRA_FUNC is ignored, so RunRegisteredFunc-based tests cannot be run from this binary.
//
//   - No --there-is-no-spoon shim setup (Phase 5+): the seccomp-unotify re-exec path is never activated.
//
// If you are writing a real tool that embeds simulacra, call supervisor.Bootstrap() first.  This binary is the "here be dragons" sign, not the recommended path.
//
// Usage: simulacra-ptrace-run BINARY [ARGS...]
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
)

func main() {
	// deliberately no supervisor.Bootstrap() call -- see package doc above

	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: simulacra-ptrace-run BINARY [ARGS...]")
		os.Exit(125)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// TODO when NewRunCmd() is exported from a dedicated package, replace rt.Run() with a cobra tree mounting NewRunCmd() -- demonstrating BusyBox-style embedding while still omitting Bootstrap()
	// the guest is the host's own user, as the CLI has it by default: the host's files are its tree, and say nothing else of who it is
	rt := supervisor.New(simulation.Config{VirtualUID: uint32(os.Geteuid()), VirtualGID: uint32(os.Getegid())})
	defer rt.Close()

	result, err := rt.Run(ctx, os.Args[1], os.Args[2:]...)
	if err != nil {
		fmt.Fprintln(os.Stderr, "simulacra-ptrace-run:", err)
		os.Exit(125)
	}
	os.Exit(result.ExitCode)
}
