// simulacra is a userspace Linux kernel emulator. The library API is in
// pkg/simulation; this binary is a thin CLI wrapper on top.
//
// Usage:
//
//	simulacra run [options] COMMAND [ARGS...]
package main

import (
	"fmt"
	"os"
)

// shimFlag is the internal argv[1] that activates shim mode -- the Matrix (1999)
// reference: none of the kernel interfaces the guest sees are real.
// This check must precede any CLI framework init; cobra treats unknown flags as
// errors and would exit 2 before the branch fires.
const shimFlag = "--there-is-no-spoon"

//go:generate sh -c "go -C .go-tools tool go-licenses report ../... > licenses.csv"

func main() {
	if len(os.Args) > 1 && os.Args[1] == shimFlag {
		shimMain()
		return
	}
	runCLI()
}

// runCLI initialises the cobra command tree.
func runCLI() {
	// Phase 1: replace with cobra root command and run/help subcommands.
	fmt.Fprintf(os.Stderr, "simulacra: not yet implemented\n")
	os.Exit(125)
}

// shimMain is the pre-exec guest shim entry point. It exists in the binary from
// Phase 1 (per §The Shim) but is never reached until Phase 2 switches from pure
// ptrace to seccomp-unotify and activates the re-exec path.
//
// Coverage: Tier 3 only -- requires a compiled binary and a real exec chain.
// Intentionally excluded from Tier 1/2 coverage.
func shimMain() {
	fmt.Fprintf(os.Stderr, "simulacra: shim path reached unexpectedly\n")
	os.Exit(125)
}
