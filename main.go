// simulacra is a userspace Linux kernel emulator.  The library API is in pkg/simulation; this binary is a thin CLI wrapper on top.
//
// Usage:
//
//	simulacra run [options] COMMAND [ARGS...]
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
)

// shimFlag is the argv[1] for shim mode
// - the Matrix (1999) reference: none of the kernel interfaces the guest sees are real
// - must precede cobra init; cobra exits 2 on unknown flags
const shimFlag = "--there-is-no-spoon"

//go:generate sh -c "go -C .go-tools tool go-licenses report ../... > licenses.csv"

func main() {
	// bootstrap must be the very first call: captures rlimits before any raise, sets umask(0), and exits immediately if _SIMULACRA_FUNC is set
	supervisor.Bootstrap()

	// Phase 3: this check moves into supervisor.Bootstrap() alongside the seccomp-unotify shim setup -- kept here for Phase 1/2 clarity
	if len(os.Args) > 1 && os.Args[1] == shimFlag {
		shimMain()
		return
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	runCLI(ctx)
}

// runCLI initialises the cobra command tree and runs it with the given context.
func runCLI(ctx context.Context) {
	root := &cobra.Command{
		Use:               "simulacra",
		Short:             "userspace Linux kernel emulator",
		SilenceUsage:      true,
		SilenceErrors:     true,
		DisableAutoGenTag: true,
	}

	root.AddCommand(newRunCmd())

	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "simulacra:", err)
		os.Exit(125)
	}
}

// runFlags holds the parsed flags for the run subcommand.
type runFlags struct {
	logLevel       string
	logOutput      string
	unknownSyscall string
	debug          bool
}

func newRunCmd() *cobra.Command {
	var f runFlags

	cmd := &cobra.Command{
		Use:   "run [flags] COMMAND [ARGS...]",
		Short: "run a command inside a simulation",
		Long: `Run COMMAND under simulacra's userspace kernel emulator.

The guest process sees a virtual Linux kernel. Syscalls are intercepted and
served by the supervisor; the real host kernel is not directly reachable.

Exit codes:
  0       guest exited 0
  1       supervisor internal crash
  2       watchdog deadlock detected
  125     startup error (invalid flags, host kernel too old, etc.)
  126     guest binary found but not executable
  127     guest binary not found`,
		Args:               cobra.MinimumNArgs(1),
		DisableFlagParsing: false,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCommand(cmd.Context(), f, args)
		},
	}

	cmd.Flags().StringVar(&f.logLevel, "log-level", "warn", "log verbosity: warn|info|debug")
	cmd.Flags().BoolVar(&f.debug, "debug", false, "shorthand for --log-level=debug")
	cmd.Flags().StringVar(&f.logOutput, "log-output", "", "redirect simulacra log output to PATH (default: stderr); use - for stderr")
	cmd.Flags().StringVar(&f.unknownSyscall, "unknown-syscall", "passthrough+log",
		"policy for unhandled syscalls: passthrough+log|enosys+log|enosys|passthrough")

	// stop flag parsing at the first non-flag argument (the guest binary name); without this, `simulacra run ls -la /` fails because -l is not a simulacra flag
	cmd.Flags().SetInterspersed(false)

	return cmd
}

func runCommand(ctx context.Context, f runFlags, args []string) error {
	// --log-level / --debug
	if f.debug {
		f.logLevel = "debug"
	}
	var logLevel slog.Level
	switch f.logLevel {
	case "warn":
		logLevel = slog.LevelWarn
	case "info":
		logLevel = slog.LevelInfo
	case "debug":
		logLevel = slog.LevelDebug
	default:
		return fmt.Errorf("invalid --log-level value %q; valid: warn, info, debug", f.logLevel)
	}

	// --log-output
	logDst := os.Stderr
	if f.logOutput != "" && f.logOutput != "-" {
		lf, err := os.Create(f.logOutput)
		if err != nil {
			return fmt.Errorf("open log output: %w", err)
		}
		defer lf.Close()
		logDst = lf
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(logDst, &slog.HandlerOptions{Level: logLevel})))

	// --unknown-syscall
	var cfg simulation.Config
	switch f.unknownSyscall {
	case "passthrough+log":
		cfg.UnknownSyscall = simulation.UnknownSyscallPassthroughLog
	case "enosys+log":
		cfg.UnknownSyscall = simulation.UnknownSyscallEnosysLog
	case "enosys":
		cfg.UnknownSyscall = simulation.UnknownSyscallEnosys
	case "passthrough":
		cfg.UnknownSyscall = simulation.UnknownSyscallPassthrough
	default:
		return fmt.Errorf("invalid --unknown-syscall value %q; valid: passthrough+log, enosys+log, enosys, passthrough", f.unknownSyscall)
	}

	cfg.Environ = os.Environ()

	rt := supervisor.New(cfg)
	defer rt.Close()

	binary := args[0]
	guestArgs := args[1:]

	result, err := rt.Run(ctx, binary, guestArgs...)
	if err != nil {
		if errors.Is(err, simulation.ErrSupervisorCrashed) {
			fmt.Fprintln(os.Stderr, "simulacra:", err)
			os.Exit(1)
		}
		if errors.Is(err, simulation.ErrWatchdogStalled) {
			fmt.Fprintln(os.Stderr, "simulacra:", err)
			os.Exit(2)
		}
		errStr := err.Error()
		if strings.Contains(errStr, "no such file") || strings.Contains(errStr, "not found") {
			fmt.Fprintf(os.Stderr, "simulacra: %s: not found\n", binary)
			os.Exit(127)
		}
		if strings.Contains(errStr, "permission denied") {
			fmt.Fprintf(os.Stderr, "simulacra: %s: permission denied\n", binary)
			os.Exit(126)
		}
		return err
	}

	os.Exit(result.ExitCode)
	return nil
}

// shimMain is the pre-exec guest shim entry point.  It exists in the binary from Phase 1 (per §The Shim) but is never reached until Phase 3 switches from pure ptrace to seccomp-unotify and activates the re-exec path.
//
// coverage: Tier 3 only -- requires a compiled binary and a real exec chain; intentionally excluded from Tier 1/2 coverage
func shimMain() {
	fmt.Fprintf(os.Stderr, "simulacra: shim path reached unexpectedly\n")
	os.Exit(125)
}
