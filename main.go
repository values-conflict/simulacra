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
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/values-conflict/simulacra/pkg/envs"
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

	// Phase 5: this check moves into supervisor.Bootstrap() alongside the seccomp-unotify shim setup -- kept here for Phase 1-4 clarity
	if len(os.Args) > 1 && os.Args[1] == shimFlag {
		shimMain()
		return
	}

	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() { cancel(interrupted{(<-signals).(syscall.Signal)}) }()

	runCLI(ctx)
}

// interrupted is the cancellation cause when simulacra itself is signalled.
type interrupted struct{ signal syscall.Signal }

func (i interrupted) Error() string { return "interrupted: " + i.signal.String() }

// runCLI initialises the cobra command tree and runs it with the given context.
func runCLI(ctx context.Context) {
	if err := newRootCmd().ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "simulacra:", err)
		os.Exit(125)
	}
}

// newRootCmd builds the complete command tree.
func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:               "simulacra",
		Short:             "userspace Linux kernel emulator",
		Version:           buildVersion(), // provides --version and -v
		SilenceUsage:      true,
		SilenceErrors:     true,
		DisableAutoGenTag: true,
	}

	root.AddCommand(newRunCmd(), newVersionCmd())

	// generated commands must exist before the -? alias is applied to the tree
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	addQuestionHelp(root)

	return root
}

// addQuestionHelp makes -? a hidden alias of --help on cmd and every command below it: sharing the flag value means the framework handles both identically.
func addQuestionHelp(cmd *cobra.Command) {
	cmd.InitDefaultHelpFlag()
	cmd.Flags().AddFlag(&pflag.Flag{
		Name:        "help-question",
		Shorthand:   "?",
		Value:       cmd.Flags().Lookup("help").Value,
		NoOptDefVal: "true",
		Hidden:      true,
	})
	for _, sub := range cmd.Commands() {
		addQuestionHelp(sub)
	}
}

// buildVersion describes this binary from the build information the Go toolchain embeds.
func buildVersion() string {
	version := "(unknown)"
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		version = info.Main.Version
	}
	return fmt.Sprintf("%s (%s %s/%s)", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "print the simulacra version",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "%s version %s\n", cmd.Root().Name(), cmd.Root().Version)
		},
	}
}

// runFlags holds the parsed flags for the run subcommand.
type runFlags struct {
	logLevel       string
	logOutput      string
	unknownSyscall string
	debug          bool

	env      []envs.Change
	envClear bool
	ulimits  []string
	pid      string
}

// register declares the run subcommand's flags, bound to f.
func (f *runFlags) register(flags *pflag.FlagSet) {
	flags.StringVar(&f.logLevel, "log-level", "warn", "log verbosity: warn|info|debug")
	flags.BoolVar(&f.debug, "debug", false, "shorthand for --log-level=debug")
	flags.StringVar(&f.logOutput, "log-output", "", "redirect simulacra log output to PATH (default: stderr); - is stdout, /dev/null discards")
	flags.StringVar(&f.unknownSyscall, "unknown-syscall", "passthrough+log",
		"policy for unhandled syscalls: passthrough+log|enosys+log|enosys|passthrough")

	flags.Var(envFlag{&f.env, envs.ParseSet}, "env", "set a guest environment variable, or copy it from simulacra's environment (repeatable)")
	flags.Var(envFlag{&f.env, envs.ParseUnset}, "env-unset", "remove a guest environment variable (repeatable)")
	flags.BoolVar(&f.envClear, "env-clear", false, "start the guest from an empty environment instead of simulacra's")
	flags.StringArrayVar(&f.ulimits, "ulimit", nil, "initial resource limit as name=soft[:hard], -1 for unlimited (repeatable)")
	flags.StringVar(&f.pid, "pid", "", "PID namespace: host shows the guest real host PIDs (default: virtual)")
	singleValued(flags, "log-level", "log-output", "unknown-syscall", "pid")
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

	f.register(cmd.Flags())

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
	handler, closeLog, err := newLogHandler(f.logOutput, logLevel)
	if err != nil {
		return err
	}
	defer closeLog()
	slog.SetDefault(slog.New(handler))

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

	if err := f.apply(&cfg, os.Environ()); err != nil {
		return err
	}

	rt := supervisor.New(cfg)
	defer rt.Close()

	binary := args[0]
	guestArgs := args[1:]

	result, err := rt.Run(ctx, binary, guestArgs...)
	var stopped interrupted
	if errors.As(context.Cause(ctx), &stopped) {
		closeLog()
		dieBySignal(stopped.signal)
		os.Exit(128 + int(stopped.signal))
	}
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

	closeLog()
	if result.Signal != 0 {
		dieBySignal(result.Signal)
	}
	os.Exit(result.ExitCode)
	return nil
}

// apply sets the guest environment, resource limits, and PID namespace from the flags.  host is simulacra's own environment.
func (f *runFlags) apply(cfg *simulation.Config, host []string) error {
	var base []string
	if !f.envClear {
		base = host
	}
	cfg.Environ = envs.Apply(base, f.env, host)

	seen := map[simulation.UlimitResource]bool{}
	for _, arg := range f.ulimits {
		u, err := simulation.ParseUlimit(arg)
		if err != nil {
			return fmt.Errorf("invalid --ulimit: %w", err)
		}
		if seen[u.Resource] {
			return fmt.Errorf("duplicate --ulimit resource '%s': specified more than once; use a single --ulimit %s=soft:hard to set the value", u.Resource, u.Resource)
		}
		seen[u.Resource] = true
		cfg.Ulimits = append(cfg.Ulimits, u)
	}

	switch f.pid {
	case "":
	case "host":
		cfg.PIDHost = true
	default:
		return fmt.Errorf("invalid --pid value '%s'; only 'host' is accepted", f.pid)
	}
	return nil
}

// shimMain is the pre-exec guest shim entry point.  It exists in the binary from Phase 0 (per §The Shim) but is never reached until Phase 5 switches from pure ptrace to seccomp-unotify and activates the re-exec path.
//
// coverage: Tier 3 only -- requires a compiled binary and a real exec chain; intentionally excluded from Tier 1/2 coverage
func shimMain() {
	fmt.Fprintf(os.Stderr, "simulacra: shim path reached unexpectedly\n")
	os.Exit(125)
}
