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
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"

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
//go:generate go run gen_isolation.go

// init pins the main goroutine to the main thread, so that no other goroutine runs there: the supervisor's tracer goroutine locks its OS thread and exits to end the simulation, and a locked goroutine that exits on the main thread cannot take the thread with it, which leaves the guests still traced.
func init() { runtime.LockOSThread() }

func main() {
	// bootstrap must be the very first call: captures rlimits before any raise, sets umask(0), and exits immediately if _SIMULACRA_FUNC is set
	supervisor.Bootstrap()

	// Phase 5: this check moves into supervisor.Bootstrap() alongside the seccomp-unotify shim setup -- kept here for Phase 1-4 clarity
	if len(os.Args) > 1 && os.Args[1] == shimFlag {
		shimMain()
		return
	}

	runCLI(context.Background())
}

// proxiedSignals takes over the signals simulacra passes on to the guest.  One that simulacra started out ignoring is left alone, so that the guest inherits that too, as under nohup(1).
func proxiedSignals() (<-chan os.Signal, func()) {
	signals := make(chan os.Signal, 64)
	for _, sig := range forwardable() {
		if !signal.Ignored(sig) {
			signal.Notify(signals, sig)
		}
	}
	return signals, func() { signal.Stop(signals) }
}

// runCLI initialises the cobra command tree and runs it with the given context.
func runCLI(ctx context.Context) {
	if err := newRootCmd().ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "simulacra:", err)
		os.Exit(125)
	}
}

// newRootCmd builds the complete command tree.
func newRootCmd() *cobra.Command {
	var global globalFlags
	run := newRunCmd(&global)
	root := &cobra.Command{
		Use:               "simulacra [flags] [-- COMMAND [ARGS...]]",
		Short:             "userspace Linux kernel emulator",
		Version:           buildVersion(), // provides --version and -v
		SilenceUsage:      true,
		SilenceErrors:     true,
		DisableAutoGenTag: true,
		Args:              commandAfterDash,
		// "simulacra -- COMMAND" is "simulacra run COMMAND" with none of run's own flags
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.ArgsLenAtDash() < 0 {
				return cmd.Help()
			}
			run.SetContext(cmd.Context())
			return run.RunE(run, args)
		},
	}
	root.SuggestionsMinimumDistance = 2 // for the suggestions commandAfterDash makes
	global.register(root.PersistentFlags())

	root.AddCommand(run, newVersionCmd())

	// generated commands must exist before the -? alias is applied to the tree
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	addQuestionHelp(root)

	return root
}

// commandAfterDash accepts a guest command line on the root command only when it follows "--"; anything else there is a mistyped subcommand.
func commandAfterDash(cmd *cobra.Command, args []string) error {
	switch dash := cmd.ArgsLenAtDash(); {
	case dash == 0 && len(args) == 0:
		return errors.New(`no command after "--"`)
	case dash != 0 && len(args) > 0:
		msg := fmt.Sprintf("unknown command %q for %q", args[0], cmd.CommandPath())
		if similar := cmd.SuggestionsFor(args[0]); len(similar) > 0 {
			msg += "; did you mean " + strings.Join(similar, " or ") + "?"
		}
		return errors.New(msg)
	}
	return nil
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

// globalFlags holds the flags every command accepts.
type globalFlags struct {
	logLevel  string
	logOutput string
	debug     bool
}

// register declares the global flags, bound to g.
func (g *globalFlags) register(flags *pflag.FlagSet) {
	flags.StringVar(&g.logLevel, "log-level", "warn", "log verbosity: warn|info|debug")
	flags.BoolVar(&g.debug, "debug", false, "shorthand for --log-level=debug")
	flags.StringVar(&g.logOutput, "log-output", "", "redirect simulacra log output to PATH (default: stderr); - is stdout, /dev/null discards")
	singleValued(flags, "log-level", "log-output")
}

// runFlags holds the parsed flags for the run subcommand.
type runFlags struct {
	global *globalFlags

	unknownSyscall string

	env      []envs.Change
	envClear bool
	ulimits  []string
	pid      string

	mounts   []mountArg // --root, --overlay, --mount and --tmpfs, in the order the command line gave them
	user     string
	inMemory bool
	readOnly bool
	workdir  string

	hostname     string
	unameMachine string

	capAdd, capDrop []string
	noNewPrivs      bool

	tmpfsBackend string

	cpuProfile string
}

// register declares the run subcommand's flags, bound to f.
func (f *runFlags) register(flags *pflag.FlagSet) {
	flags.StringVar(&f.unknownSyscall, "unknown-syscall", "passthrough+log",
		"policy for unhandled syscalls: passthrough+log|enosys+log|enosys|passthrough (the enosys forms wait for the census of Phase 5: until then plain calls such as pread64 are unclassified, and a dynamic program does not start under them)")

	flags.Var(envFlag{&f.env, envs.ParseSet}, "env", "set a guest environment variable, or copy it from simulacra's environment (repeatable)")
	flags.Var(envFlag{&f.env, envs.ParseUnset}, "env-unset", "remove a guest environment variable (repeatable)")
	flags.BoolVar(&f.envClear, "env-clear", false, "start the guest from an empty environment instead of simulacra's")
	flags.StringArrayVar(&f.ulimits, "ulimit", nil, "initial resource limit as name=soft[:hard], -1 for unlimited (repeatable)")
	flags.StringVar(&f.pid, "pid", "", "PID namespace: host shows the guest real host PIDs (default: virtual)")
	flags.Var(mountFlag{&f.mounts, "--root", "DIR[:ro|:rw]"}, "root",
		"rootfs base directory (supports :ro/:rw suffix).  Without --root the host / is the base layer")
	flags.Var(mountFlag{&f.mounts, "--overlay", "DIR[:ro|:rw]"}, "overlay",
		"overlay directory layered above the base (repeatable, left-to-right; supports :ro/:rw suffix)")
	flags.Var(mountFlag{&f.mounts, "--mount", "type=bind|tmpfs,..."}, "mount",
		"mount, as type=bind,src=DIR[,dst=PATH] (dst is src's own path if left out) or type=tmpfs,dst=PATH[,size=N][,nr_inodes=N][,mode=OCTAL][,uid=N][,gid=N][,ro][,overlay][,nosuid][,noexec][,nodev] (repeatable, in the order of the layers)")
	flags.Var(mountFlag{&f.mounts, "--tmpfs", "PATH[:OPTIONS]"}, "tmpfs",
		"tmpfs at PATH, with the --mount options of type=tmpfs after a colon, comma-separated, as --tmpfs /tmp:size=64MiB,mode=1777 (repeatable)")
	flags.StringVar(&f.user, "user", "", "identity for the guest as UID:GID (default: the host's own; any other needs a layer to keep what it pretends of the files, --in-memory or --overlay, or --read-only)")
	flags.BoolVar(&f.inMemory, "in-memory", false, "make the guest's tree writable in memory: a tmpfs over every other layer of /, which what the guest makes goes to, and which nothing of leaves the process")
	flags.BoolVar(&f.readOnly, "read-only", false, "make the guest's tree read-only, the host's own files too: a change is refused with EROFS (without it, a bare run changes the host's files)")
	flags.StringVarP(&f.workdir, "workdir", "w", "", "guest initial working directory (virtual path; resolved through the VFS)")
	flags.StringArrayVar(&f.capAdd, "cap-add", nil, "give the guest's initial process a capability that it would not have: a name with or without CAP_, in either case, or ALL (repeatable).  A virtual root has every capability, and any other user has none, so this is for the second")
	flags.StringArrayVar(&f.capDrop, "cap-drop", nil, "take a capability from the guest's initial process, as --cap-add gives one (repeatable; ALL is every capability, which --cap-add then restores some of)")
	flags.BoolVar(&f.noNewPrivs, "no-new-privileges", false, "give the guest no way to gain privileges by an exec: the set-user-ID and set-group-ID bits of a file change nothing, and what it has of capabilities is all that it can have.  It is the guest's own, as the kernel's flag is, and inherited by what it makes")
	flags.AddFlag(&pflag.Flag{Name: "nnp", Usage: "alias for --no-new-privileges", Value: flags.Lookup("no-new-privileges").Value, Hidden: true, NoOptDefVal: "true"})
	flags.StringVar(&f.hostname, "hostname", "", "the guest's host name, as uname and sethostname see it (default: the host's own, as it is when the guest asks; at most 64 bytes)")
	flags.StringVar(&f.unameMachine, "uname-machine", "", "the machine that uname reports, as uname -m prints it (default: the kernel's answer, the host's machine; at most 64 bytes).  It is a string and no more: it does not make the guest run as another architecture")
	flags.StringVar(&f.tmpfsBackend, "tmpfs-backend", "auto",
		"where each tmpfs of the guest's tree is kept: auto, the first of mount, directory and builtin that the host allows and that can hold what the tmpfs asks for; mount, a real tmpfs that the kernel mounts for it (needs CAP_SYS_ADMIN); directory, a directory on a tmpfs of the host's (it cannot hold size= or nr_inodes=, so a tmpfs with either is kept by builtin); builtin, the supervisor's own tree in memory, which every host has.  A backend that is asked for and is not there stops the run.  SIMULACRA_TMPFS_BACKEND picks one when this is auto")
	flags.StringVar(&f.cpuProfile, "cpuprofile", "",
		"write a CPU profile of simulacra itself to PATH, to read with go tool pprof.  It samples the supervisor's CPU time (serving the guest's syscalls, the VFS, the tracer) and not the guest, which is a process of its own and is not sampled, nor the time spent waiting for the guest")
	singleValued(flags, "unknown-syscall", "pid", "user", "workdir", "hostname", "uname-machine", "tmpfs-backend", "cpuprofile")
	// the other tools' name for it: sharing the value makes giving both a duplicate too
	flags.AddFlag(&pflag.Flag{Name: "chdir", Usage: "alias for --workdir", Value: flags.Lookup("workdir").Value, Hidden: true})
}

func newRunCmd(global *globalFlags) *cobra.Command {
	f := runFlags{global: global}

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
	level := f.global.logLevel
	if f.global.debug {
		level = "debug"
	}
	var logLevel slog.Level
	switch level {
	case "warn":
		logLevel = slog.LevelWarn
	case "info":
		logLevel = slog.LevelInfo
	case "debug":
		logLevel = slog.LevelDebug
	default:
		return fmt.Errorf("invalid --log-level value %q; valid: warn, info, debug", level)
	}

	// --log-output
	if out := f.global.logOutput; out != "" && out != "-" {
		if err := explicitPath(out); err != nil {
			return fmt.Errorf("--log-output: %w", err)
		}
	}
	handler, closeLog, err := newLogHandler(f.global.logOutput, logLevel)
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

	// --tmpfs-backend
	backend, err := simulation.ParseTmpfsBackend(f.tmpfsBackend)
	if err != nil {
		return fmt.Errorf("invalid --tmpfs-backend: %w", err)
	}
	cfg.TmpfsBackend = backend

	if err := f.apply(&cfg, os.Environ()); err != nil {
		return err
	}

	// --root / --overlay: the rootfs stack.  --overlay flags stack on top, left-to-right, last = topmost.  The "exactly one non-overlay dst=/ mount" rule (DESIGN.md, §CLI and library UX conventions) is enforced by simulation.BuildVFS with the canonical startup error, for any destination and any combination of mount flags -- the CLI does not pre-check it (a flag-count check would only see --root x --root, not e.g. --root + a future --mount colliding at the same dst)
	var mounts []simulation.MountSpec
	lastOverlay := -1
	for i, m := range f.mounts {
		if m.flag == "--overlay" {
			lastOverlay = i
		}
	}
	for i, m := range f.mounts {
		var ms simulation.MountSpec
		var err error
		switch m.flag {
		case "--root":
			ms, err = rootMount("--root", m.value, false, f.readOnly)
		case "--overlay":
			if ms, err = rootMount("--overlay", m.value, i == lastOverlay && !f.inMemory, f.readOnly); err == nil {
				if i < lastOverlay && ms.ReadOnly != nil && !*ms.ReadOnly {
					slog.Info(fmt.Sprintf("overlay %s: :rw has no effect -- writes go to the upper layer, not to this layer", ms.Source))
				}
				ms = ms.AsOverlay()
			}
		case "--mount":
			ms, err = parseMountFlag(m.value)
		case "--tmpfs":
			ms, err = parseTmpfsFlag(m.value)
		}
		if err != nil {
			return err
		}
		mounts = append(mounts, ms)
	}
	cfg.Mounts = mounts
	cfg.ReadOnly = f.readOnly
	if f.workdir != "" {
		if err := explicitPath(f.workdir); err != nil {
			return fmt.Errorf("--workdir: %w", err)
		}
	}
	cfg.Workdir = f.workdir

	// --cpuprofile: the last of the startup checks, so that a run that is refused leaves no file; every way out below that skips the deferred calls ends the profile itself
	if f.cpuProfile != "" {
		if err := explicitPath(f.cpuProfile); err != nil {
			return fmt.Errorf("--cpuprofile: %w", err)
		}
	}
	stopProfile, err := startCPUProfile(f.cpuProfile)
	if err != nil {
		return err
	}
	defer stopProfile()
	exit := func(code int) {
		stopProfile()
		os.Exit(code)
	}

	signals, stopSignals := proxiedSignals()
	defer stopSignals()
	cfg.Signals = signals

	rt := supervisor.New(cfg)
	defer rt.Close()

	binary := args[0]
	guestArgs := args[1:]

	result, err := rt.Run(ctx, binary, guestArgs...)
	if err != nil {
		status, msg := runFailure(err, binary)
		if status == 0 {
			return err
		}
		fmt.Fprintln(os.Stderr, msg)
		exit(status)
	}

	closeLog()
	stopProfile()
	if result.Signal != 0 {
		dieBySignal(result.Signal)
	}
	exit(result.ExitCode)
	return nil
}

// runFailure says how a run that could not be carried out ends: the exit status that the command gives, and the line it writes to stderr first.  A crash of the supervisor is 1 and a stall of one of its goroutines is 2, as the help says; a guest that is not there is 127 and one that may not be run is 126, as a shell gives.  Any other error has no status of its own (0 here): it is returned for runCLI to report, with the 125 of a startup error.
func runFailure(err error, binary string) (status int, msg string) {
	errStr := err.Error()
	switch {
	case errors.Is(err, simulation.ErrSupervisorCrashed):
		return 1, "simulacra: " + errStr
	case errors.Is(err, simulation.ErrWatchdogStalled):
		return 2, "simulacra: " + errStr
	case strings.Contains(errStr, "no such file"), strings.Contains(errStr, "not found"):
		return 127, fmt.Sprintf("simulacra: %s: not found", binary)
	case strings.Contains(errStr, "permission denied"):
		return 126, fmt.Sprintf("simulacra: %s: permission denied", binary)
	}
	return 0, ""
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

	cfg.InMemory = f.inMemory
	cfg.Hostname, cfg.UnameMachine = f.hostname, f.unameMachine
	cfg.CapAdd, cfg.CapDrop = f.capAdd, f.capDrop
	cfg.NoNewPrivileges = f.noNewPrivs

	// the default identity is the host's own, as every default of a run is the host's (the kernel version, the hostname, the clock, the tree) and a flag is a departure from it
	if f.user != "" {
		var err error
		if cfg.VirtualUID, cfg.VirtualGID, err = parseUser(f.user); err != nil {
			return err
		}
	} else {
		cfg.VirtualUID, cfg.VirtualGID = uint32(os.Geteuid()), uint32(os.Getegid())
		if groups, err := os.Getgroups(); err == nil {
			for _, g := range groups {
				cfg.SupplementaryGroups = append(cfg.SupplementaryGroups, uint32(g))
			}
		}
	}
	return nil
}

// parseUser parses a --user value, which names both IDs numerically.
func parseUser(v string) (uid, gid uint32, err error) {
	user, group, found := strings.Cut(v, ":")
	if !found {
		return 0, 0, fmt.Errorf("invalid --user value '%s': GID is required; use UID:GID format (e.g. 1000:1000)", v)
	}
	var ids [2]uint32
	for i, part := range []string{user, group} {
		n, err := strconv.ParseUint(part, 10, 32)
		switch {
		case errors.Is(err, strconv.ErrRange):
			return 0, 0, fmt.Errorf("invalid --user value '%s': UID/GID exceeds uint32 maximum (4294967295)", v)
		case err == nil:
			ids[i] = uint32(n)
		case strings.TrimLeft(part, "-+.0123456789") == "":
			return 0, 0, fmt.Errorf("invalid --user value '%s': UID and GID must be non-negative integers", v)
		default:
			return 0, 0, fmt.Errorf("invalid --user value '%s': username lookup is not yet supported; use numeric UID:GID (e.g. 0:0)", v)
		}
	}
	return ids[0], ids[1], nil
}

// explicitPath checks that a path-valued flag says what kind of path it holds: a bare name could be meant either way.
func explicitPath(path string) error {
	switch {
	case path == ".", path == "..", strings.HasPrefix(path, "/"), strings.HasPrefix(path, "./"), strings.HasPrefix(path, "../"):
		return nil
	}
	return fmt.Errorf("ambiguous path '%s': use './%s' for relative to workdir or '/%s' for absolute", path, path, path)
}

// rootMount parses a --root or --overlay value into a bind mount at / of the host directory it names.  A :ro or :rw suffix sets the mount's mode, which otherwise follows --read-only (readOnly).  A directory that is not there yet is let through when upper is set (the topmost overlay, with nothing over it) and the mount is writable: that layer is where the guest's changes go, so it starts empty, and simulation.BuildVFS makes it.
func rootMount(flag, value string, upper, readOnly bool) (simulation.MountSpec, error) {
	path, suffix := value, ""
	if i := strings.LastIndexByte(value, ':'); i > 0 {
		path, suffix = value[:i], value[i+1:]
		if suffix != "ro" && suffix != "rw" {
			return simulation.MountSpec{}, fmt.Errorf("%s %s: unrecognized suffix %q; valid: :ro, :rw", flag, value, suffix)
		}
	}
	if err := explicitPath(path); err != nil {
		return simulation.MountSpec{}, fmt.Errorf("%s: %w", flag, err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return simulation.MountSpec{}, fmt.Errorf("%s %s: %w", flag, path, err)
	}
	writable := suffix == "rw" || suffix == "" && !readOnly
	if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
		if !(upper && writable && errors.Is(err, fs.ErrNotExist)) {
			return simulation.MountSpec{}, fmt.Errorf("%s %s: not a directory", flag, path)
		}
	}
	ms := simulation.BindMount(abs, "/")
	switch suffix {
	case "ro":
		ms = ms.RO()
	case "rw":
		ms = ms.RW()
	}
	return ms, nil
}

// shimMain is the pre-exec guest shim entry point.  It exists in the binary from Phase 0 (per §The Shim) but is never reached until Phase 5 switches from pure ptrace to seccomp-unotify and activates the re-exec path.  Until then, the flag that selects it is an error to give.
func shimMain() {
	fmt.Fprintf(os.Stderr, "simulacra: shim path reached unexpectedly\n")
	os.Exit(125)
}
