// simulacra-gvx is a prototype of the simulacra CLI UX on top of the gvx Sentry kernel (a gVisor derivative with a Go SDK) instead of simulacra's own ptrace supervisor.
//
// Usage:
//
//	simulacra-gvx run [options] [--] COMMAND [ARGS...]
//
// See README.md for what maps cleanly, what is approximated, and what is not expressible.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/rungvx"
	"z.gfire.dev/gvx/pkg/tcpip/nftables"
)

func main() {
	// the unix-socket helper child (sockets.go) is rungvx's own, reused unchanged: it dials only the host socket paths on its command line
	if len(os.Args) > 1 && os.Args[1] == unixForwardHelperSubcmd {
		os.Exit(rungvx.Main(os.Args[1:]))
	}

	// signals are proxied to the guest once it runs (signals.go), so there is deliberately no NotifyContext here
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	root := &cobra.Command{
		Use:               "simulacra-gvx",
		Short:             "simulacra UX on the gvx kernel (prototype)",
		SilenceUsage:      true,
		SilenceErrors:     true,
		DisableAutoGenTag: true,
	}
	root.AddCommand(newRunCmd())

	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "simulacra-gvx:", err)
		os.Exit(125)
	}
}

// runFlags holds the parsed flags of the run subcommand.
type runFlags struct {
	logLevel  string
	logOutput string
	debug     bool

	layers layerSpec

	user     string
	hostname string
	workdir  string
	network  string
	envs     []string
	envUnset []string
	envClear bool
	capAdd   []string
	capDrop  []string
	nftables bool
}

func newRunCmd() *cobra.Command {
	var f runFlags

	cmd := &cobra.Command{
		Use:   "run [flags] COMMAND [ARGS...]",
		Short: "run a command inside a simulation",
		Long: `Run COMMAND inside a gvx sandbox with the host filesystem as the guest root.

With no layer flags the guest sees the host filesystem (an implicit --root /) and
writes pass through to the host.  --in-memory makes every write ephemeral;
--overlay DIR persists writes under DIR as gvx ext4lite images.

Exit codes:
  0-124   guest exit status, propagated
  125     startup error (bad flag, unsupported feature, sandbox creation failure)
  126     guest binary found but not executable
  127     guest binary not found`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCommand(cmd.Context(), &f, args)
		},
	}

	fl := cmd.Flags()
	fl.StringVar(&f.logLevel, "log-level", "warn", "log verbosity: warn|info|debug")
	fl.BoolVar(&f.debug, "debug", false, "shorthand for --log-level=debug")
	fl.StringVar(&f.logOutput, "log-output", "", "redirect simulacra-gvx log output to PATH (default: stderr); - means stdout; /dev/null discards")

	funcFlag(fl, "root", "base layer at /, `PATH[:ro|:rw]` (default: implicit /)", f.layers.addRoot)
	funcFlag(fl, "overlay", "overlay layer at /, `PATH[:ro|:rw]`; PATH holds persistent gvx upper images", f.layers.addOverlay)
	fl.BoolVar(&f.layers.inMemory, "in-memory", false, "ephemeral topmost layer at /; all writes vanish at exit")
	funcFlag(fl, "mount", "extra mount, `type=bind|tmpfs,src=PATH,dst=PATH[,ro][,rw][,size=N]`", f.layers.addMount)
	funcFlag(fl, "tmpfs", "shorthand for --mount type=tmpfs,dst=`PATH`", func(p string) error {
		return f.layers.addMount("type=tmpfs,dst=" + p)
	})
	fl.BoolVar(&f.layers.readOnly, "read-only", false, "default every mount to read-only")

	fl.StringVar(&f.user, "user", "0:0", "guest identity `UID:GID` (numeric)")
	fl.StringVar(&f.hostname, "hostname", "", "guest hostname (default: the host's, snapshotted at start)")
	fl.StringVar(&f.workdir, "workdir", "", "initial guest working `directory` (default: the host cwd)")
	fl.StringVar(&f.network, "network", "nat", "guest network: nat|none")
	fl.StringArrayVar(&f.envs, "env", nil, "set `KEY=VAL` in the guest (repeatable)")
	fl.StringArrayVar(&f.envUnset, "env-unset", nil, "remove `KEY` from the guest environment (repeatable)")
	fl.BoolVar(&f.envClear, "env-clear", false, "start from an empty guest environment")
	fl.StringArrayVar(&f.capAdd, "cap-add", nil, "add a virtual capability, `CAP_NAME` or ALL (repeatable); only NET_RAW is enforced by the gvx backend")
	fl.StringArrayVar(&f.capDrop, "cap-drop", nil, "drop a virtual capability, `CAP_NAME` or ALL (repeatable); only NET_RAW is enforced by the gvx backend")
	fl.BoolVar(&f.nftables, "experimental-nftables", false, "enable gvx's inherited (upstream test-only, not thread-safe) nftables netlink support; process-global")

	// everything after the command name belongs to the guest, so `simulacra-gvx run ls -la /` must not parse -l
	fl.SetInterspersed(false)
	return cmd
}

// funcValue adapts a callback to pflag.Value so repeatable, order-sensitive flags (--overlay, --mount) can feed the layer parser directly; pflag 1.0.6 has no FlagSet.Func.
type funcValue func(string) error

func (f funcValue) String() string     { return "" }
func (f funcValue) Set(s string) error { return f(s) }
func (f funcValue) Type() string       { return "string" }

func funcFlag(fl *pflag.FlagSet, name, usage string, fn func(string) error) {
	fl.Var(funcValue(fn), name, usage)
}

// exitErr carries a specific process exit code through RunE.
type exitErr struct {
	code int
	err  error
}

func (e *exitErr) Error() string { return e.err.Error() }
func (e *exitErr) Unwrap() error { return e.err }

func runCommand(ctx context.Context, f *runFlags, args []string) error {
	if err := runGuest(ctx, f, args); err != nil {
		var ee *exitErr
		if errors.As(err, &ee) {
			fmt.Fprintln(os.Stderr, "simulacra-gvx:", ee.err)
			os.Exit(ee.code)
		}
		return err
	}
	return nil
}

func runGuest(ctx context.Context, f *runFlags, args []string) error {
	log, closeLog, err := newLogger(f)
	if err != nil {
		return err
	}
	defer closeLog()

	cfg, err := buildConfig(ctx, f, args, log)
	if err != nil {
		return err
	}

	if len(cfg.UnixForwards) > 0 {
		// spawned now, while this process can still fork and open sockets: gvx's lockdown forbids both once the guest's sandbox exists
		stopSockets, err := startSocketHelper(ctx, cfg.UnixForwards)
		if err != nil {
			return &exitErr{125, err}
		}
		defer stopSockets()
	}

	if f.nftables {
		// gvx inherits upstream gVisor's nftables netlink front-end and rule interpreter but gates it behind this package-level switch, read when the guest netstack is built, so it must flip before gvx.New; global to the process, which is fine for a one-sandbox CLI
		nftables.EnableNFTables()
		log.InfoContext(ctx, "nftables enabled (experimental, upstream test-only)")
	}

	proxy, err := newSignalProxy()
	if err != nil {
		return &exitErr{125, fmt.Errorf("signal proxy: %w", err)}
	}
	cfg.ControlListener, cfg.ControlToken = proxy.ln, proxy.token

	sb, err := gvx.New(ctx, cfg)
	if err != nil {
		return classify(args[0], fmt.Errorf("create sandbox: %w", err))
	}
	defer sb.Close()
	log.InfoContext(ctx, "execution backend", "platform", sb.PlatformName(), "fallback", sb.FallbackReason())

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	go func() {
		if err := sb.ServeControl(runCtx); err != nil && runCtx.Err() == nil {
			log.WarnContext(runCtx, "signal proxy control server stopped", "err", err)
		}
	}()
	go proxy.run(runCtx, log, cancelRun)

	code, err := sb.Run(runCtx)
	if err != nil {
		return classify(args[0], fmt.Errorf("run: %w", err))
	}
	// os.Exit skips defers; close explicitly so gvx releases its host fds and kernel objects first
	sb.Close()
	closeLog()
	os.Exit(code)
	return nil
}

// classify maps gvx failures onto simulacra's exit-code contract.  gvx has no sentinel for exec-resolution failures, so this matches its message text, the same compromise main.go in the ptrace implementation makes today.
func classify(cmd string, err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "not found in guest rootfs"):
		return &exitErr{127, fmt.Errorf("%s: not found", cmd)}
	case strings.Contains(msg, "permission denied"):
		return &exitErr{126, fmt.Errorf("%s: permission denied", cmd)}
	}
	return &exitErr{125, err}
}

// newLogger builds the slog logger: stderr by default (stdout belongs to the guest), discard for /dev/null, stdout only on an explicit `-`.
func newLogger(f *runFlags) (*slog.Logger, func(), error) {
	if f.debug {
		f.logLevel = "debug"
	}
	var lvl slog.Level
	switch f.logLevel {
	case "warn":
		lvl = slog.LevelWarn
	case "info":
		lvl = slog.LevelInfo
	case "debug":
		lvl = slog.LevelDebug
	default:
		return nil, nil, fmt.Errorf("invalid --log-level value %q; valid: warn, info, debug", f.logLevel)
	}
	var w io.Writer = os.Stderr
	closeFn := func() {}
	switch f.logOutput {
	case "":
	case "-":
		w = os.Stdout
	case "/dev/null":
		w = io.Discard
	default:
		lf, err := os.Create(f.logOutput)
		if err != nil {
			return nil, nil, fmt.Errorf("open --log-output: %w", err)
		}
		w, closeFn = lf, func() { lf.Close() }
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: lvl})), closeFn, nil
}

// buildConfig is the pure-ish translation from simulacra flags to a gvx.Config; separate from runGuest so tests can assert on it without booting a kernel.
func buildConfig(ctx context.Context, f *runFlags, args []string, log *slog.Logger) (gvx.Config, error) {
	uid, gid, err := parseUser(f.user)
	if err != nil {
		return gvx.Config{}, err
	}

	mounts, err := f.layers.gvxMounts(slogCtx{log})
	if err != nil {
		return gvx.Config{}, err
	}

	caps, err := resolveCaps(f.capDrop, f.capAdd, uid == 0)
	if err != nil {
		return gvx.Config{}, err
	}
	// gvx models exactly one capability-shaped knob (raw sockets); anything else that differs from the user's baseline is accepted-but-unenforced, and must be loud about it
	baseline, _ := resolveCaps(nil, nil, uid == 0)
	for _, c := range capNames {
		if c != "NET_RAW" && caps[c] != baseline[c] {
			log.WarnContext(ctx, "capability change is not enforced by the gvx backend", "cap", "CAP_"+c, "requested", caps[c])
		}
	}

	hostname := f.hostname
	if hostname == "" {
		// the spec wants live delegation to the host's name; gvx owns its UTS state, so a start-time snapshot is the closest thing
		hostname, _ = os.Hostname()
	}

	var net gvx.NetworkMode
	switch f.network {
	case "nat":
		net = gvx.NetModeNAT
	case "none":
		net = gvx.NetModeNone
	default:
		return gvx.Config{}, fmt.Errorf("invalid --network value %q; valid: nat, none", f.network)
	}

	workdir := f.workdir
	if workdir == "" && f.layers.root == "" {
		// implicit root is the host's /, so the host cwd is a valid guest path when it is under a mounted tree
		if wd, err := os.Getwd(); err == nil {
			workdir = wd
		}
	}

	tty := isTTY(os.Stdin) && isTTY(os.Stdout)
	cfg := gvx.Config{
		Platform:     gvx.PlatformAuto,
		NetworkMode:  net,
		Mounts:       mounts,
		Argv:         args,
		Envv:         buildEnv(f),
		User:         fmt.Sprintf("%d:%d", uid, gid),
		Hostname:     hostname,
		WorkDir:      workdir,
		Stdin:        os.Stdin,
		Stdout:       os.Stdout,
		Stderr:       os.Stderr,
		TTY:          tty,
		NetRaw:       caps["NET_RAW"],
		UnixForwards: f.layers.forwards,
		// iptables inside the guest (dockerd's bridge) needs packet writes along with raw sockets
		AllowPacketSocketWrite: caps["NET_RAW"],
		// virtual-root semantics: sudo/su need setuid binaries honoured, and the spec's fakeroot model has no "ignore suid" mode
		AllowSUID: true,
		Warnings:  slogWriter{ctx, log, slog.LevelWarn},
	}
	if log.Enabled(ctx, slog.LevelDebug) {
		cfg.DebugLog = slogWriter{ctx, log, slog.LevelDebug}
	}
	return cfg, nil
}

// buildEnv applies the --env-clear / --env-unset / --env order: inherit (or not), drop unsets, then overrides win.
func buildEnv(f *runFlags) []string {
	var env []string
	if !f.envClear {
		env = os.Environ()
	}
	drop := map[string]bool{}
	for _, k := range f.envUnset {
		drop[k] = true
	}
	var out []string
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if !drop[k] {
			out = append(out, kv)
		}
	}
	return append(out, f.envs...)
}

// parseUser enforces the numeric UID:GID-only contract, GID required.
func parseUser(s string) (uid, gid uint32, err error) {
	us, gs, ok := strings.Cut(s, ":")
	if !ok {
		return 0, 0, fmt.Errorf("invalid --user value %q: GID is required; use UID:GID format (e.g. 1000:1000)", s)
	}
	parse := func(v string) (uint32, error) {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			if errors.Is(err, strconv.ErrRange) {
				return 0, fmt.Errorf("invalid --user value %q: UID/GID exceeds uint32 maximum (4294967295)", s)
			}
			if _, nerr := strconv.ParseInt(v, 10, 64); nerr != nil && v != "" && v[0] != '-' {
				return 0, fmt.Errorf("invalid --user value %q: username lookup is not yet supported; use numeric UID:GID (e.g. 0:0)", s)
			}
			return 0, fmt.Errorf("invalid --user value %q: UID and GID must be non-negative integers", s)
		}
		return uint32(n), nil
	}
	if uid, err = parse(us); err != nil {
		return 0, 0, err
	}
	if gid, err = parse(gs); err != nil {
		return 0, 0, err
	}
	return uid, gid, nil
}

func isTTY(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

// slogWriter adapts gvx's line-oriented io.Writer log hooks onto slog.
type slogWriter struct {
	ctx context.Context
	log *slog.Logger
	lvl slog.Level
}

func (w slogWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if line != "" {
			w.log.Log(w.ctx, w.lvl, line, "source", "gvx")
		}
	}
	return len(p), nil
}
