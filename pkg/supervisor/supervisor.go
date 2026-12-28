// Package supervisor provides the high-level API for spawning and managing guest simulations under the ptrace supervisor.  Bootstrap must be called as the very first statement in main() and TestMain() before any other operation.
package supervisor

import (
	"context"
	"fmt"
	"os"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

var (
	preRaiseRlimits   [16]unix.Rlimit
	startupUmask      int
	startupOnce       sync.Once
	rlimitCaptureOnce sync.Once
	umaskOnce         sync.Once
)

// captureRlimits records the current rlimits into preRaiseRlimits exactly once.  Bootstrap() calls this before raising RLIMIT_NOFILE; runSim() calls it as a failsafe in case Bootstrap() was not called, accepting that the captured values may already reflect a raise by that point (degraded, not broken).
func captureRlimits() {
	rlimitCaptureOnce.Do(func() {
		for i := range preRaiseRlimits {
			unix.Getrlimit(i, &preRaiseRlimits[i]) //nolint:errcheck
		}
	})
}

// setupUmask records the umask this process started with, which is the one the guest starts with, and makes the supervisor's own 0, so that a file it creates for the guest gets exactly the mode asked for.  The first call records; later ones change nothing.
func setupUmask() {
	umaskOnce.Do(func() { startupUmask = unix.Umask(0) })
}

// Bootstrap sets up the process environment and, if _SIMULACRA_FUNC is set, dispatches to the named registered function and exits.  Call it as the first statement in main() and TestMain().
//
// What it does:
//   - Records the umask the process started with (the guest's), sets umask(0) for the supervisor, and raises RLIMIT_NOFILE for the supervisor process.
//   - If _SIMULACRA_FUNC is set (re-exec'd test worker), dispatches to the registered function and calls os.Exit -- never returns in that case.
//   - Phase 5 will add the --there-is-no-spoon shim check here as well.
//
// If Bootstrap() is not called (e.g. forgotten in TestMain, or embedding):
//   - Umask and rlimit capture still happen in runSim immediately before the first guest fork (failsafe).  Umask is always correct.  Rlimit values are captured at fork time rather than process start; they may already include a raise by other code -- degraded (guest sees higher RLIMIT_NOFILE than intended) but not broken (no zeros, no panics).
//   - _SIMULACRA_FUNC goes unchecked: RunRegisteredFunc silently re-execs the binary but nothing dispatches, the guest binary init runs normally, and the test hangs waiting for an exit code that never arrives.
//   - Phase 5+: Bootstrap() activates the seccomp-unotify fast path.  Forgetting it means every guest syscall pays the full PTRACE_SYSCALL round-trip -- a significant and silent performance regression.
func Bootstrap() {
	startupOnce.Do(doStartup)
	maybeDispatchFunc()
}

func doStartup() {
	captureRlimits() // must happen before the RLIMIT_NOFILE raise below
	setupUmask()
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rl); err == nil {
		const maxNofile = 1048576
		// up to the hard limit, which can be far more than a million
		rl.Cur = min(rl.Max, maxNofile)
		unix.Setrlimit(unix.RLIMIT_NOFILE, &rl) //nolint:errcheck
	}
}

// maybeDispatchFunc checks _SIMULACRA_FUNC and, if set, runs the registered function and exits the process.  Called only from Bootstrap.
func maybeDispatchFunc() {
	name := os.Getenv("_SIMULACRA_FUNC")
	if name == "" {
		return
	}
	registerMu.Lock()
	fn, ok := registeredFuncs[name]
	registerMu.Unlock()
	if !ok {
		fmt.Fprintf(os.Stderr, "simulacra: unknown func %q\n", name)
		os.Exit(125)
	}
	if err := fn(); err != nil {
		fmt.Fprintf(os.Stderr, "simulacra func %q: %v\n", name, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// Runtime manages a simulation configuration and provides Run.
type Runtime struct {
	cfg simulation.Config
}

// New returns a Runtime configured by cfg.
func New(cfg simulation.Config) *Runtime {
	return &Runtime{cfg: cfg}
}

// Close releases any Runtime-level resources.
func (rt *Runtime) Close() {}

// Run executes binary with args under the simulation and returns the result.
func (rt *Runtime) Run(ctx context.Context, binary string, args ...string) (*simulation.RunResult, error) {
	sim, err := simulation.NewSimulation(rt.cfg)
	if err != nil {
		return nil, err
	}
	return runSim(ctx, sim, binary, args, false)
}
