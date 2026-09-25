package supervisor

import (
	"context"
	"fmt"
	"os"
	"sync"

	"github.com/values-conflict/simulacra/pkg/envs"
	"github.com/values-conflict/simulacra/pkg/simulation"
)

// Func is an opaque handle returned by [RegisterFunc]. Pass it to [Runtime.RunRegisteredFunc] to run the function as a guest.  Always use the return value of RegisterFunc -- never construct Func values directly, because direct construction bypasses duplicate-name detection.
type Func string

var (
	registeredFuncs = map[string]func() error{}
	registerMu      sync.Mutex
)

// RegisterFunc registers fn under name for use by RunRegisteredFunc.
//
// Call from package-level var declarations in test files so the function is registered before Bootstrap runs.  Panics on duplicate name.
func RegisterFunc(name string, fn func() error) Func {
	registerMu.Lock()
	defer registerMu.Unlock()
	if _, exists := registeredFuncs[name]; exists {
		panic(fmt.Sprintf("simulacra: duplicate RegisterFunc name %q", name))
	}
	registeredFuncs[name] = fn
	return Func(name)
}

// RunRegisteredFunc runs fn as a guest process under the simulation.  It re-execs the current test binary with _SIMULACRA_FUNC=fn; Bootstrap dispatches to fn and the binary exits.
//
// A result with ExitCode==0 means fn returned nil.
func (rt *Runtime) RunRegisteredFunc(ctx context.Context, fn Func) (*simulation.RunResult, error) {
	cfg := rt.cfg
	cfg.Environ = envs.Set(cfg.Environ, "_SIMULACRA_FUNC", string(fn))
	sim, err := simulation.NewSimulation(cfg)
	if err != nil {
		return nil, err
	}
	return runSim(ctx, sim, preRaiseRlimits, os.Args[0], []string{"-test.run=^$", "-test.v=false"})
}
