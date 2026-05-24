//go:build linux && posix_trap

package supervisor

import (
	"context"
	"errors"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

func runSim(ctx context.Context, sim *simulation.Simulation, preRaise [16]unix.Rlimit, binary string, args []string) (*simulation.RunResult, error) {
	_ = ctx
	_ = sim
	_ = preRaise
	_ = binary
	_ = args
	return nil, errors.New("posix_trap frontend not yet implemented end-to-end")
}
