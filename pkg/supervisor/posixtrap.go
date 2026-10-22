//go:build linux && posix_trap

package supervisor

import (
	"context"
	"errors"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

func runSim(ctx context.Context, sim *simulation.Simulation, binary string, args []string, hostBinary bool) (*simulation.RunResult, error) {
	_ = ctx
	_ = sim
	_ = binary
	_ = args
	_ = hostBinary
	return nil, errors.New("posix_trap frontend not yet implemented end-to-end")
}
