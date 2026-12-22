//go:build linux

package ptrace

import (
	"os"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// The tests here look into the in-memory tree, so the backend is not for the host that runs them to pick: unless the environment names one, it is the tree.
func init() {
	if _, set := os.LookupEnv(simulation.TmpfsBackendEnv); !set {
		os.Setenv(simulation.TmpfsBackendEnv, "builtin") //nolint:errcheck
	}
}
