//go:build linux && !posix_trap

package vfs_test

import (
	"os"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// The tests here are of what a tmpfs of the tree does, so the tier is not for the host that runs them to pick: unless the environment names one, it is the tree.
func init() {
	if _, set := os.LookupEnv(simulation.TmpfsTierEnv); !set {
		os.Setenv(simulation.TmpfsTierEnv, "memory") //nolint:errcheck
	}
}
