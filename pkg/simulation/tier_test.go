package simulation

import "os"

// The tests of this package that look into a tmpfs look into the in-memory tree, so the tier is not for the host that runs them to pick: unless the environment names one, it is the tree.  The tests of the choice of a tier clear it ([newFakeHost]).
func init() {
	if _, set := os.LookupEnv(TmpfsTierEnv); !set {
		os.Setenv(TmpfsTierEnv, "memory") //nolint:errcheck
	}
}
