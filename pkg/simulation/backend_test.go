package simulation

import "os"

// The tests of this package that look into a tmpfs look into the in-memory tree, so the backend is not for the host that runs them to pick: unless the environment names one, it is the tree.  The tests of the choice of a backend clear it ([newFakeHost]).
func init() {
	if _, set := os.LookupEnv(TmpfsBackendEnv); !set {
		os.Setenv(TmpfsBackendEnv, "builtin") //nolint:errcheck
	}
}
