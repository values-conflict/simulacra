//go:build linux && !posix_trap

package process_test

import (
	"os"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// The tests here look into what a tmpfs is made of, or are of the in-memory tree, so which backend the host that runs them has is not for the host to say: unless the environment names one (a CI leg that runs them on another, where the tests that are of the tree skip), it is the tree.
func init() {
	if _, set := os.LookupEnv(simulation.TmpfsBackendEnv); !set {
		os.Setenv(simulation.TmpfsBackendEnv, "builtin") //nolint:errcheck
	}
}

// tmpfsBackend is the backend that the tmpfs of the tests are made in, which the environment names.
func tmpfsBackend(t *testing.T) simulation.TmpfsBackend {
	t.Helper()
	backend, err := simulation.ParseTmpfsBackend(os.Getenv(simulation.TmpfsBackendEnv))
	if err != nil {
		t.Fatal(err)
	}
	return backend
}

// requireTree skips a test of what only the in-memory tree does (DESIGN.md says which: the numbers of its statfs, the owner of a file that has lost its name, and the refusals of an inotify watch and of an unnamed file), which a tmpfs of the kernel's or a directory of the host's does as the host does.
func requireTree(t *testing.T) {
	t.Helper()
	if backend := tmpfsBackend(t); backend != simulation.TmpfsBackendBuiltin {
		t.Skipf("a tmpfs of backend %v is the host's, which answers this as the host does", backend)
	}
}

// requireProgramsRunFromTmpfs skips a test that runs a program that is in a tmpfs where the host's tmpfs is one that programs do not run from, as a directory on a tmpfs that is mounted noexec (which is what /dev/shm is in most containers) is.
func requireProgramsRunFromTmpfs(t *testing.T) {
	t.Helper()
	if tmpfsBackend(t) != simulation.TmpfsBackendDirectory {
		return
	}
	dir := "/tmp"
	if d := os.Getenv(simulation.TmpfsDirsEnv); d != "" {
		dir = d
	}
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err == nil && st.Flags&unix.ST_NOEXEC != 0 {
		t.Skipf("%s is mounted noexec, and a program in a directory of it does not run", dir)
	}
}
