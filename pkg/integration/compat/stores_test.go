//go:build linux && !posix_trap

package compat

import (
	_ "embed"
	"testing"

	"golang.org/x/sys/unix"
)

//go:embed testdata/stores_held.c
var storesHeldSource string

// The stores_held program changes the extended attributes of a file that it holds open by its descriptor, as the file has a name, another, and none, and of descriptors that are not files of the tree.  Each layer is to answer as the real kernel does.
func TestStoresHeldFiles(t *testing.T) {
	dir := t.TempDir()
	if err := unix.Setxattr(dir, "user.stores", []byte("x"), 0); err != nil {
		t.Skipf("the temporary directory has no extended attributes of the user's: %v", err)
	}
	program := build(t, dir, "stores_held", commonSource+storesHeldSource)
	compare(t, "stores_held", program, simulacraCommand(t, dir), "")
}

func init() {
	// a file with no name has no record, where the attributes of a file of a directory layer are kept, and the host's own file is not asked for them (DESIGN.md, the file that a guest holds open is found by where the kernel says it is)
	const nameless = "the attributes of a file of a directory layer are the Residual's, by its name, and a file with no name has none: the host's own file is not asked, and what a guest sets of it by its descriptor is made by its own kernel by the path of a descriptor of the supervisor's, which a non-dumpable supervisor forbids until descriptors are injected (PHASES.md, Phase 8)"
	const unrecorded = "a bare run has no Residual to keep an attribute in, and refuses it (EPERM): DESIGN.md, a bare simulacra run"
	held := func() map[string]string {
		m := map[string]string{}
		for _, label := range []string{
			"fgetxattr-a-with-no-name", "fgetxattr-d-with-no-name", "flistxattr-with-no-name", "fgetxattr-a-removed", "fgetxattr-b-after-the-changes",
		} {
			m[label] = nameless
		}
		return m
	}
	bare := held()
	for _, label := range []string{
		"setxattr-by-name", "fsetxattr-with-a-name", "fgetxattr-a-with-a-name", "fgetxattr-b-with-a-name", "flistxattr-with-a-name",
		"fsetxattr-with-another-name", "getxattr-by-the-other-name",
	} {
		bare[label] = unrecorded
	}
	knownDifferences["stores_held"] = map[string]map[string]string{
		"directory-layer": held(),
		"bare":            bare,
	}
}
