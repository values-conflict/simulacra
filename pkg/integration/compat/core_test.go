//go:build linux && !posix_trap

package compat

import (
	_ "embed"
	"testing"
)

//go:embed testdata/core_prctl.c
var corePrctlSource string

//go:embed testdata/core_unshare.c
var coreUnshareSource string

// The prctl program sets and gets the dumpable flag and the child subreaper flag, and says who adopts the orphans of a process that is a subreaper and of one that is not.
func TestCorePrctl(t *testing.T) {
	dir := t.TempDir()
	program := build(t, dir, "core_prctl", commonSource+corePrctlSource)
	compare(t, "core_prctl", program, simulacraCommand(t, dir), "")
}

func init() {
	// the first process of a guest is the init of its PID namespace, which the kernel hands every orphan of the namespace that no subreaper below it claims (DESIGN.md, "Orphan reaping"), where on the host the first process is one among the test's
	const init1 = "the first process of a guest adopts the orphans that no subreaper claims, as the init of its PID namespace does; on the host the program is one process among others, and they are the host's"
	adopted := map[string]string{
		"adopted-without-being-a-subreaper": init1,
		"adopted-after-the-flag-is-cleared": init1,
	}
	knownDifferences["core_prctl"] = map[string]map[string]string{
		"in-memory":       adopted,
		"directory-layer": adopted,
		"bare":            adopted,
	}
}

// The unshare program has a thread give up what it shares of the descriptor table and of the working directory, and says what each of the threads sees of the other's changes.
func TestCoreUnshare(t *testing.T) {
	dir := t.TempDir()
	program := build(t, dir, "core_unshare", commonSource+coreUnshareSource)
	compare(t, "core_unshare", program, simulacraCommand(t, dir), "")
}
