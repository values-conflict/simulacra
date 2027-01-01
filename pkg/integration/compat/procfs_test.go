//go:build linux && !posix_trap

package compat

import (
	_ "embed"
	"testing"
)

//go:embed testdata/procfs.c
var procfsSource string

// The procfs program reads the files of its own task and of the tasks around it in /proc, and names the numbers that lead nowhere: what it says is what the kernel says of the relations between what /proc has and what the calls say, though the numbers are the guest's own.
func TestProcfs(t *testing.T) {
	dir := t.TempDir()
	program := build(t, dir, "procfs", commonSource+procfsSource)
	compare(t, "procfs", program, simulacraCommand(t, dir), "")
}
