package scratch

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// toolsWithNoFileSpace runs f with a limit of no bytes for the size of a file, which makes a write to a file of the disk fail (EFBIG) as a full disk does.  The limit is lifted as f returns, before anything else of the process writes a file.
func toolsWithNoFileSpace(t *testing.T, f func()) {
	t.Helper()
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 0, Max: old.Max}); err != nil {
		t.Skipf("the limit of file sizes cannot be lowered: %v", err)
	}
	defer func() {
		if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
			t.Fatal(err)
		}
	}()
	f()
}

// A lock file that cannot be written is no lock: Hold says why, and what it made is the file of a directory that is not yet held, which no sweep takes.
func TestToolsHoldWhenTheLockCannotBeWritten(t *testing.T) {
	parent := t.TempDir()
	dir, err := os.MkdirTemp(parent, Prefix)
	if err != nil {
		t.Fatal(err)
	}
	var release func()
	toolsWithNoFileSpace(t, func() { release, err = Hold(dir) })
	if !errors.Is(err, syscall.EFBIG) || release != nil {
		t.Fatalf("Hold = %p, %v, want the error of a write that does not fit", release, err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, lockName)); err != nil || len(got) != 0 {
		t.Errorf("the lock file is %q, %v, want one that is there and empty", got, err)
	}
	sweep(parent, noMounts(t))
	if !exists(dir) {
		t.Error("the directory of a lock that was never held was taken away")
	}
}

// A directory that is abandoned and cannot be taken away (its parent does not let it go) is left, and the sweep says so and goes on to the next.
func TestToolsSweepOfADirectoryThatCannotBeTakenAway(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can remove from any directory")
	}
	parent := t.TempDir()
	stuck, release := supervisorDir(t, parent)
	release()
	if err := os.WriteFile(filepath.Join(stuck, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(parent, 0o700) }) //nolint:errcheck // so that the directory is removed after the test

	var logged bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	defer slog.SetDefault(old)
	sweep(parent, noMounts(t))

	if !exists(stuck) {
		t.Error("the directory was taken out of a parent that does not let it go")
	}
	if !strings.Contains(logged.String(), "cannot be taken away") || strings.Contains(logged.String(), "took away") {
		t.Errorf("the sweep said:\n%s", &logged)
	}
}

// The mount table is what the file says, and a file that is not there is an error, which the sweep takes as no table.
func TestToolsReadMountPoints(t *testing.T) {
	file := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(file, []byte("22 1 0:21 / / rw - ext4 /dev/sda1 rw\n40 22 0:35 / /tmp/a\\040b rw - tmpfs tmpfs rw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readMountPoints(file)
	if err != nil || len(got) != 2 || got[0] != "/" || got[1] != "/tmp/a b" {
		t.Errorf("readMountPoints = %q, %v", got, err)
	}
	if got, err := readMountPoints(filepath.Join(t.TempDir(), "none")); err == nil || got != nil {
		t.Errorf("readMountPoints of a file that is not there = %q, %v", got, err)
	}
}
