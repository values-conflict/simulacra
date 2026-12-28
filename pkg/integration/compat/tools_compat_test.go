//go:build linux

package compat

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// toolsProgram writes an executable shell script that has body, and returns its path.
func toolsProgram(t *testing.T, body string) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no shell")
	}
	path := filepath.Join(t.TempDir(), "prog")
	if err := os.WriteFile(path, []byte("#!"+sh+"\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

// A program that ends with a status is a result, with what it printed and the status, and not an error; one that is not there, or that is stopped by the time it is given, is an error.
func TestToolsHostRunsAProgram(t *testing.T) {
	if got := (HostNative{}).Name(); got != "host" {
		t.Errorf("Name = %q", got)
	}
	ctx := context.Background()
	res, err := HostNative{}.Run(ctx, toolsProgram(t, "echo \"out $*\"\necho err >&2\nexit 3\n"), "a", "b")
	if err != nil || res.ExitCode != 3 || res.Stderr != "err\n" || !strings.HasPrefix(res.Stdout, "out ") || !strings.HasSuffix(res.Stdout, "/work a b\n") {
		t.Errorf("a program that exits with 3: %+v, %v", res, err)
	}

	res, err = HostNative{}.Run(ctx, filepath.Join(t.TempDir(), "none"))
	if !errors.Is(err, fs.ErrNotExist) || res.ExitCode != 0 {
		t.Errorf("a program that is not there: %+v, %v", res, err)
	}

	ctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	res, err = HostNative{}.Run(ctx, toolsProgram(t, "echo started\nsleep 60\n"))
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "the last it printed was") {
		t.Errorf("a program that runs for too long: %+v, %v", res, err)
	}
}

// A run needs a directory of its own, and fails when it cannot have one; a layer that is not one, and a base for a run that has the host's own tree, are refused before anything is made.
func TestToolsRunsThatCannotBegin(t *testing.T) {
	ctx := context.Background()
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "gone"))
	if _, err := (HostNative{}).Run(ctx, "unused"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a host run with no temporary directory: %v", err)
	}
	for _, layer := range []Layer{Bare, Directory} {
		if _, err := (Simulacra{Binary: "unused", Layer: layer}).Run(ctx, "unused"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("a run of %s with no temporary directory: %v", Simulacra{Layer: layer}.Name(), err)
		}
	}

	if _, err := (Simulacra{Binary: "unused", Layer: Bare, Base: t.TempDir()}).Run(ctx, "unused"); err == nil || !strings.Contains(err.Error(), "no base of its own") {
		t.Errorf("a bare run with a base: %v", err)
	}
	if _, err := (Simulacra{Binary: "unused", Layer: 99}).Run(ctx, "unused"); err == nil || !strings.Contains(err.Error(), "no such layer 99") {
		t.Errorf("a layer that is not one: %v", err)
	}
}

// The tree of a host run is copied as it is, which is refused where it cannot be: a tree that is not there, and a file that no copy of a tree has (a socket).
func TestToolsHostRunsNeedATreeThatCopies(t *testing.T) {
	ctx := context.Background()
	if _, err := (HostNative{Base: filepath.Join(t.TempDir(), "gone")}).Run(ctx, "unused"); err == nil || !strings.Contains(err.Error(), "cannot copy the tree") {
		t.Errorf("a tree that is not there: %v", err)
	}
	base := t.TempDir()
	if err := unix.Mknod(filepath.Join(base, "socket"), unix.S_IFSOCK|0o600, 0); err != nil {
		t.Skipf("no socket can be made: %v", err)
	}
	if _, err := (HostNative{Base: base}).Run(ctx, "unused"); err == nil || !strings.Contains(err.Error(), "is not a file that can be copied") {
		t.Errorf("a tree with a socket: %v", err)
	}
}

// toolsGoneEntry is a directory entry whose file is removed before the walk asks what it is.
type toolsGoneEntry struct{ fs.DirEntry }

func (toolsGoneEntry) Info() (fs.FileInfo, error) { return nil, fs.ErrNotExist }

// An entry that the walk lists and that changes before it is copied is an error of the copy, with the call that found it, whatever it changed to: a link that is a file now, a file that is gone.
func TestToolsCopyOfEntriesThatChange(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	linked := map[[2]uint64]string{}
	entry := func(name string, mode os.FileMode, create func(path string) error) (path string, d fs.DirEntry) {
		t.Helper()
		path = filepath.Join(src, name)
		if err := create(path); err != nil {
			t.Fatal(err)
		}
		if mode != 0 {
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
		}
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		return path, fs.FileInfoToDirEntry(info)
	}
	file := func(path string) error { return os.WriteFile(path, []byte("x"), 0o600) }

	if err := copyEntry(src, dst, filepath.Join(src, "gone"), toolsGoneEntry{}, linked); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("an entry that cannot be told about: %v", err)
	}

	// a link that is a file by the time that it is read
	path, d := entry("link", 0, func(path string) error { return os.Symlink("target", path) })
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := file(path); err != nil {
		t.Fatal(err)
	}
	if err := copyEntry(src, dst, path, d, linked); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("a link that is a file: %v", err)
	}

	// a file that nobody can read, which is made readable for the copy, and is gone by then
	path, d = entry("unreadable", 0o200, file)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := copyEntry(src, dst, path, d, linked); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("an unreadable file that is gone: %v", err)
	}

	// a file that is gone before it is read
	path, d = entry("gone", 0o600, file)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := copyEntry(src, dst, path, d, linked); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a file that is gone: %v", err)
	}

	// a file that cannot be put in its place: the directory that it goes to is not there
	path, d = entry("kept", 0o600, file)
	if err := copyEntry(src, filepath.Join(dst, "no", "such"), path, d, linked); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a file with no directory to go to: %v", err)
	}
}
