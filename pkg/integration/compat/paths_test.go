//go:build linux && !posix_trap

package compat

import (
	_ "embed"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

//go:embed testdata/paths_args.c
var pathsArgsSource string

// The paths_args program gives the calls that take a name, or a name and a directory descriptor, arguments at the edge of what they accept (flags that they do not know, a descriptor that is a file, a pipe or closed, an empty name, a buffer with less room than the answer), and says what each answered.
func TestPathsArgs(t *testing.T) {
	dir := t.TempDir()
	program := build(t, dir, "paths_args", commonSource+pathsArgsSource)
	// the calls that the host's kernel answers for arguments that it refuses are the ones that are made: a filter in front of it (a container's) that does not know a newer call answers first, and its answer is not the kernel's order of checks that the supervisor's is to be compared with
	leftOut := ","
	for _, call := range []struct {
		name string
		nr   uintptr
		args []uintptr
	}{
		{"faccessat2", 439, []uintptr{pathsAtFDCWD, 0, 0, 0x4000}},
		{"fchmodat2", 452, []uintptr{pathsAtFDCWD, 0, 0, 0x4000}},
	} {
		if !pathsHostRefuses(call.nr, unix.EINVAL, call.args...) {
			t.Logf("%s: the host answers it with something other than EINVAL for flags that it does not know, which is a filter's: left out", call.name)
			leftOut += call.name + ","
		}
	}
	compare(t, "paths_args", program, simulacraCommand(t, dir), "", leftOut)
}

// pathsAtFDCWD is AT_FDCWD as the register of a call has it.
const pathsAtFDCWD = ^uintptr(99)

// pathsHostRefuses says whether the host's own kernel answers the call, given arguments that it refuses before it reads any address, with want.  Where a filter answers first, or the kernel does not have the call, the answer is another.
func pathsHostRefuses(nr uintptr, want unix.Errno, args ...uintptr) bool {
	var a [6]uintptr
	copy(a[:], args)
	_, _, errno := unix.Syscall6(nr, a[0], a[1], a[2], a[3], a[4], a[5])
	return errno == want
}

//go:embed testdata/paths_links.c
var pathsLinksSource string

// The paths_links program makes names for files that are given by a descriptor, by the empty name and by the link of the descriptor in /proc, and says what each answered.
func TestPathsLinks(t *testing.T) {
	dir := t.TempDir()
	program := build(t, dir, "paths_links", commonSource+pathsLinksSource)
	compare(t, "paths_links", program, simulacraCommand(t, dir), "")
}

//go:embed testdata/paths_xattr.c
var pathsXattrSource string

// The paths_xattr program reads, sets, lists and removes extended attributes by name, by link and by descriptor, with the edge arguments of each, and says what each answered.
func TestPathsXattr(t *testing.T) {
	dir := t.TempDir()
	// the files of the host's own (a run that is bare, and the host's kernel) keep an attribute only where their filesystem has the user namespace, which the trees of simulacra always have
	probe := filepath.Join(dir, "probe")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(probe, "user.probe", []byte("1"), 0); err != nil {
		t.Skipf("the temporary directory has no user extended attributes: %v", err)
	}
	program := buildStatic(t, dir, "paths_xattr", commonSource+pathsXattrSource)
	compare(t, "paths_xattr", program, simulacraCommand(t, dir), pathsTree(t, program))
}

// pathsTree makes the tree that a program is run over, which is the whole of what the guest has for a root, with the program in it, and returns it.  A run over a tree has the host's own files left out (a bare run is of those), which is what a program that changes the attributes of files needs: the host's files keep them only as the filesystem does.
func pathsTree(t *testing.T, program string) string {
	t.Helper()
	data, err := os.ReadFile(program)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, BaseProgram), data, 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

func init() {
	const lost = "a file of a directory layer whose name is gone has the attributes that the Residual keeps by that name, which the supervisor does not look up for a descriptor: reading them is ENOENT, and changing them is EACCES, where the kernel has the file's own"
	knownDifferences["paths_xattr"] = map[string]map[string]string{
		"directory-layer": {
			"fgetxattr-after-the-name-is-lost":    lost,
			"flistxattr-after-the-name-is-lost":   lost,
			"fsetxattr-after-the-name-is-lost":    lost,
			"fremovexattr-after-the-name-is-lost": lost,
		},
	}
}

//go:embed testdata/paths_openat2.c
var pathsOpenat2Source string

// The paths_openat2 program gives openat2 structures of each size, flags that it refuses, and names that lead out of where each restriction keeps them, and says what each answered.
func TestPathsOpenat2(t *testing.T) {
	if !pathsHostRefuses(437, unix.EINVAL, pathsAtFDCWD, 0, 0, 0) {
		t.Skip("the host answers openat2 with something other than EINVAL for a structure of no size, which is a filter's, or the kernel has no such call")
	}
	dir := t.TempDir()
	program := build(t, dir, "paths_openat2", commonSource+pathsOpenat2Source)
	compare(t, "paths_openat2", program, simulacraCommand(t, dir), "")
}

func init() {
	// the VFS does not give /proc a mount of its own, so a name that leads into it does not cross from one
	const proc = "RESOLVE_NO_XDEV does not refuse a name that leads into /proc, which the VFS does not take for another mount than the root's (/dev, which it does, is refused)"
	procs := map[string]string{"no-xdev-into-proc": proc, "no-xdev-proc-root": proc}
	knownDifferences["paths_openat2"] = map[string]map[string]string{"in-memory": procs, "directory-layer": procs, "bare": procs}
}

//go:embed testdata/paths_lower.c
var pathsLowerSource string

// pathsLowerTree is the tree of the layers program with the names that the paths_lower program needs added to it: a file that may be written and not read.
func pathsLowerTree(t *testing.T, program string) string {
	t.Helper()
	root := layersTree(t, program)
	write := func(name, data string, mode os.FileMode) {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	write("wo", "wo\n", 0o200)
	return root
}

// The paths_lower program changes files of the layer below that may not be read and moves along a listing that is made of both layers.
func TestPathsLower(t *testing.T) {
	dir := t.TempDir()
	program := buildStatic(t, dir, "paths_lower", commonSource+pathsLowerSource)
	compare(t, "paths_lower", program, simulacraCommand(t, dir), pathsLowerTree(t, program))
}

func init() {
	exchange := func() map[string]string {
		const why = "a file of the layer below is not exchanged with another (EXDEV), as overlayfs does without redirects: each name would show the other's layer below through the file swapped onto it"
		return map[string]string{"rename-exchange-lower-with-new": why, "u-after-exchange": why, "f1-after-exchange": why}
	}
	copied := func() map[string]string {
		return unlessRoot(map[string]string{
			"utimensat-unreadable": unreadable,
			"truncate-write-only":  unreadable,
			"link-unreadable":      unreadable,
			"rename-unreadable":    unreadable,
		})
	}
	knownDifferences["paths_lower"] = map[string]map[string]string{
		"in-memory": merge(merge(exchange(), copied()), unlessRoot(map[string]string{
			"chown-unreadable":       unreadable,
			"setxattr-write-only":    unreadable,
			"removexattr-write-only": unreadable,
		})),
		"directory-layer": merge(exchange(), copied()),
	}
}

//go:embed testdata/paths_busy.c
var pathsBusySource string

// The paths_busy program runs a copy of itself and opens it for writing while it runs and after it has ended, and says what each answered.
func TestPathsBusy(t *testing.T) {
	dir := t.TempDir()
	program := build(t, dir, "paths_busy", commonSource+pathsBusySource)
	compare(t, "paths_busy", program, simulacraCommand(t, dir), "")
}

func init() {
	runsWhatItBuilds["paths_busy"] = true // it runs a copy of itself, which a tmpfs that programs do not run from does not let it
}
