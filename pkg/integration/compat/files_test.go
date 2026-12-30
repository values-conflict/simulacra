//go:build linux && !posix_trap

package compat

import (
	"context"
	_ "embed"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/internal/covdir"
	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
	"golang.org/x/sys/unix"
)

// commonSource is what the programs that say what they saw have in common, which is put before each.
//
//go:embed testdata/common.h
var commonSource string

//go:embed testdata/files.c
var filesSource string

//go:embed testdata/fds.c
var fdsSource string

//go:embed testdata/opens.c
var opensSource string

//go:embed testdata/layers.c
var layersSource string

//go:embed testdata/procs.c
var procsSource string

//go:embed testdata/badptr.c
var badptrSource string

//go:embed testdata/tools.sh
var toolsSource string

//go:embed testdata/dev.sh
var devSource string

//go:embed testdata/par.sh
var parSource string

//go:embed testdata/pkg.sh
var pkgSource string

//go:embed testdata/walk.c
var walkSource string

// knownDifferences are the things a program sees differently on simulacra than on the real kernel, which are not yet put right: for each program, and each backend, the label of what it printed, and why.  A label that is here and no longer differs fails the test, so that the list says what is true.
var knownDifferences = map[string]map[string]map[string]string{
	// what a bare run refuses of the host's own files, which nothing keeps a record of
	"files": {
		"bare": merge(setuidFiles(), onlyRoot(map[string]string{
			"mknod-char-device": deviceNodes,
			"tree ./cdev":       deviceNodes,
			"tree ./ro/l":       "the file of ./a (a root links it into a directory that it may not write to, which a user may not, so that only root has the name), whose mode is the setuid difference's: a refused chmod is refused whole, 755 and all",
		})),
	},
	"fds": {
		"in-memory":       inBoth(),
		"directory-layer": without(inBoth(), "fstat-dir-removed"), // a directory of a directory layer has a host directory to ask
	},
	// an unnamed file of a directory that is not written: a user is refused by the directory's mode, as the kernel does, and a root is not, so that what is left is the answer of a directory (EOPNOTSUPP) where the kernel makes the file
	"opens": {
		"directory-layer": tmpfileOfRoot(),
		"bare":            tmpfileOfRoot(),
	},
	// what the supervisor answers of an address whatever it is
	"badptr": {
		"in-memory":       badAddressDifferences(true),
		"directory-layer": badAddressDifferences(true),
		"bare":            badAddressDifferences(false),
	},
	// what the first process of a guest is: the init of a PID namespace, which has no parent to say
	"procs": {
		"in-memory":       initHasNoParent(),
		"directory-layer": initHasNoParent(),
		"bare":            initHasNoParent(),
	},
	// what a layer over another is, which a copy of the tree on the host is not: these are the ways that an overlay differs from the filesystem it is over, and the ones of the supervisor not being the host's root
	"layers": {
		"in-memory": merge(overlayDifferences(), unlessRoot(map[string]string{
			"chmod-lower-no-access": unreadable,
			"open-after-chmod":      unreadable,
			"after ./mode0":         unreadable,
		})),
		"directory-layer": merge(overlayDifferences(), unlessRoot(map[string]string{
			"open-after-chmod": "the guest's record gives the file a mode that its user may read, and the host's file is still one that the host user may not: the kernel is asked to open the host's",
		})),
	},
}

// unlessRoot is the differences that only a user who is not root has: root reads every file, and so does a supervisor that is root (the docker-default leg of CI runs the test as root, which is also what compares virtual root with a real one).
func unlessRoot(m map[string]string) map[string]string {
	if os.Getuid() == 0 {
		return nil
	}
	return m
}

// onlyRoot is the differences that only a root has: what the host lets it do, which a bare run refuses of the host's own files, where a user is refused by the host as well (the docker-default leg of CI is where this runs).
func onlyRoot(m map[string]string) map[string]string {
	if os.Getuid() != 0 {
		return nil
	}
	return m
}

// tmpfileOfRoot is the difference that only a root has in an open of an unnamed file: the directory that is not written is one that a root may write to, where a layer of directories answers EOPNOTSUPP to every such open.
func tmpfileOfRoot() map[string]string {
	return onlyRoot(map[string]string{
		"tmpfile-in-a-directory-that-is-not-written": "a directory that is not written is written by a root, and a directory layer, which is the host's own directory in a bare run, is answered EOPNOTSUPP for an unnamed file whoever asks; a user is refused by the directory's mode before that",
	})
}

// deviceNodes is why a bare run does not make a device node, which the host does for a root: a device is an identity that only a record can keep for a file, and a bare run keeps none.
const deviceNodes = "a device node is refused (EPERM) in a layer with no Residual, which is what keeps its device; the host makes it for a root, and refuses a user as well"

// setuidFiles are the setuid bits that a bare run does not give a file: the host's own file would have the bit for every user who runs it, as its owner (a trap that a guest could set for the user it runs as), and only a record says it for the guest alone, which a bare run has none of.
func setuidFiles() map[string]string {
	const why = "a setuid bit is refused (EPERM) on the host's own file, where a Residual would say it for the guest alone"
	return map[string]string{
		"chmod-setuid-file":    why,
		"a-setuid":             why,
		"a-setuid-after-write": why,
		"a-setuid-after-chown": why,
		"tree ./a":             why,
		"tree ./ha":            why,
	}
}

func initHasNoParent() map[string]string {
	return map[string]string{"ppid-positive": "the first process of a guest is the init of its PID namespace, whose parent is 0, as a container's is; on the host it is the test's"}
}

// badAddressDifferences are what the badptr program sees of calls that the supervisor answers whatever the address is, so that the kernel's answer for one that is not the program's is not the one it gives: the calls that it refuses outright, and the one of the groups that an identity that is given has not got.  Each is listed only where the host's kernel answers otherwise, since a difference that is not there fails the test.
func badAddressDifferences(identityGiven bool) map[string]string {
	m := map[string]string{}
	addresses := []string{"bad", "none", "edge"}
	refused := func(call string, nr uintptr, args ...uintptr) {
		var a [6]uintptr
		copy(a[:], args)
		if _, _, errno := unix.Syscall6(nr, a[0], a[1], a[2], a[3], a[4], a[5]); errno != unix.ENOSYS {
			reason := "the supervisor answers ENOSYS to " + call + ", whatever it is given, so that a program falls back to what it has without it, where the host's kernel (or a seccomp profile in front of it) answers for what it is given"
			for _, address := range addresses {
				m[strings.ReplaceAll(call, "_", "-")+"-"+address] = reason
			}
		}
	}
	refused("io_uring_setup", unix.SYS_IO_URING_SETUP, 1, 1)
	refused("clone3", unix.SYS_CLONE3) // a size of none, which the kernel that has the call refuses as too small, and writes nothing
	if groups, _ := os.Getgroups(); identityGiven && len(groups) > 0 {
		const reason = "an identity that is given has no supplementary groups (DESIGN.md), so getgroups has none to copy and never touches the address, where the host user's own groups are copied to it and a bad address, or one with room for fewer of them, is EFAULT"
		m["getgroups-buf-bad"] = reason
		m["getgroups-buf-none"] = reason
		if len(groups) > 1 { // the address at the edge has room for one
			m["getgroups-buf-edge"] = reason
		}
	}
	return m
}

// hostReads says whether the host's kernel itself answers the call, given an address that is not the process's, with EFAULT.  Where a filter in front of the kernel (a container's seccomp profile) answers EPERM first, the answer is the filter's, and not the kernel's order of checks that the supervisor's is to be compared with.
func hostReads(nr uintptr, args ...uintptr) bool {
	var a [6]uintptr
	copy(a[:], args)
	_, _, errno := unix.Syscall6(nr, a[0], a[1], a[2], a[3], a[4], a[5])
	return errno == unix.EFAULT
}

// unreadable is the reason that a file of the layer below that the host user may not read cannot be copied, which a change of its mode is the first to need.
const unreadable = "a file that the host user may not read cannot be copied into the tree to be changed (the kernel copies up with the rights of the kernel; the supervisor has the host user's)"

// overlayDifferences are those of an overlay that has no redirects and no index, which is what overlayfs is by default: a directory of the layer below is not moved (EXDEV), and a name of a file that has others in the layer below is another file once it is written to.
func overlayDifferences() map[string]string {
	const hardlinks = "a file of the layer below that has more than one name is copied for the name that is written to, as overlayfs does without an index: the other names are the file as it was"
	const rename = "a directory of the layer below is not moved (EXDEV), as overlayfs does without redirects: the programs that rename a directory fall back to a copy"
	return map[string]string{
		"hl2-after-write-to-hl1":         hardlinks,
		"hl1-after-write":                hardlinks,
		"hl2-after-write":                hardlinks,
		"after ./hl1":                    hardlinks,
		"after ./hl2":                    hardlinks,
		"rename-lower-dir":               rename,
		"rename-lower-dir-with-contents": rename,
		"after ./d/sub2":                 rename,
		"after ./g2":                     rename,
		"after ./g2/h":                   rename,
		"after ./d/sub":                  rename,
		"after ./g":                      rename,
		"after ./g/h":                    rename,
	}
}

func merge(a, b map[string]string) map[string]string {
	for k, v := range b {
		a[k] = v
	}
	return a
}

// inBoth are the differences of both layers, which are those of what the supervisor keeps of a descriptor.
func inBoth() map[string]string {
	return map[string]string{
		"fstat-dir-removed": "a directory of a tree that a descriptor holds is known by its name, which is gone: fstat is ENOENT, not a directory with no links",
	}
}

func without(m map[string]string, labels ...string) map[string]string {
	for _, l := range labels {
		delete(m, l)
	}
	return m
}

// build compiles the C program source into dir and returns its path.
func build(t *testing.T, dir, name, source string) string {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	src, bin := filepath.Join(dir, name+".c"), filepath.Join(dir, name)
	if err := os.WriteFile(src, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-D_FILE_OFFSET_BITS=64", "-o", bin, src).CombinedOutput(); err != nil {
		t.Fatalf("cannot compile %s: %v\n%s", name, err, out)
	}
	supervisable.Require(t, bin)
	return bin
}

// simulacraCommand builds the command from this tree, once for the test that asks.  Where the run collects coverage the command is built to write its own there as it ends, since what the programs reach of the supervisor is most of what there is to reach, and a command that is not built for it is not counted.
func simulacraCommand(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "simulacra")
	args := []string{"build", "-o", bin}
	if covdir.Dir() != "" {
		args = append(args, "-cover", "-covermode=atomic", "-coverpkg=github.com/values-conflict/simulacra/...") // and it is run with the environment that covdir.Env makes (compat.go)
	}
	if out, err := exec.Command("go", append(args, "github.com/values-conflict/simulacra")...).CombinedOutput(); err != nil {
		t.Fatalf("cannot build the simulacra command: %v\n%s", err, out)
	}
	return bin
}

// observations splits what a program printed into its lines, by label (what is before the first ": "), keeping the order of the labels.
func observations(t *testing.T, name, out string) (labels []string, byLabel map[string]string) {
	t.Helper()
	byLabel = map[string]string{}
	for line := range strings.Lines(out) {
		line = strings.TrimSuffix(line, "\n")
		label, _, ok := strings.Cut(line, ": ")
		if !ok {
			t.Errorf("%s printed a line that is no observation: %q", name, line)
			continue
		}
		if _, dup := byLabel[label]; dup {
			t.Errorf("%s printed %q twice", name, label)
			continue
		}
		labels = append(labels, label)
		byLabel[label] = line
	}
	return labels, byLabel
}

// compare runs program on the host's kernel and on each layer of simulacra, and has what it printed be the same.
func compare(t *testing.T, name, program, command, base string, args ...string) {
	t.Helper()
	// each run has its own time, which the longest of the programs takes a fraction of on the slowest machine that runs them all
	within := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 5*time.Minute)
	}
	ctx, cancel := within()
	real, err := HostNative{Base: base}.Run(ctx, program, args...)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	if real.ExitCode != 0 {
		t.Fatalf("the program failed on the host: exit %d\n%s", real.ExitCode, real.Stderr)
	}
	wantLabels, want := observations(t, "the host", real.Stdout)

	backends := []Backend{Simulacra{Binary: command, Layer: InMemory, Base: base}, Simulacra{Binary: command, Layer: Directory, Base: base}}
	if base == "" { // a bare run has the host's tree, and no tree of its own to be the base
		backends = append(backends, Simulacra{Binary: command, Layer: Bare})
	}
	backends = append(backends, tmpfsBackends(command, base, name)...)
	for _, backend := range backends {
		t.Run(backend.Name(), func(t *testing.T) {
			t.Parallel() // the backends have a scratch directory each and share nothing: they take the time of the slowest, not of all of them
			ctx, cancel := within()
			defer cancel()
			got, err := backend.Run(ctx, program, args...)
			if err != nil {
				t.Fatal(err)
			}
			if got.ExitCode != 0 {
				t.Fatalf("the program failed: exit %d\n%s", got.ExitCode, got.Stderr)
			}
			gotLabels, have := observations(t, backend.Name(), got.Stdout)
			known := ledgerFor(name, backend)
			seen := map[string]bool{}
			for _, label := range append(append([]string{}, wantLabels...), gotLabels...) {
				if seen[label] {
					continue
				}
				seen[label] = true
				w, h := want[label], have[label]
				switch reason, isKnown := known[label]; {
				case w == h && isKnown:
					t.Errorf("%s no longer differs (%s): take it off the list of known differences", label, reason)
				case w != h && !isKnown:
					t.Errorf("%s\n\thost: %s\n\there: %s", label, orNothing(w), orNothing(h))
				}
			}
			var stale []string
			for label := range known {
				if !seen[label] {
					stale = append(stale, label)
				}
			}
			sort.Strings(stale)
			if len(stale) > 0 {
				t.Errorf("known differences that the program no longer prints: %v", stale)
			}
		})
	}
}

// The files program makes, changes and removes files, and says what each call answered.  Each simulacra layer is to answer as the real kernel does.
func TestFiles(t *testing.T) {
	dir := t.TempDir()
	program := build(t, dir, "files", commonSource+filesSource)
	compare(t, "files", program, simulacraCommand(t, dir), "")
}

// The fds program says what a file that is held open is, when it has lost its names or has been moved or replaced, and what the calls that take a directory descriptor do.
func TestDescriptors(t *testing.T) {
	dir := t.TempDir()
	program := build(t, dir, "fds", commonSource+fdsSource)
	compare(t, "fds", program, simulacraCommand(t, dir), "")
}

// The opens program says which descriptor a file is given, and what it is told when there is none to give, and what is refused of a file with no name.
func TestOpens(t *testing.T) {
	dir := t.TempDir()
	program := build(t, dir, "opens", commonSource+opensSource)
	compare(t, "opens", program, simulacraCommand(t, dir), "")
}

// buildStatic compiles the C program source into dir as a program that has no libraries to find, so that a tree of its own can be its root, and returns its path.
func buildStatic(t *testing.T, dir, name, source string) string {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	src, bin := filepath.Join(dir, name+".c"), filepath.Join(dir, name)
	if err := os.WriteFile(src, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-static", "-D_FILE_OFFSET_BITS=64", "-o", bin, src).CombinedOutput(); err != nil {
		t.Skipf("cannot compile %s as a static program (no static C library?): %v\n%s", name, err, out)
	}
	supervisable.Require(t, bin)
	return bin
}

// layersTree makes the tree that the layers program is run over, with the program in it, and returns it.
func layersTree(t *testing.T, program string) string {
	t.Helper()
	root := t.TempDir()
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
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	write("f1", "one\n", 0o644)
	write("f2", "two\n", 0o640)
	write("ro", "ro\n", 0o444)
	write("mode0", "zero\n", 0o000)
	write("mode1", "one\n", 0o000)
	write("hl1", "hl\n", 0o644)
	must(os.Link(filepath.Join(root, "hl1"), filepath.Join(root, "hl2")))
	write("d/a", "a\n", 0o644)
	write("d/b", "b\n", 0o644)
	write("d/sub/c", "c\n", 0o644)
	write("x/y/z", "z\n", 0o644)
	write("g/h", "h\n", 0o644)
	must(os.Mkdir(filepath.Join(root, "e"), 0o755))
	must(os.Symlink("f1", filepath.Join(root, "ln1")))
	must(os.Symlink("f1", filepath.Join(root, "ln2")))
	must(os.Symlink("nowhere", filepath.Join(root, "dangle")))
	must(unix.Mkfifo(filepath.Join(root, "fifo"), 0o644))
	// the program, and the times of what is made, which the program prints only where it set them
	data, err := os.ReadFile(program)
	if err != nil {
		t.Fatal(err)
	}
	must(os.WriteFile(filepath.Join(root, BaseProgram), data, 0o755))
	return root
}

// The layers program changes files of a tree that it is the root of, and the changes go to a layer over it: each is to be what a copy of the tree on the host's kernel says, though the tree is not written.
func TestLayers(t *testing.T) {
	dir := t.TempDir()
	program := buildStatic(t, dir, "layers", commonSource+layersSource)
	base := layersTree(t, program)
	compare(t, "layers", program, simulacraCommand(t, dir), base)
}

// The procs program makes processes and threads, signals them, and passes data between them by pipes and sockets, and says what they saw: how a child ended, what a signal said of who sent it, what a descriptor is after it is copied.
func TestProcesses(t *testing.T) {
	dir := t.TempDir()
	program := build(t, dir, "procs", commonSource+procsSource)
	compare(t, "procs", program, simulacraCommand(t, dir), "", strconv.Itoa(os.Getuid()))
}

// The badptr program hands each call that the supervisor serves an address that is not its own (one that nothing maps, a page that nothing may touch, a name that runs into one), a buffer with less room than the answer takes, and a length that no buffer is, and says what each answered: the kernel's answers are the ones to give.
func TestBadAddresses(t *testing.T) {
	dir := t.TempDir()
	program := build(t, dir, "badptr", commonSource+badptrSource)
	// the calls that the host's filter answers first are left out, where the supervisor has none
	leftOut := ","
	for _, call := range []struct {
		name string
		nr   uintptr
		args []uintptr
	}{
		{"mount", unix.SYS_MOUNT, []uintptr{1, 1, 1}},
		{"umount2", unix.SYS_UMOUNT2, []uintptr{1}},
		{"chroot", unix.SYS_CHROOT, []uintptr{1}},
	} {
		if !hostReads(call.nr, call.args...) {
			t.Logf("%s: the host answers it with something other than EFAULT for an address that is not ours, which is a filter's: left out", call.name)
			leftOut += call.name + ","
		}
	}
	compare(t, "badptr", program, simulacraCommand(t, dir), "", leftOut)
}

// The tools script runs what people run to work with files (cp, mv, ln, rm, tar, find, install, touch, chmod, sed, the shell itself), and says what each did: the tools of the host, under simulacra, see what the kernel they were made for would show them.
func TestTools(t *testing.T) {
	dir := t.TempDir()
	supervisable.Require(t, "sh") // a script is run by the host's shell, which a 32-bit build cannot supervise
	script := filepath.Join(dir, "tools")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"+toolsSource), 0o755); err != nil {
		t.Fatal(err)
	}
	compare(t, "tools", script, simulacraCommand(t, dir), "")
}

// The dev script runs what a developer runs: git (a repository made, changed, branched, merged, packed and cloned), a C compiler by hand and under make, and perl and gzip on what they made.
func TestDeveloperTools(t *testing.T) {
	if testing.Short() {
		t.Skip("git, a compiler and make take minutes on the emulated machine: run without -short")
	}
	dir := t.TempDir()
	supervisable.Require(t, "sh") // a script is run by the host's shell, which a 32-bit build cannot supervise
	script := filepath.Join(dir, "dev")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"+devSource), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"git", "cc", "make", "perl", "gzip"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s", tool)
		}
	}
	compare(t, "dev", script, simulacraCommand(t, dir), "")
}

// The par script has several tasks work in one directory at the same time: make, append to, move, link and remove files, make the same directory, take a lock, pass lines through a FIFO, read a tree, and build thirty files with make -j8.  What is printed is what has to be so, whatever the order they ran in.
func TestParallelWork(t *testing.T) {
	if testing.Short() {
		t.Skip("eight tasks and a build take minutes on the emulated machine: run without -short")
	}
	dir := t.TempDir()
	supervisable.Require(t, "sh") // a script is run by the host's shell, which a 32-bit build cannot supervise
	script := filepath.Join(dir, "par")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"+parSource), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"cc", "make", "flock", "xargs", "mkfifo"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s", tool)
		}
	}
	compare(t, "par", script, simulacraCommand(t, dir), "")
}

// The pkg script builds a package with dpkg-deb, installs it into a root of its own, queries it, and removes and purges it: the package tools use the database they keep, lock files, renames, links, modes and the scripts of the package.
func TestPackageTools(t *testing.T) {
	dir := t.TempDir()
	supervisable.Require(t, "sh") // a script is run by the host's shell, which a 32-bit build cannot supervise
	script := filepath.Join(dir, "pkg")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"+pkgSource), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"dpkg", "dpkg-deb"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s", tool)
		}
	}
	compare(t, "pkg", script, simulacraCommand(t, dir), "")
}

// The walk program says what is in the trees of the host that a guest sees through a layer: the type, mode, link count, owner, size and time of each, and where its links lead.
func TestHostTrees(t *testing.T) {
	dir := t.TempDir()
	program := build(t, dir, "walk", walkSource)
	compare(t, "walk", program, simulacraCommand(t, dir), "", "/etc", "/usr/include", "/usr/share/zoneinfo")
}

func orNothing(line string) string {
	if line == "" {
		return "(nothing)"
	}
	return line
}

// A program that hangs is stopped when its time is up, whatever it left running with the pipe open, and the error says what it had printed, which is where to look.
func TestRunStopsAHang(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	_, err := run(ctx, exec.CommandContext(ctx, "sh", "-c", "echo started; sleep 60 & sleep 60"))
	if err == nil || !strings.Contains(err.Error(), `"started"`) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a hang gave %v, want a deadline error that names the last line printed", err)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("stopping it took %v, with a background task holding the pipe open", took)
	}
}
