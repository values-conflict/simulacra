//go:build linux

// Package compat compares simulacra with a real kernel: the same program is run on each, and what it saw of the system is compared.  Where the two differ, the real kernel is right, and simulacra is made to agree, or the difference is written down, with its reason, where the test that found it keeps its list.
//
// A [Backend] runs a program somewhere and says what it printed.  [HostNative] is the host's own kernel, with nothing set up.  [Simulacra] is the simulacra command, built from this tree, with the flags of the layer that is under test.  A backend for a kernel of another version (UML), and for another architecture (QEMU), is the same shape: DESIGN.md, "The KernelBackend interface".
package compat

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/values-conflict/simulacra/internal/covdir"
)

// Result is what a program did: what it printed and how it ended.
type Result struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Backend is a kernel that a program can be run on.
type Backend interface {
	// Name says which kernel it is, for the name of a test.
	Name() string
	// Run runs program with args, after the path of a directory the program is to make and work in, which is a fresh one for each run: the program makes it (its parent is there), and nothing of an earlier run is in it.
	Run(ctx context.Context, program string, args ...string) (Result, error)
}

// HostNative runs the program on the kernel of the host, in a directory made for the run, as the user who is running the test.  With a Base, the directory is a copy of the tree of that directory, which has the program in it (named [BaseProgram]), and the program is given the copy as its first argument.
type HostNative struct {
	Base string
}

// BaseProgram is the name of the program in the tree that is a Base.
const BaseProgram = "prog"

func (HostNative) Name() string { return "host" }

func (h HostNative) Run(ctx context.Context, program string, args ...string) (Result, error) {
	dir, err := os.MkdirTemp("", "compat-host-")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(dir) //nolint:errcheck // a scratch directory
	if h.Base == "" {
		return run(ctx, exec.CommandContext(ctx, program, append([]string{filepath.Join(dir, "work")}, args...)...))
	}
	if err := copyTree(h.Base, dir); err != nil {
		return Result{}, fmt.Errorf("cannot copy the tree: %w", err)
	}
	return run(ctx, exec.CommandContext(ctx, filepath.Join(dir, BaseProgram), append([]string{dir}, args...)...))
}

// Simulacra runs the program under the simulacra command, as the user who is running the test (so that what it sees of owners is what the host kernel would show), in the layer that Layer names.
type Simulacra struct {
	// Binary is the simulacra command.
	Binary string
	// Base, if it is set, is the directory that is the root of the guest's tree (--root) under the layer, with the program in it as [BaseProgram], which is given "/" as its first argument.
	Base string
	// Layer is where the program's files are: InMemory is a tmpfs over the host's tree, Directory is a directory of the host (made for the run) over it, which is where the Residual keeps what the host's files cannot, and Bare is no layer at all, the host's own files changed as they are (by the user that the command has by default, the host's own).
	Layer Layer
	// TmpfsBackend is what the in-memory layer's tmpfs is kept in: "" for the in-memory tree, and "directory" (a directory on the host's tmpfs, which TmpfsDir names) or "mount" (the kernel's own tmpfs, which the supervisor mounts) for the backends that are the host's (DESIGN.md, "the tmpfs backends").  It is always said to the command, so that no run is of a backend that the host chose.
	TmpfsBackend string
	// TmpfsDir is the tmpfs of the host's that a directory is made in, for the backend "directory".
	TmpfsDir string
}

// Layer is the kind of layer that a program's changes go to.
type Layer int

const (
	InMemory Layer = iota
	Directory
	Bare
)

func (s Simulacra) Name() string {
	switch s.Layer {
	case Directory:
		return "directory-layer"
	case Bare:
		return "bare"
	}
	if s.TmpfsBackend != "" {
		return "in-memory-" + s.TmpfsBackend
	}
	return "in-memory"
}

// tmpfsEnv is what the command is told of the backend of its tmpfs.
func (s Simulacra) tmpfsEnv() []string {
	backend := s.TmpfsBackend
	if backend == "" {
		backend = "builtin"
	}
	env := []string{"SIMULACRA_TMPFS_BACKEND=" + backend}
	if s.TmpfsDir != "" {
		env = append(env, "SIMULACRA_TMPFS_DIRS="+s.TmpfsDir)
	}
	return env
}

func (s Simulacra) Run(ctx context.Context, program string, args ...string) (Result, error) {
	flags := []string{"run", "--unknown-syscall=passthrough"}
	if s.Layer != Bare { // the default is the host's own, which is what a bare run is to be shown with
		flags = append(flags, "--user", strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()))
	}
	if s.Base != "" { // the layers are over it, and a later one is the upper
		flags = append(flags, "--root", s.Base)
	}
	switch s.Layer {
	case Bare:
		if s.Base != "" {
			return Result{}, errors.New("a bare run has the host's tree, and no base of its own")
		}
		dir, err := os.MkdirTemp("", "compat-bare-")
		if err != nil {
			return Result{}, err
		}
		defer os.RemoveAll(dir) //nolint:errcheck // a scratch directory
		// the host's /tmp is the guest's, and the other backends run at the same time with it under their layers: a name that the program makes there is one that they find (make's jobserver FIFO is /tmp/GMfifo and a process ID, which is the same in each backend), so the guest has a /tmp of its own
		tmp := filepath.Join(dir, "tmp")
		if err := os.Mkdir(tmp, 0o700); err != nil { // coverage exception: the directory was made a moment ago by this process, and is empty, so a name in it is free
			return Result{}, err
		}
		cmd := exec.CommandContext(ctx, s.Binary, append(append(flags, program, filepath.Join(dir, "work")), args...)...)
		cmd.Env = covdir.Env(append(append(os.Environ(), s.tmpfsEnv()...), "TMPDIR="+tmp))
		return run(ctx, cmd)
	case InMemory:
		flags = append(flags, "--in-memory")
	case Directory:
		dir, err := os.MkdirTemp("", "compat-layer-")
		if err != nil {
			return Result{}, err
		}
		defer os.RemoveAll(dir) //nolint:errcheck // a scratch directory
		flags = append(flags, "--overlay", filepath.Join(dir, "upper"))
	default:
		return Result{}, fmt.Errorf("no such layer %d", s.Layer)
	}
	var cmd *exec.Cmd
	if s.Base != "" {
		cmd = exec.CommandContext(ctx, s.Binary, append(append(flags, "/"+BaseProgram, "/"), args...)...)
	} else {
		// the host's /tmp is under the layer, and the program makes its directory in it
		cmd = exec.CommandContext(ctx, s.Binary, append(append(flags, program, "/tmp/compat-work"), args...)...)
	}
	cmd.Env = covdir.Env(append(os.Environ(), s.tmpfsEnv()...))
	return run(ctx, cmd)
}

// copyTree copies the tree at src into the directory dst, with the modes and times of what is in it, the names of one file that are links of it, symbolic links, and FIFOs, and the data of a file that may not be read (the copy is made readable for as long as it takes).
func copyTree(src, dst string) error {
	linked := map[[2]uint64]string{} // the first name of each file that has more than one
	return filepath.WalkDir(src, func(from string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return copyEntry(src, dst, from, d, linked)
	})
}

// copyEntry copies what the walk of src has found at from, which d is the entry of, to its place in dst.  linked has the first name that it has copied of each file with more than one.
func copyEntry(src, dst, from string, d fs.DirEntry, linked map[[2]uint64]string) error {
	rel, _ := filepath.Rel(src, from)
	to := filepath.Join(dst, rel)
	info, err := d.Info()
	if err != nil {
		return err
	}
	st := info.Sys().(*syscall.Stat_t)
	defer func() {
		if err == nil && info.Mode()&fs.ModeSymlink == 0 {
			os.Chtimes(to, info.ModTime(), info.ModTime()) //nolint:errcheck // the times are for the program to see
		}
	}()
	switch {
	case rel == ".":
		return nil
	case d.IsDir():
		if err = os.Mkdir(to, 0o700); err == nil {
			defer os.Chmod(to, info.Mode().Perm()) //nolint:errcheck // after what is in it is made
		}
		return err
	case info.Mode()&fs.ModeSymlink != 0:
		target, err := os.Readlink(from)
		if err != nil {
			return err
		}
		return os.Symlink(target, to)
	case info.Mode()&fs.ModeNamedPipe != 0:
		return syscall.Mkfifo(to, uint32(info.Mode().Perm()))
	case !info.Mode().IsRegular():
		return fmt.Errorf("%s is not a file that can be copied", from)
	}
	if first, ok := linked[[2]uint64{uint64(st.Dev), st.Ino}]; ok {
		return os.Link(first, to)
	}
	if st.Nlink > 1 {
		linked[[2]uint64{uint64(st.Dev), st.Ino}] = to
	}
	if info.Mode().Perm()&0o400 == 0 { // the source is the test's own
		if err = os.Chmod(from, info.Mode().Perm()|0o400); err != nil {
			return err
		}
		defer os.Chmod(from, info.Mode().Perm()) //nolint:errcheck // put back
	}
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err = os.WriteFile(to, data, 0o600); err != nil {
		return err
	}
	return os.Chmod(to, info.Mode().Perm())
}

// lastLine is the last line of s that is not empty.
func lastLine(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return lines[len(lines)-1]
}

// run runs cmd, which ctx stops, and gathers what it printed.  A program that ends with a status is a result, not an error.
func run(ctx context.Context, cmd *exec.Cmd) (Result, error) {
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// a program that is cancelled takes its group with it, and what a background task of it holds open does not keep this waiting: a hang is a failure that says where it was, not the ten minutes that `go test` gives it
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 10 * time.Second
	err := cmd.Run()
	res := Result{Stdout: stdout.String(), Stderr: stderr.String()}
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return res, fmt.Errorf("%w: the last it printed was %q, so what it was doing is the command after that", ctx.Err(), lastLine(res.Stdout))
	case errors.As(err, &exit):
		res.ExitCode = exit.ExitCode()
		return res, nil
	case err != nil:
		return res, err
	}
	return res, nil
}
