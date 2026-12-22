//go:build linux && !posix_trap

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/internal/covdir"
	"github.com/values-conflict/simulacra/internal/scratch"
	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
	"github.com/values-conflict/simulacra/pkg/simulation"
)

// hostTmpfs is a tmpfs of the host's that a directory can be made in, or a skip.
func hostTmpfs(t *testing.T) string {
	t.Helper()
	for _, d := range []string{"/dev/shm", "/tmp", os.TempDir()} {
		var st unix.Statfs_t
		if unix.Statfs(d, &st) != nil || int64(st.Type) != unix.TMPFS_MAGIC {
			continue
		}
		if unix.Access(d, unix.W_OK) == nil {
			return d
		}
	}
	t.Skip("the host has no tmpfs that a directory can be made in")
	return ""
}

// mountsUnder lists the mount points of this process's mount namespace that are below dir.
func mountsUnder(t *testing.T, dir string) []string {
	t.Helper()
	table, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for line := range strings.SplitSeq(string(table), "\n") {
		if fields := strings.Fields(line); len(fields) > 4 && strings.HasPrefix(fields[4], dir+"/") {
			out = append(out, fields[4])
		}
	}
	return out
}

// A supervisor that is killed leaves its directory in the temporary directory, and for the mount backend the mounts on it, which are memory that nothing names.  The next supervisor that makes one in the same directory takes them away, which it can tell is right by the lock that the kernel dropped when the first ended.
func TestTheNextRunTakesAwayWhatAKilledSupervisorLeft(t *testing.T) {
	supervisable.Require(t, "/bin/sh")
	for _, backend := range []string{"directory", "mount"} {
		t.Run(backend, func(t *testing.T) {
			var tmp string
			if backend == "directory" {
				var err error
				if tmp, err = os.MkdirTemp(hostTmpfs(t), "sweep-"); err != nil {
					t.Fatal(err)
				}
			} else {
				tmp = t.TempDir()
			}
			tmp, err := filepath.EvalSymlinks(tmp)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { // what a failure leaves, before the directory itself goes
				for _, m := range mountsUnder(t, tmp) {
					unix.Unmount(m, unix.MNT_DETACH) //nolint:errcheck // a failure's own debris
				}
				scratch.RemoveTree(tmp) //nolint:errcheck // as above
			})
			// the mount is noexec so that a tmpfs of the host's that programs do not run from, which /dev/shm often is, can hold it: no program is run from it
			run := func(guest string) (*exec.Cmd, *bytes.Buffer) {
				var stderr bytes.Buffer
				cmd := exec.CommandContext(t.Context(), os.Args[0], "run", "--unknown-syscall=passthrough", "--tmpfs", "/scratch:noexec", "/bin/sh", "-c", guest)
				// the one directory to look in, since a host that has another tmpfs (a container's /tmp is one that programs run from) is looked in as well, and is taken before a noexec one
				cmd.Env = covdir.Env(append(os.Environ(), asSimulacra+"=1", "TMPDIR="+tmp, simulation.TmpfsDirsEnv+"="+tmp, simulation.TmpfsBackendEnv+"="+backend))
				cmd.Stderr = &stderr
				cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
				cmd.WaitDelay = 10 * time.Second
				return cmd, &stderr
			}
			if backend == "mount" {
				probe, stderr := run(":")
				if err := probe.Run(); err != nil {
					if strings.Contains(stderr.String(), "is not available") {
						t.Skipf("no real mount here: %s", strings.TrimSpace(stderr.String()))
					}
					t.Fatalf("a run on a real mount: %v\n%s", err, stderr)
				}
			}

			first, stderr := run("echo up; exec /bin/sleep 600")
			up := start(t, first)
			t.Cleanup(func() { syscall.Kill(-first.Process.Pid, syscall.SIGKILL) }) //nolint:errcheck // gone, if the test got that far
			expect(t, up, "up")
			left, err := filepath.Glob(filepath.Join(tmp, scratch.Prefix+"*"))
			if err != nil {
				t.Fatal(err)
			}
			if err := syscall.Kill(-first.Process.Pid, syscall.SIGKILL); err != nil { // the group, as a container's end kills it
				t.Fatal(err)
			}
			first.Wait() //nolint:errcheck // killed
			if len(left) == 0 {
				t.Fatalf("the supervisor made no directory in %s\n%s", tmp, stderr)
			}
			for _, d := range left {
				if _, err := os.Lstat(d); err != nil {
					t.Fatalf("a killed supervisor took away %s itself: %v", d, err)
				}
			}
			if backend == "mount" && len(mountsUnder(t, tmp)) == 0 {
				t.Fatal("a killed supervisor took away its mounts itself")
			}

			second, stderr := run(":")
			if err := second.Run(); err != nil {
				t.Fatalf("the next run: %v\n%s", err, stderr)
			}
			if left, _ := filepath.Glob(filepath.Join(tmp, scratch.Prefix+"*")); len(left) != 0 {
				t.Errorf("still there after the next run: %v\n%s", left, stderr)
			}
			if m := mountsUnder(t, tmp); len(m) != 0 {
				t.Errorf("still mounted after the next run: %v\n%s", m, stderr)
			}
		})
	}
}
