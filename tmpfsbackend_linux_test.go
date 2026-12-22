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

	"github.com/values-conflict/simulacra/internal/covdir"
	"github.com/values-conflict/simulacra/internal/scratch"
	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
	"github.com/values-conflict/simulacra/pkg/simulation"
)

// backendCommand is this binary as simulacra, with the temporary directory tmp, SIMULACRA_TMPFS_BACKEND set to env, args before the guest, and a guest that runs the shell script.
func backendCommand(t *testing.T, tmp, env string, script string, args ...string) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	supervisable.Require(t, "/bin/sh")
	var stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), os.Args[0], append(append([]string{"run", "--unknown-syscall=passthrough"}, args...), "/bin/sh", "-c", script)...)
	// the one directory to look in, since a host that has another tmpfs (a container's /tmp is one that programs run from) is looked in as well, and is taken before a noexec one
	cmd.Env = covdir.Env(append(os.Environ(), asSimulacra+"=1", "TMPDIR="+tmp, simulation.TmpfsDirsEnv+"="+tmp, simulation.TmpfsBackendEnv+"="+env))
	cmd.Stderr = &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = 10 * time.Second
	return cmd, &stderr
}

// --tmpfs-backend picks the backend of every tmpfs of the run, and wins over SIMULACRA_TMPFS_BACKEND, which is what the tests use to pick one.  Asked for the directory backend, the supervisor makes its directory (simulacra-ID) in the temporary directory, and asked for the builtin backend, it makes none.
func TestTmpfsBackendFlagPicksTheBackend(t *testing.T) {
	// noexec, so that a tmpfs of the host's that programs do not run from, which /dev/shm often is, can hold it: no program is run from it
	const mount = "--tmpfs=/scratch:noexec"
	host := hostTmpfs(t)
	for _, tt := range []struct {
		name string
		env  string // SIMULACRA_TMPFS_BACKEND
		flag string
		made bool // a directory of the supervisor's is in the temporary directory while the guest runs
	}{
		{"directory against an environment that says the tree", "builtin", "--tmpfs-backend=directory", true},
		{"the tree against an environment that says directory", "directory", "--tmpfs-backend=builtin", false},
		{"auto leaves it to the environment: the tree", "builtin", "--tmpfs-backend=auto", false},
		{"auto leaves it to the environment: directory", "directory", "--tmpfs-backend=auto", true},
		{"no flag leaves it to the environment too", "directory", "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tmp, err := os.MkdirTemp(host, "backend-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { scratch.RemoveTree(tmp) }) //nolint:errcheck // a scratch directory
			args := []string{mount}
			if tt.flag != "" {
				args = append(args, tt.flag)
			}
			cmd, stderr := backendCommand(t, tmp, tt.env, "echo up; exec /bin/sleep 600", args...)
			up := start(t, cmd)
			t.Cleanup(func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }) //nolint:errcheck // gone, if the test got that far
			expect(t, up, "up")
			left, err := filepath.Glob(filepath.Join(tmp, scratch.Prefix+"*"))
			if err != nil {
				t.Fatal(err)
			}
			syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) //nolint:errcheck // the guest too
			cmd.Wait()                                      //nolint:errcheck // killed
			if made := len(left) > 0; made != tt.made {
				t.Errorf("the temporary directory has %q while the guest runs: a directory of the supervisor's is there = %t, want %t\n%s", left, made, tt.made, stderr)
			}
		})
	}
}

// A backend that does not exist is refused before the guest runs, with the names of the ones that do, and so is a second one.
func TestTmpfsBackendFlagRefusals(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		want string // in what simulacra said
	}{
		{"a name that is none", []string{"--tmpfs-backend=disk"}, `no such tmpfs backend "disk"`},
		{"a number, which names none", []string{"--tmpfs-backend=2"}, `no such tmpfs backend "2"`},
		{"a name that one had before", []string{"--tmpfs-backend=memory"}, `no such tmpfs backend "memory"`},
		{"given twice", []string{"--tmpfs-backend=builtin", "--tmpfs-backend=builtin"}, "once"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "ran")
			cmd, stderr := backendCommand(t, t.TempDir(), "builtin", "echo > "+marker, tt.args...)
			_ = cmd.Run() // the status is checked below
			if got := cmd.ProcessState.ExitCode(); got != 125 {
				t.Errorf("simulacra exited %d, want 125\n%s", got, stderr)
			}
			if !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("simulacra said %q, want it to say %q", stderr, tt.want)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Error("the guest ran")
			}
		})
	}
}
