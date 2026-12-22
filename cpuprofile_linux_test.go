//go:build linux && !posix_trap

package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/internal/covdir"
	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
)

// cpuProfileRun runs this binary as simulacra, with args after its own flags, in dir, and returns the command, once it has ended, and what it wrote to stderr.
func cpuProfileRun(t *testing.T, dir string, args ...string) (*exec.Cmd, string) {
	t.Helper()
	supervisable.Require(t, "/bin/sh")
	var stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), os.Args[0], append([]string{"run", "--unknown-syscall=passthrough"}, args...)...)
	cmd.Dir = dir
	cmd.Env = covdir.Env(append(os.Environ(), asSimulacra+"=1"))
	cmd.Stderr = &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	_ = cmd.Run() // the status is checked by each test
	return cmd, stderr.String()
}

// readProfile reads the whole of a gzip stream, which a profile that was written out and closed is, and returns what is in it.
func readProfile(t *testing.T, path string) []byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("no profile: %v", err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("the profile is not gzip data: %v", err)
	}
	got, err := io.ReadAll(z)
	if err != nil {
		t.Fatalf("the profile ends before its end: %v", err)
	}
	return got
}

// The profile is complete whichever way the run ends, and each of these leaves by a call that skips the deferred ones: a guest that exits, one that exits with a status, one that dies of a signal (which simulacra then does too), and one that is not there.
func TestCPUProfileIsWrittenWhateverTheEndOfTheRun(t *testing.T) {
	tests := []struct {
		name   string
		guest  []string
		exit   int
		signal syscall.Signal
	}{
		{"exit 0", []string{"/bin/sh", "-c", ":"}, 0, 0},
		{"exit status", []string{"/bin/sh", "-c", "exit 3"}, 3, 0},
		{"death by a signal", []string{"/bin/sh", "-c", "kill -TERM $$"}, -1, syscall.SIGTERM},
		{"a guest that is not there", []string{"/no/such/guest"}, 127, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			profile := filepath.Join(dir, "cpu.prof")
			cmd, stderr := cpuProfileRun(t, dir, append([]string{"--cpuprofile=" + profile}, tt.guest...)...)
			if status := cmd.ProcessState.Sys().(syscall.WaitStatus); tt.signal != 0 {
				if !status.Signaled() || status.Signal() != tt.signal {
					t.Fatalf("simulacra ended with %v, want death by %v\n%s", cmd.ProcessState, tt.signal, stderr)
				}
			} else if got := cmd.ProcessState.ExitCode(); got != tt.exit {
				t.Fatalf("simulacra exited %d, want %d\n%s", got, tt.exit, stderr)
			}
			if got := readProfile(t, profile); len(got) == 0 {
				t.Error("the profile is empty")
			}
		})
	}
}

// A profile that cannot be written is the operator's to hear of before the guest runs, as a log file that cannot be opened is: a run that goes on without it is not the one that was asked for.
func TestCPUProfileThatCannotBeWrittenStopsTheRun(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	guest := []string{"/bin/sh", "-c", "echo > " + marker}
	tests := []struct {
		name string
		args []string
		want string // in what simulacra said
	}{
		{"a directory that is not there", []string{"--cpuprofile=" + filepath.Join(dir, "no", "cpu.prof")}, "--cpuprofile"},
		{"a name that could be either kind of path", []string{"--cpuprofile=cpu.prof"}, "ambiguous path"},
		{"given twice", []string{"--cpuprofile=./a", "--cpuprofile=./b"}, "once"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd, stderr := cpuProfileRun(t, dir, append(tt.args, guest...)...)
			if got := cmd.ProcessState.ExitCode(); got != 125 {
				t.Errorf("simulacra exited %d, want 125\n%s", got, stderr)
			}
			if !strings.Contains(stderr, tt.want) {
				t.Errorf("simulacra said %q, want it to say %q", stderr, tt.want)
			}
			if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the guest ran: %v", err)
			}
			for _, name := range []string{"cpu.prof", "a", "b"} {
				if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("a refused run left %s: %v", name, err)
				}
			}
		})
	}
}
