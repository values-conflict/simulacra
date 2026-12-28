//go:build linux && !posix_trap

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/internal/covdir"
	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
)

// cliResult is what a run of this binary as simulacra left: what it wrote and how it ended.
type cliResult struct {
	stdout, stderr string
	state          *os.ProcessState
}

// cliRun runs this binary as simulacra with args, in dir, behind the command wrap (none, or one that sets up what the process starts with, such as env), away from any terminal.  The ways it ends are the tests' to look at, so a status that is not 0 is not an error here.
func cliRun(t *testing.T, dir string, wrap []string, args ...string) cliResult {
	t.Helper()
	argv := append(slices.Clone(wrap), os.Args[0])
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), argv[0], append(argv[1:], args...)...)
	cmd.Dir = dir
	cmd.Env = covdir.Env(append(os.Environ(), asSimulacra+"=1"))
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = 10 * time.Second
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatal(err)
		}
	}
	return cliResult{stdout.String(), stderr.String(), cmd.ProcessState}
}

// A command line that cannot be carried out ends with 125 and says which part of it is wrong, before any guest is started: each of these would otherwise run `true`, and the run that is refused leaves nothing of its own.
func TestCLIStartupErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string // in what simulacra said
	}{
		{"the shim's flag, which nothing can use yet", []string{"--there-is-no-spoon"}, "shim path reached unexpectedly"},
		{"a mistyped subcommand", []string{"rn"}, `unknown command "rn" for "simulacra"; did you mean run?`},
		{"a log level that is not one", []string{"run", "--log-level=bogus", "true"}, `invalid --log-level value "bogus"; valid: warn, info, debug`},
		{"a log output that could be either kind of path", []string{"run", "--log-output=log", "true"}, "--log-output: ambiguous path 'log'"},
		{"a log output that cannot be made", []string{"run", "--log-output=./no/such/dir/log", "true"}, "open log output:"},
		{"an unknown-syscall policy that is not one", []string{"run", "--unknown-syscall=bogus", "true"}, `invalid --unknown-syscall value "bogus"; valid: passthrough+log, enosys+log, enosys, passthrough`},
		{"a limit that is not one", []string{"run", "--ulimit=bogus", "true"}, "invalid --ulimit"},
		{"a PID namespace that is not one", []string{"run", "--pid=guest", "true"}, "invalid --pid value 'guest'; only 'host' is accepted"},
		{"a mount of a type that is not one", []string{"run", "--mount=type=bogus", "true"}, "unknown mount type 'bogus'"},
		{"a root that could be either kind of path", []string{"run", "--root=base", "true"}, "--root: ambiguous path 'base'"},
		{"a suffix that is not one", []string{"run", "--root=./base:bad", "true"}, `unrecognized suffix "bad"; valid: :ro, :rw`},
		{"a working directory that could be either kind of path", []string{"run", "--workdir=work", "true"}, "--workdir: ambiguous path 'work'"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := cliRun(t, t.TempDir(), nil, tt.args...)
			if got := res.state.ExitCode(); got != 125 {
				t.Errorf("exit status %d, want 125\nstderr: %s", got, res.stderr)
			}
			if !strings.Contains(res.stderr, tt.want) {
				t.Errorf("simulacra said %q, want it to say %q", res.stderr, tt.want)
			}
			if res.stdout != "" {
				t.Errorf("stdout %q, want nothing", res.stdout)
			}
		})
	}
}

// A relative path is made absolute against the working directory, which a process can be left without: the directory is removed from under it.  The run is refused, and says that it cannot tell where the path is.
func TestCLIRelativePathOfAWorkingDirectoryThatIsGone(t *testing.T) {
	for _, tt := range []struct {
		name string
		flag string
	}{
		{"a root", "--root=./base"},
		{"a bind mount", "--mount=type=bind,src=./base,dst=/base"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			script := `mkdir gone && cd gone && rmdir ../gone && exec "$0" "$@"`
			var stderr bytes.Buffer
			cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", script, os.Args[0], "run", tt.flag, "true")
			cmd.Dir = t.TempDir()
			cmd.Env = covdir.Env(append(os.Environ(), asSimulacra+"=1"))
			cmd.Stderr = &stderr
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			cmd.WaitDelay = 10 * time.Second
			_ = cmd.Run() // the status is looked at below
			if got := cmd.ProcessState.ExitCode(); got != 125 {
				t.Errorf("exit status %d, want 125\nstderr: %s", got, &stderr)
			}
			name, _, _ := strings.Cut(tt.flag, "=")
			if !strings.Contains(stderr.String(), "getwd") || !strings.Contains(stderr.String(), name) {
				t.Errorf("simulacra said %q, want the flag and the failure of getwd", &stderr)
			}
		})
	}
}

// A program that is not there is 127 and one that is there and may not be run is 126, as a shell gives them, with the program's name as it was given.
func TestCLIGuestThatCannotBeStarted(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "plain"), []byte("not a program\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		guest  string
		status int
		want   string
	}{
		{"./missing", 127, "simulacra: ./missing: not found\n"},
		{"./plain", 126, "simulacra: ./plain: permission denied\n"},
	} {
		t.Run(tt.guest, func(t *testing.T) {
			res := cliRun(t, dir, nil, "run", "--unknown-syscall=passthrough", tt.guest)
			if got := res.state.ExitCode(); got != tt.status {
				t.Errorf("exit status %d, want %d\nstderr: %s", got, tt.status, res.stderr)
			}
			if !strings.HasSuffix(res.stderr, tt.want) {
				t.Errorf("simulacra said %q, want it to end with %q", res.stderr, tt.want)
			}
		})
	}
}

// Each of the four policies for unknown calls is taken, and the run begins under it (here, to find that there is nothing to run: a guest that makes the calls of a dynamic loader would be given ENOSYS by two of them, which is what they are for).
func TestCLIEveryUnknownSyscallPolicyIsTaken(t *testing.T) {
	for _, policy := range []string{"passthrough+log", "enosys+log", "enosys", "passthrough"} {
		t.Run(policy, func(t *testing.T) {
			res := cliRun(t, t.TempDir(), nil, "run", "--unknown-syscall="+policy, "./missing")
			if got := res.state.ExitCode(); got != 127 {
				t.Errorf("exit status %d, want 127\nstderr: %s", got, res.stderr)
			}
		})
	}
}

// What each flag of a run does that the guest or the log shows: the policy for unknown calls, the PID namespace, the working directory, the log's level and where it goes.
func TestCLIFlagsOfARunThatAGuestShows(t *testing.T) {
	supervisable.Require(t, "/bin/sh")
	const logLine = "execution mode: ptrace"
	tests := []struct {
		name   string
		flags  []string
		script string
		stdout func(t *testing.T, out string) // what it wrote, if it is to be looked at
		stderr string                         // that stderr contains
		files  map[string]string              // in the directory it ran in, that each contains
		needs  string                         // a path that the host has to have
	}{
		{name: "a log at info level, to stdout", flags: []string{"--log-level=info", "--log-output=-"}, script: "echo ran", stdout: cliContains(logLine, "ran\n")},
		{name: "a log at debug level, to stdout", flags: []string{"--debug", "--log-output=-"}, script: "echo ran", stdout: cliContains("level=DEBUG", logLine, "ran\n")},
		{name: "a log at warn level has no line of the run's start", flags: []string{"--log-output=-"}, script: "echo ran", stdout: cliSays("ran\n")},
		{name: "a log that is discarded", flags: []string{"--debug", "--log-output=/dev/null"}, script: "echo ran", stdout: cliSays("ran\n")},
		{name: "a log in a file", flags: []string{"--log-level=info", "--log-output=./run.log"}, script: "echo ran", stdout: cliSays("ran\n"), files: map[string]string{"run.log": logLine}},
		{name: "a log that cannot be written is said so once, and the run goes on", flags: []string{"--log-level=info", "--log-output=/dev/full"}, script: "echo ran", stdout: cliSays("ran\n"), stderr: "simulacra: log write failed:", needs: "/dev/full"},
		{name: "the virtual PID namespace is the default", script: "echo $$", stdout: cliSays("1\n")},
		{name: "the host's PIDs", flags: []string{"--pid=host"}, script: "echo $$", stdout: func(t *testing.T, out string) {
			if pid, err := strconv.Atoi(strings.TrimSpace(out)); err != nil || pid <= 1 {
				t.Errorf("the guest's PID is %q, want a host PID", out)
			}
		}},
		{name: "a working directory", flags: []string{"--workdir=/tmp"}, script: "pwd", stdout: cliSays("/tmp\n")},
		{name: "a working directory, by the other tools' name", flags: []string{"--chdir=/tmp"}, script: "pwd", stdout: cliSays("/tmp\n")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := os.Stat(tt.needs); tt.needs != "" && err != nil {
				t.Skipf("the host has no %s", tt.needs)
			}
			dir := t.TempDir()
			args := append([]string{"run"}, tt.flags...)
			if !slices.ContainsFunc(tt.flags, func(f string) bool { return strings.HasPrefix(f, "--unknown-syscall=") }) {
				args = append(args, "--unknown-syscall=passthrough")
			}
			res := cliRun(t, dir, nil, append(args, "/bin/sh", "-c", tt.script)...)
			if got := res.state.ExitCode(); got != 0 {
				t.Fatalf("exit status %d, want 0\nstderr: %s", got, res.stderr)
			}
			tt.stdout(t, res.stdout)
			if tt.stderr == "" && res.stderr != "" || !strings.Contains(res.stderr, tt.stderr) {
				t.Errorf("stderr %q, want %q", res.stderr, tt.stderr)
			}
			for name, want := range tt.files {
				got, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil || !strings.Contains(string(got), want) {
					t.Errorf("%s = %q, %v, want it to contain %q", name, got, err, want)
				}
			}
		})
	}
}

// cliSays is a check that what was written is exactly want.
func cliSays(want string) func(t *testing.T, out string) {
	return func(t *testing.T, out string) {
		t.Helper()
		if out != want {
			t.Errorf("stdout %q, want %q", out, want)
		}
	}
}

// cliContains is a check that what was written has every one of wants in it.
func cliContains(wants ...string) func(t *testing.T, out string) {
	return func(t *testing.T, out string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(out, want) {
				t.Errorf("stdout %q, want it to contain %q", out, want)
			}
		}
	}
}

// Of the layers that --overlay stacks, the one at the top is where the guest's changes go, and a :rw on another is a request that cannot be kept: simulacra says so, at the info level, and runs the guest on the layers all the same.
func TestCLIOverlayThatIsWritableBelowAnotherIsSaidToBeSo(t *testing.T) {
	supervisable.Require(t, "/bin/sh")
	dir := t.TempDir()
	for _, layer := range []string{"lower", "upper"} {
		if err := os.Mkdir(filepath.Join(dir, layer), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	res := cliRun(t, dir, nil, "run", "--unknown-syscall=passthrough", "--log-level=info", "--log-output=-",
		"--overlay=./lower:rw", "--overlay=./upper", "/bin/sh", "-c", "echo made > /cli-made; echo ran")
	if got := res.state.ExitCode(); got != 0 {
		t.Fatalf("exit status %d, want 0\nstderr: %s", got, res.stderr)
	}
	if want := "overlay " + filepath.Join(dir, "lower") + ": :rw has no effect"; !strings.Contains(res.stdout, want) {
		t.Errorf("the log %q does not say %q", res.stdout, want)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "upper", "cli-made")); err != nil || string(got) != "made\n" {
		t.Errorf("upper/cli-made = %q, %v, want what the guest wrote, in the top layer", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "lower", "cli-made")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the guest's file is in the lower layer: %v", err)
	}
}

// cliSignalGuest is a program that raises SIGPIPE against itself and has the signal unblocked to do it, whatever it was started with.
const cliSignalGuest = `
#include <signal.h>

int main(void) {
	sigset_t set;
	sigemptyset(&set);
	sigaddset(&set, SIGPIPE);
	sigprocmask(SIG_UNBLOCK, &set, 0);
	raise(SIGPIPE);
	return 3; /* not reached: the signal ends it */
}
`

// A guest that dies of a signal is relayed as the same death of simulacra, so that whatever waits for it sees what became of the guest, and not an exit status; and where the signal cannot be raised against simulacra (it is blocked in the process, as a parent can have it), the status that a shell shows of a death, 128 and the signal's number, is what it exits with.
func TestCLIGuestKilledBySignalEndsTheRunTheSameWay(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	dir := t.TempDir()
	src, guest := filepath.Join(dir, "raise.c"), filepath.Join(dir, "raise")
	if err := os.WriteFile(src, []byte(cliSignalGuest), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), cc, "-o", guest, src).CombinedOutput(); err != nil {
		t.Fatalf("cc: %v\n%s", err, out)
	}
	supervisable.Require(t, guest)

	t.Run("the process dies of it", func(t *testing.T) {
		res := cliRun(t, dir, nil, "run", "--unknown-syscall=passthrough", guest)
		status, ok := res.state.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || status.Signal() != syscall.SIGPIPE {
			t.Errorf("simulacra ended with %v, want death by %v\n%s", res.state, syscall.SIGPIPE, res.stderr)
		}
	})

	t.Run("a signal that is blocked leaves the status", func(t *testing.T) {
		blocker, err := exec.LookPath("env")
		if err != nil {
			t.Skip("no env")
		}
		if err := exec.CommandContext(t.Context(), blocker, "--block-signal=PIPE", "true").Run(); err != nil {
			t.Skip("this env cannot block a signal for what it runs")
		}
		res := cliRun(t, dir, []string{blocker, "--block-signal=PIPE"}, "run", "--unknown-syscall=passthrough", guest)
		if want := 128 + int(syscall.SIGPIPE); res.state.ExitCode() != want {
			t.Errorf("simulacra ended with %v, want exit status %d\n%s", res.state, want, res.stderr)
		}
	})
}
