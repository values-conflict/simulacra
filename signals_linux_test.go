//go:build linux && !posix_trap

package main

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/internal/covdir"
	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
	"golang.org/x/sys/unix"
)

// asSimulacra, in the environment of a copy of this test binary, makes it behave as simulacra itself, which signals can only be tried on from outside.
const asSimulacra = "SIMULACRA_TEST_AS_SIMULACRA"

func TestMain(m *testing.M) {
	if os.Getenv(asSimulacra) != "" {
		os.Unsetenv(asSimulacra)
		main()
		return
	}
	// Started with SIGHUP or SIGINT ignored, as a command run in the background by a script or under nohup(1) is, the children would be too, and simulacra leaves such a signal alone (see proxiedSignals): the tests below would wait forever for a guest to hear one that never came.  Taking the signal over here has the children start with the default.
	for _, sig := range []os.Signal{syscall.SIGHUP, syscall.SIGINT} {
		if signal.Ignored(sig) {
			signal.Notify(make(chan os.Signal, 1), sig)
		}
	}
	os.Exit(m.Run())
}

// simulacra returns a command running this binary as simulacra, away from any terminal the tests have.
func simulacra(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	supervisable.Require(t, args[0])
	cmd := exec.CommandContext(t.Context(), os.Args[0], append([]string{"run", "--unknown-syscall=passthrough"}, args...)...)
	cmd.Env = covdir.Env(append(os.Environ(), asSimulacra+"=1"))
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = 10 * time.Second
	return cmd
}

// expect reads lines until one is want.
func expect(t *testing.T, r *bufio.Reader, want string) {
	t.Helper()
	for {
		line, err := r.ReadString('\n')
		if strings.TrimRight(line, "\r\n") == want {
			return
		}
		if err != nil {
			t.Fatalf("waiting for %q: read %q, %v", want, line, err)
		}
	}
}

func start(t *testing.T, cmd *exec.Cmd) *bufio.Reader {
	t.Helper()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// a simulacra that stops answering fails the test, instead of holding it until the test binary's own limit
	watchdog := time.AfterFunc(2*time.Minute, func() {
		cmd.Process.Kill() //nolint:errcheck // it may be gone already
		stdout.Close()     //nolint:errcheck // to unblock a read
	})
	t.Cleanup(func() { watchdog.Stop() })
	return bufio.NewReader(stdout)
}

func TestSignalsReachTheGuest(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGTERM, syscall.SIGWINCH, 40} {
		t.Run(sig.String(), func(t *testing.T) {
			n := strconv.Itoa(int(sig))
			cmd := simulacra(t, "/bin/bash", "-c", "trap 'echo trapped; exit 7' "+n+"; echo ready; while :; do sleep 0.05; done")
			out := start(t, cmd)
			expect(t, out, "ready")
			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			expect(t, out, "trapped")
			cmd.Wait() //nolint:errcheck // the status is checked below
			if code := cmd.ProcessState.ExitCode(); code != 7 {
				t.Errorf("simulacra exited %d, want the guest's 7", code)
			}
		})
	}
}

// a guest that does nothing about a signal dies of it, and simulacra then does too
func TestSignalDefaultEndsSimulacra(t *testing.T) {
	cmd := simulacra(t, "/bin/sh", "-c", "echo ready; exec sleep 60")
	out := start(t, cmd)
	expect(t, out, "ready")
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	cmd.Wait() //nolint:errcheck // the status is checked below
	if status := cmd.ProcessState.Sys().(syscall.WaitStatus); !status.Signaled() || status.Signal() != syscall.SIGTERM {
		t.Errorf("simulacra ended with %v, want death by SIGTERM", cmd.ProcessState)
	}
}

// as under nohup(1)
func TestIgnoredSignalStaysIgnored(t *testing.T) {
	cmd := simulacra(t, "/bin/sh", "-c", "kill -HUP $$; echo ready; read line; echo survived")
	wrapped := exec.CommandContext(t.Context(), "/bin/sh", append([]string{"-c", `trap '' HUP; exec "$0" "$@"`}, cmd.Args...)...)
	wrapped.Env, wrapped.Stderr, wrapped.SysProcAttr = cmd.Env, cmd.Stderr, cmd.SysProcAttr
	stdin, err := wrapped.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out := start(t, wrapped)
	expect(t, out, "ready")
	if err := wrapped.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(stdin, "\n"); err != nil {
		t.Fatal(err)
	}
	expect(t, out, "survived")
	if err := wrapped.Wait(); err != nil {
		t.Error(err)
	}
}

// cCounter reports every SIGINT delivered to it, with who sent it, until SIGUSR1 arrives.
const cCounter = `
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void interrupted(int sig, siginfo_t *info, void *context) {
	const char *line = info->si_code == SI_USER ? "interrupted by a process\n" : "interrupted by the terminal\n";
	if (write(1, line, strlen(line)) < 0) _exit(1);
}
static volatile sig_atomic_t done;
static void finish(int sig) { done = 1; }

int main(void) {
	struct sigaction sa = { .sa_sigaction = interrupted, .sa_flags = SA_SIGINFO };
	sigaction(SIGINT, &sa, 0);
	signal(SIGUSR1, finish);
	puts("ready");
	fflush(stdout);
	while (!done) usleep(10000);
	puts("done");
	return 0;
}
`

// openTerminal returns both ends of a new pseudo-terminal.
func openTerminal(t *testing.T) (controller, terminal *os.File) {
	t.Helper()
	controller, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminals: %v", err)
	}
	t.Cleanup(func() { controller.Close() })
	fd := int(controller.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	terminal, err = os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { terminal.Close() })
	return controller, terminal
}

// Ctrl-C signals every process in the foreground, the guest included, so simulacra must not pass on its own copy
func TestCtrlCReachesTheGuestOnce(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	dir := t.TempDir()
	src, bin := filepath.Join(dir, "counter.c"), filepath.Join(dir, "counter")
	if err := os.WriteFile(src, []byte(cCounter), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), cc, "-o", bin, src).CombinedOutput(); err != nil {
		t.Fatalf("cc: %v\n%s", err, out)
	}

	controller, terminal := openTerminal(t)
	cmd := simulacra(t, bin)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = terminal, terminal, terminal
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true} // fd 0 becomes the controlling terminal
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// the child has its own copy of the terminal: with this one held open too, a simulacra that died would leave the reads below waiting forever instead of failing them
	terminal.Close() //nolint:errcheck // the test's copy; the cleanup closes it again
	out := bufio.NewReader(controller)
	expect(t, out, "ready")
	// readUntil consumes lines up to one containing want, failing on any copy that came from a process
	readUntil := func(want string) {
		t.Helper()
		for {
			line, err := out.ReadString('\n')
			if strings.Contains(line, "by a process") {
				t.Fatalf("delivered a second time: %q", line)
			}
			if strings.Contains(line, want) {
				return
			}
			if err != nil {
				t.Fatalf("waiting for %q: read %q, %v", want, line, err)
			}
		}
	}
	// a second copy merges with the first while that is still pending, which it usually is: one try proves little
	for range 100 {
		if _, err := controller.WriteString("\x03"); err != nil {
			t.Fatal(err)
		}
		readUntil("interrupted by the terminal")
		time.Sleep(20 * time.Millisecond) // long enough for a second copy to arrive
	}
	if err := cmd.Process.Signal(syscall.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	readUntil("done")
	if err := cmd.Wait(); err != nil {
		t.Error(err)
	}
}
