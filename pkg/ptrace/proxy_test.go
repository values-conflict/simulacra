//go:build linux

package ptrace

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/internal/covdir"
	"golang.org/x/sys/unix"
)

const proxyHelperEnv = "SIMULACRA_PROXY_HELPER"

// TestProxyHelper is what the tests below run as a process of their own, by what the environment says: "block" is a guest that waits to be signalled, "terminal" says whether the terminal sends its own keyboard signals to it (its status is 1 if it does), and "background" runs "terminal" in a process group of its own.  It is not a test when run by itself.
func TestProxyHelper(t *testing.T) {
	switch os.Getenv(proxyHelperEnv) {
	case "":
		return
	case "block":
		os.Stdout.Write([]byte{'.'})   //nolint:errcheck // the test is waiting for it, and has no one to tell if it is not there
		os.Stdin.Read(make([]byte, 1)) //nolint:errcheck // until it is killed
	case "terminal":
		if terminalSent(syscall.SIGINT, os.Getpid()) {
			os.Exit(1)
		}
		os.Exit(0)
	case "background":
		cmd := exec.Command(os.Args[0], "-test.run=^TestProxyHelper$")
		cmd.Env = covdir.Env(append(os.Environ(), proxyHelperEnv+"=terminal"))
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		err := cmd.Run()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			os.Exit(exit.ExitCode())
		}
		if err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	os.Exit(0)
}

func proxyHelper(t *testing.T, mode string, attr *syscall.SysProcAttr) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestProxyHelper$")
	cmd.Env = covdir.Env(append(os.Environ(), proxyHelperEnv+"="+mode))
	cmd.SysProcAttr = attr
	return cmd
}

// blocked starts a guest that waits, in a process group of its own, and returns it once it is running (a Go program, whose runtime has by then taken the signals that it handles) with the pipe that keeps it waiting.
func blocked(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := proxyHelper(t, "block", &syscall.SysProcAttr{Setpgid: true})
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close() })
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() }) //nolint:errcheck // gone, if the test got that far
	if _, err := io.ReadFull(stdout, make([]byte, 1)); err != nil {
		t.Fatalf("the guest did not say that it is running: %v", err)
	}
	return cmd
}

// a signal that the supervisor received is passed on to the initial guest process, which is the only one it signals.  The signal is SIGTERM because the guest is a Go program, which ends of SIGTERM however far it has got, where SIGUSR1 ends it only before its runtime has taken the signal, and is ignored after.
func TestProxySignalPassesTheSignalToTheInitialProcess(t *testing.T) {
	guest := blocked(t)
	s := &supervisor{initHostPID: guest.Process.Pid}
	s.proxySignal(syscall.SIGTERM)
	err := guest.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM {
		t.Errorf("the guest ended with %v, want to be ended by SIGTERM", err)
	}
}

// what is not a signal of the system is ignored, and so is a guest that is gone
func TestProxySignalIgnoresWhatIsNotASignalAndWhoIsGone(t *testing.T) {
	guest := blocked(t)
	s := &supervisor{initHostPID: guest.Process.Pid}
	s.proxySignal(notASignal{})
	if err := syscall.Kill(guest.Process.Pid, 0); err != nil {
		t.Errorf("the guest was signalled by what is no signal: %v", err)
	}
	guest.Process.Kill() //nolint:errcheck // the next is of a guest that is gone
	guest.Wait()         //nolint:errcheck // killed
	var logged bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	defer slog.SetDefault(old)
	s.proxySignal(syscall.SIGUSR1)
	if logged.Len() != 0 {
		t.Errorf("a signal to a guest that is gone logged %q", logged.String())
	}
}

type notASignal struct{}

func (notASignal) String() string { return "not a signal" }
func (notASignal) Signal()        {}

// a signal that cannot be passed on is said so of, since it did not get to the guest
func TestProxySignalSaysWhenTheGuestCannotBeSignalled(t *testing.T) {
	var logged bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	defer slog.SetDefault(old)
	s := &supervisor{initHostPID: os.Getpid()}
	s.proxySignal(syscall.Signal(999)) // which is no signal, so that none is sent to anyone
	if !bytes.Contains(logged.Bytes(), []byte("proxy signal to guest")) {
		t.Errorf("logged %q, want that the signal could not be passed on", logged.String())
	}
}

// the keyboard signals of a terminal are sent by the terminal to each process of its foreground group, so the supervisor's copy of one is passed on only to a guest that the terminal does not reach
func TestTerminalSent(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP, syscall.SIGUSR1} {
		if terminalSent(sig, os.Getpid()) {
			t.Errorf("%v is not one that a terminal sends", sig)
		}
	}
	guest := blocked(t) // a group of its own: the terminal does not send to it
	if terminalSent(syscall.SIGINT, guest.Process.Pid) {
		t.Error("a guest in a group of its own is reached by the terminal")
	}
	if terminalSent(syscall.SIGINT, 1<<30) {
		t.Error("a guest that is not there is reached by the terminal")
	}

	exitOf := func(cmd *exec.Cmd) int {
		t.Helper()
		err := cmd.Run()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0
	}
	t.Run("no terminal", func(t *testing.T) {
		if got := exitOf(proxyHelper(t, "terminal", &syscall.SysProcAttr{Setsid: true})); got != 0 {
			t.Errorf("a process with no controlling terminal is reached by one (status %d)", got)
		}
	})
	slave := pty(t)
	for name, tt := range map[string]struct {
		mode string
		want int
	}{
		"the foreground group of a terminal": {"terminal", 1},
		"a background group of the terminal": {"background", 0},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := proxyHelper(t, tt.mode, &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0})
			cmd.Stdin = slave
			if got := exitOf(cmd); got != tt.want {
				t.Errorf("status %d, want %d", got, tt.want)
			}
		})
	}
}

// pty is the slave side of a new pseudo-terminal, or a skip where there is none to make.
func pty(t *testing.T) *os.File {
	t.Helper()
	master, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	t.Cleanup(func() { unix.Close(master) }) //nolint:errcheck // a test's own
	if err := unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0); err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	n, err := unix.IoctlGetInt(master, unix.TIOCGPTN)
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	t.Cleanup(func() { slave.Close() })
	return slave
}
