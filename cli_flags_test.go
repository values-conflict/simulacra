//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// cliCaptured runs fn with the process's stdout or stderr (which one is *file) replaced by a file, and returns what fn wrote to it.
func cliCaptured(t *testing.T, file **os.File, fn func()) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "captured")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // a scratch file
	saved := *file
	*file = f
	defer func() { *file = saved }()
	fn()
	got, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(got)
}

// The log goes where --log-output says: nowhere for /dev/null, stdout for -, and a file that is made (and left for the reader once the run is over) for any other path; a file that cannot be made is an error that names the log.
func TestCLILogHandlerOutputs(t *testing.T) {
	ctx := context.Background()
	record := func(h slog.Handler) {
		t.Helper()
		slog.New(h).Warn("cli-log-record")
	}

	t.Run("/dev/null discards", func(t *testing.T) {
		h, closeLog, err := newLogHandler("/dev/null", slog.LevelDebug)
		if err != nil {
			t.Fatal(err)
		}
		defer closeLog()
		if h.Enabled(ctx, slog.LevelError) {
			t.Error("the handler that discards is enabled")
		}
	})

	t.Run("- is stdout", func(t *testing.T) {
		got := cliCaptured(t, &os.Stdout, func() {
			h, closeLog, err := newLogHandler("-", slog.LevelWarn)
			if err != nil {
				t.Fatal(err)
			}
			defer closeLog()
			record(h)
		})
		if !strings.Contains(got, "msg=cli-log-record") {
			t.Errorf("stdout has %q, want the record", got)
		}
	})

	t.Run("a path is a file that is made", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "log")
		h, closeLog, err := newLogHandler(path, slog.LevelWarn)
		if err != nil {
			t.Fatal(err)
		}
		record(h)
		closeLog()
		if got, err := os.ReadFile(path); err != nil || !strings.Contains(string(got), "msg=cli-log-record") {
			t.Errorf("%s = %q, %v, want the record", path, got, err)
		}
	})

	t.Run("a file that cannot be made", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "no", "such", "dir", "log")
		h, closeLog, err := newLogHandler(path, slog.LevelWarn)
		if err == nil || h != nil || !strings.Contains(err.Error(), "open log output") {
			t.Errorf("newLogHandler = %v, %v, want no handler and an error that names the log", h, err)
		}
		closeLog() // what a caller does on its way out, whatever came back, and what must be safe
	})
}

// A log that stops being writable is said so once, on stderr, and what follows is discarded: the log is for whoever watches the run, and the run is not made to fail by it.
func TestCLIFailsafeWriterSaysOnceThatTheLogFailed(t *testing.T) {
	w := &failsafeWriter{w: cliFailingWriter{}}
	got := cliCaptured(t, &os.Stderr, func() {
		for i := range 3 {
			if n, err := w.Write([]byte("a log line\n")); n != len("a log line\n") || err != nil {
				t.Errorf("Write %d = %d, %v, want the whole line taken", i, n, err)
			}
		}
	})
	if want := "simulacra: log write failed: " + errCLIDiskFull.Error() + "; further log output will be discarded\n"; got != want {
		t.Errorf("stderr has %q, want %q once", got, want)
	}
}

var errCLIDiskFull = errors.New("the disk is full")

type cliFailingWriter struct{}

func (cliFailingWriter) Write([]byte) (int, error) { return 0, errCLIDiskFull }

// Only one CPU profile runs in a process.  A second --cpuprofile in one (a library that embeds the command, or a test run that profiles) is refused where it starts, with the flag named, and leaves the first running; ending a profile twice is harmless, since an exit that skips the deferred calls ends it itself.
func TestCLICPUProfileCannotBeStartedTwice(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first.prof")
	stop, err := startCPUProfile(first)
	if err != nil {
		t.Skipf("a CPU profile is running already: %v", err)
	}
	defer stop()
	second := filepath.Join(dir, "second.prof")
	if stop2, err := startCPUProfile(second); err == nil || stop2 != nil || !strings.HasPrefix(err.Error(), "--cpuprofile: ") {
		t.Fatalf("a second profile = %v, %v, want no stop and an error that names the flag", stop2 != nil, err)
	}
	stop()
	stop()
	if fi, err := os.Stat(first); err != nil || fi.Size() == 0 {
		t.Errorf("the first profile is %v, %v, want a profile that was written out", fi, err)
	}
}

// A profile whose file cannot be closed (a full disk, a file system that fails at the close) is said so on stderr as the run ends, and does not stop it.  Here the descriptor is taken from under the profile, so that the close finds nothing.
func TestCLICPUProfileCloseFailureIsSaid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cpu.prof")
	stop, err := startCPUProfile(path)
	if err != nil {
		t.Skipf("a CPU profile is running already: %v", err)
	}
	fd := -1
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		stop()
		t.Fatal(err)
	}
	for _, e := range entries {
		if target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); err == nil && target == path {
			fmt.Sscan(e.Name(), &fd) //nolint:errcheck // a name in /proc/self/fd is a number
		}
	}
	if fd < 0 {
		stop()
		t.Fatal("the profile's file is not among the descriptors of this process")
	}
	got := cliCaptured(t, &os.Stderr, func() {
		// the descriptor is closed and the profile stopped with nothing in between, so that nothing else can have the number
		unix.Close(fd) //nolint:errcheck // the point
		stop()
	})
	if !strings.HasPrefix(got, "simulacra: --cpuprofile: ") || !strings.Contains(got, "bad file descriptor") {
		t.Errorf("stderr has %q, want the failure of the close", got)
	}
}

// What a failed run is turned into: the status, and the line before it.
func TestCLIRunFailure(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		status int
		msg    string
	}{
		{"a crash of the supervisor", fmt.Errorf("%w: a panic", simulation.ErrSupervisorCrashed), 1, "simulacra: supervisor: internal crash: a panic"},
		{"a stalled goroutine", fmt.Errorf("%w: pid 7", simulation.ErrWatchdogStalled), 2, "simulacra: supervisor: watchdog detected a stalled goroutine: pid 7"},
		{"a program that is not there", errors.New("fork/exec /x: no such file or directory"), 127, "simulacra: /bin/guest: not found"},
		{"a command that is not found", errors.New("exec: \"x\": executable file not found in $PATH"), 127, "simulacra: /bin/guest: not found"},
		{"a program that may not be run", errors.New("fork/exec /x: permission denied"), 126, "simulacra: /bin/guest: permission denied"},
		{"anything else is for the caller to report", errors.New("the layer is unreadable"), 0, ""},
		{"a crash is a crash even where the program is not found", fmt.Errorf("%w: not found", simulation.ErrSupervisorCrashed), 1, "simulacra: supervisor: internal crash: not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if status, msg := runFailure(tt.err, "/bin/guest"); status != tt.status || msg != tt.msg {
				t.Errorf("runFailure = %d, %q, want %d, %q", status, msg, tt.status, tt.msg)
			}
		})
	}
}

// The signal that cannot be raised (a number that no signal has) is not fatal, so dieBySignal returns, after saying so in the debug log; what the guest's death does to a process is in TestCLIGuestKilledBySignalEndsTheRunTheSameWay.
func TestCLIDieBySignalReturnsWhenTheSignalCannotBeRaised(t *testing.T) {
	var logged bytes.Buffer
	saved := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(saved)
	dieBySignal(syscall.Signal(200))
	if !strings.Contains(logged.String(), "re-raise") {
		t.Errorf("the log %q does not say that the signal was not raised", logged.String())
	}
}

// Without anything after "--", and with no subcommand, simulacra shows its help and does nothing: it is not an error to ask what it is.
func TestCLIBareCommandShowsHelp(t *testing.T) {
	help, _ := execute(t, "--help")
	root := newRootCmd()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if out.String() != help {
		t.Errorf("a bare simulacra wrote:\n%s\nwant the help:\n%s", out.String(), help)
	}
}
