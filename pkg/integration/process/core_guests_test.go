//go:build linux && !posix_trap

package process_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
)

// coreFnRefusals has the guest ask for what it is not given: a process in a user namespace of its own (a clone that asks for one is refused as an unshare is, with EINVAL, where the kernel would make it), and a descriptor of another process, which the supervisor cannot hand over (the guest's descriptors are the host kernel's, so that what the call would return is one of the supervisor's).
var coreFnRefusals = supervisor.RegisterFunc("proc/core_refusals", func() error {
	var errs []error
	check := func(what string, got, want syscall.Errno) {
		if got != want {
			errs = append(errs, fmt.Errorf("%s: got %v, want %v", what, got, want))
		}
	}
	// the clone has no stack and no thread to run: it is refused before a task is made, and returns here with the error
	_, _, errno := syscall.RawSyscall6(unix.SYS_CLONE, unix.CLONE_NEWUSER|uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
	check("clone(CLONE_NEWUSER)", errno, syscall.EINVAL)
	_, _, errno = syscall.RawSyscall(unix.SYS_PIDFD_GETFD, 0, 0, 0)
	check("pidfd_getfd", errno, syscall.EPERM)
	return errors.Join(errs...)
})

func TestCoreRefusals(t *testing.T) { assertGuestSucceeds(t, coreFnRefusals) }

// coreFnVirtualLimits has the guest read the limits that are kept for it alone: those of the number of processes of its user, the signals queued for the user, and the bytes of message queues are not applied to the process, which would reach the others of the supervisor's user.
var coreFnVirtualLimits = supervisor.RegisterFunc("proc/core_virtual_limits", func() error {
	for _, tt := range []struct {
		name     string
		resource int
		want     unix.Rlimit
	}{
		{"nproc", unix.RLIMIT_NPROC, unix.Rlimit{Cur: 77, Max: 88}},
		{"sigpending", unix.RLIMIT_SIGPENDING, unix.Rlimit{Cur: 66, Max: 99}},
		{"msgqueue", unix.RLIMIT_MSGQUEUE, unix.Rlimit{Cur: 5555, Max: 6666}},
	} {
		var got unix.Rlimit
		if err := unix.Getrlimit(tt.resource, &got); err != nil || got != tt.want {
			return fmt.Errorf("virtual %s limit = %+v, %v; want %+v", tt.name, got, err, tt.want)
		}
	}
	if real, err := realLimit("Max processes"); err != nil || real == "77" {
		return fmt.Errorf("the real limit of processes is %s, %v: the one that is the guest's alone was applied", real, err)
	}
	return nil
})

func TestCoreLimitsThatAreVirtualOnlyAreNotApplied(t *testing.T) {
	runConfigured(t, simulation.Config{Ulimits: []simulation.UlimitEntry{
		{Resource: simulation.RLIMIT_NPROC, Soft: 77, Hard: 88},
		{Resource: simulation.RLIMIT_SIGPENDING, Soft: 66, Hard: 99},
		{Resource: simulation.RLIMIT_MSGQUEUE, Soft: 5555, Hard: 6666},
	}}, coreFnVirtualLimits)
}

// coreFnWhere has the guest check that it is where the environment says it is to be, or, if there is no place named, that it is at a directory that is not there, which getcwd answers as it does for a directory that was removed under its process (ENOENT), and a relative name is not found from.
var coreFnWhere = supervisor.RegisterFunc("proc/core_where", func() error {
	buf := make([]byte, 4096)
	n, err := unix.Getcwd(buf) // the call itself: os.Getwd looks at "." as well, which is the kernel's placeholder where the directory is not there
	want := os.Getenv("CORE_WHERE_WANT")
	if want == "" {
		if err != syscall.ENOENT {
			return fmt.Errorf("getcwd in a directory that is not there: %v, want ENOENT", err)
		}
		if _, err := os.Stat("relative"); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat of a relative name from a directory that is not there: %v, want ENOENT", err)
		}
		return nil
	}
	if err != nil {
		return err
	}
	if got := string(buf[:n-1]); got != want {
		return fmt.Errorf("the guest is at %q, want %q", got, want)
	}
	return nil
})

// A relative initial working directory is taken from the host's own working directory (here the test's, and the name of that directory beside itself is the same one), and one that does not exist is kept as it was named, with a placeholder as the kernel's directory: the guest is at a directory that is not there, as it is when its directory is removed under it.
func TestCoreWorkdir(t *testing.T) {
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, workdir, want string
	}{
		{"relative, beside the host's directory", "../" + filepath.Base(here), here},
		{"a directory that is not there", "/no/such/directory", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("CORE_WHERE_WANT", tt.want)
			rt := supervisor.New(simulation.Config{ReadOnly: true, Workdir: tt.workdir, Environ: os.Environ(), UnknownSyscall: simulation.UnknownSyscallPassthrough})
			defer rt.Close()
			result, err := rt.RunRegisteredFunc(context.Background(), coreFnWhere)
			if err != nil || result.ExitCode != 0 {
				t.Fatalf("Run = %+v, %v (the guest's stderr above says where it was)", result, err)
			}
		})
	}
}

// The channel of signals that the embedder gives may be closed while the guest is running, and the run goes on without it: the supervisor stops reading a channel that answers at once for ever, and the guest finishes as it was going to.
func TestCoreClosedSignalChannelIsLeftBehind(t *testing.T) {
	supervisable.Require(t, "/bin/sh")
	signals := make(chan os.Signal)
	rt := supervisor.New(simulation.Config{ReadOnly: true, Signals: signals, UnknownSyscall: simulation.UnknownSyscallPassthrough})
	defer rt.Close()
	go func() {
		time.Sleep(200 * time.Millisecond)
		close(signals)
	}()
	start := time.Now()
	result, err := rt.Run(context.Background(), "/bin/sh", "-c", "sleep 1; exit 3")
	if err != nil || result.ExitCode != 3 {
		t.Fatalf("Run = %+v, %v; want the guest to finish its sleep and exit 3", result, err)
	}
	if took := time.Since(start); took < time.Second {
		t.Errorf("the run took %v, less than the guest sleeps", took)
	}
}
