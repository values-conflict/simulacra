//go:build linux && !posix_trap

package process_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
)

var fnNamespaces = supervisor.RegisterFunc("proc/namespaces", func() error {
	var errs []error
	check := func(what string, got, want syscall.Errno) {
		if got != want {
			errs = append(errs, fmt.Errorf("%s: got %v, want %v", what, got, want))
		}
	}
	unshare := func(flags uintptr) syscall.Errno {
		_, _, errno := syscall.RawSyscall(unix.SYS_UNSHARE, flags, 0, 0)
		return errno
	}
	for _, flag := range []uintptr{unix.CLONE_NEWPID, unix.CLONE_NEWNS, unix.CLONE_NEWNET, unix.CLONE_NEWIPC, unix.CLONE_NEWCGROUP, unix.CLONE_NEWTIME, unix.CLONE_NEWUTS | unix.CLONE_NEWNET} {
		check(fmt.Sprintf("unshare(%#x)", flag), unshare(flag), syscall.ENOSYS)
	}
	check("unshare(CLONE_NEWUSER)", unshare(unix.CLONE_NEWUSER|unix.CLONE_NEWNS), syscall.EINVAL)

	self, err := os.Open("/proc/self/ns/uts")
	if err != nil {
		return err
	}
	defer self.Close()
	setns := func(nstype uintptr) syscall.Errno {
		_, _, errno := syscall.RawSyscall(unix.SYS_SETNS, self.Fd(), nstype, 0)
		return errno
	}
	check("setns(CLONE_NEWUTS)", setns(unix.CLONE_NEWUTS), syscall.EPERM)
	check("setns(any type)", setns(0), syscall.EPERM)
	check("setns(CLONE_NEWUSER)", setns(unix.CLONE_NEWUSER), syscall.EINVAL)
	return errors.Join(errs...)
})

func TestNamespaceSyscallsRefused(t *testing.T) {
	rt := supervisor.New(simulation.Config{ReadOnly: true, UnknownSyscall: simulation.UnknownSyscallPassthrough})
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnNamespaces)
	if err != nil || result.ExitCode != 0 {
		t.Fatalf("Run = %+v, %v", result, err)
	}
}
