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

	// a namespace of the guest's own kind (UTS) is joined (TestProcNamespaceLinksAndSetns has the rest of it); any other is the host's, and is not
	self, err := os.Open("/proc/self/ns/uts")
	if err != nil {
		return err
	}
	defer self.Close()
	net, err := os.Open("/proc/self/ns/net")
	if err != nil {
		return err
	}
	defer net.Close()
	setns := func(f *os.File, nstype uintptr) syscall.Errno {
		_, _, errno := syscall.RawSyscall(unix.SYS_SETNS, f.Fd(), nstype, 0)
		return errno
	}
	check("setns(uts, CLONE_NEWUTS)", setns(self, unix.CLONE_NEWUTS), 0)
	check("setns(uts, any type)", setns(self, 0), 0)
	check("setns(uts, CLONE_NEWNET)", setns(self, unix.CLONE_NEWNET), syscall.EINVAL)
	check("setns(uts, CLONE_NEWUSER)", setns(self, unix.CLONE_NEWUSER), syscall.EINVAL)
	check("setns(net, CLONE_NEWNET)", setns(net, unix.CLONE_NEWNET), syscall.EPERM)
	check("setns(net, any type)", setns(net, 0), syscall.EPERM)
	check("setns(net, CLONE_NEWUSER)", setns(net, unix.CLONE_NEWUSER), syscall.EINVAL)
	return errors.Join(errs...)
})

// The namespaces that the guest cannot make are refused, whatever the call: creating one is ENOSYS, and joining one of the host's is EPERM; a UTS namespace is the guest's, and is joined.
func TestNamespaceSyscallsRefused(t *testing.T) {
	rt := supervisor.New(simulation.Config{ReadOnly: true, UnknownSyscall: simulation.UnknownSyscallPassthrough})
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnNamespaces)
	if err != nil || result.ExitCode != 0 {
		t.Fatalf("Run = %+v, %v", result, err)
	}
}
