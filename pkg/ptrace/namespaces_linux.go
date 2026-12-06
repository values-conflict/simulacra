//go:build linux

// unshare(2) and setns(2): no namespace can be created or joined yet, and the host's answer would be about the host's namespaces.

package ptrace

import (
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// handleUnshare refuses to create namespaces, as handleClone does, and passes the rest to the kernel, noting what the task will stop sharing.
func (s *supervisor) handleUnshare(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
	switch flags := ctx.Args[0]; {
	case flags&unix.CLONE_NEWUSER != 0:
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
	case flags&(allNSFlagsExceptUser|unix.CLONE_NEWTIME) != 0: // clone has no time namespace flag: the bit is part of its exit signal there
		s.intercept(ctx.Thread, regs, negErrno(syscall.ENOSYS))
	default:
		ctx.Thread.PendingUnshare = uint64(flags)
	}
}

// handleSetns refuses to join any namespace.
func (s *supervisor) handleSetns(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
	errno := syscall.EPERM
	if ctx.Args[1]&unix.CLONE_NEWUSER != 0 {
		errno = syscall.EINVAL
	}
	s.intercept(ctx.Thread, regs, negErrno(errno))
}
