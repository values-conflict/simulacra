//go:build linux

// unshare(2) and setns(2): a UTS namespace can be created (uts_linux.go) and joined, by a descriptor of its file in /proc/PID/ns, and no other can be created or joined yet, and the host's answer would be about the host's namespaces.

package ptrace

import (
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// handleUnshare refuses to create namespaces other than a UTS one, as handleClone does, and passes the rest to the kernel, noting what the task will stop sharing.
func (s *supervisor) handleUnshare(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	switch flags := ctx.Args[0]; {
	case flags&unix.CLONE_NEWUSER != 0:
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
	case flags&(allNSFlagsExceptUser&^unix.CLONE_NEWUTS|unix.CLONE_NEWTIME) != 0: // clone has no time namespace flag: the bit is part of its exit signal there
		s.intercept(ctx.Thread, regs, negErrno(syscall.ENOSYS))
	case flags&unix.CLONE_NEWUTS != 0 && s.refuseNewUTS(ctx, regs):
	case flags == unix.CLONE_NEWUTS: // nothing is left for the kernel to do, and a profile of the host's that refuses unshare whatever it is asked for (Docker's default does) would refuse it
		ctx.Sim.Unshare(ctx.Process, uint64(flags))
		s.intercept(ctx.Thread, regs, 0)
	default:
		if flags&unix.CLONE_NEWUTS != 0 { // the namespace is the simulation's, made when the kernel has done the rest
			setArg(ctx.Thread, regs, 0, uint64(flags&^unix.CLONE_NEWUTS))
		}
		ctx.Thread.PendingUnshare = uint64(flags)
	}
}

// handleSetns joins a UTS namespace by a descriptor of its file in /proc/PID/ns, which is what the simulation has the namespace of, and refuses any other.  The kernel's own order of answers: a descriptor that is none is EBADF, a type that is not the namespace's is EINVAL, and one that may not be joined is EPERM.
func (s *supervisor) handleSetns(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	entry, ok := ctx.Process.GetFD(simulation.VirtualFD(int32(ctx.Args[0])))
	if ok && entry.UTS != nil {
		switch nstype := ctx.Args[1]; {
		case nstype&^unix.CLONE_NEWUTS != 0:
			s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
		case !ctx.Process.Creds().Snapshot().Capable(unix.CAP_SYS_ADMIN):
			s.intercept(ctx.Thread, regs, negErrno(syscall.EPERM))
		default:
			ctx.Process.SetUTS(entry.UTS)
			s.intercept(ctx.Thread, regs, 0)
		}
		return
	}
	errno := syscall.EPERM
	if ctx.Args[1]&unix.CLONE_NEWUSER != 0 {
		errno = syscall.EINVAL
	}
	s.intercept(ctx.Thread, regs, negErrno(errno))
}
