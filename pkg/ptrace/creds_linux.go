//go:build linux

// The setuid family.  None of it reaches the kernel, whose credentials are simulacra's own: under a root supervisor a guest could really change them, and otherwise would be told it had while its virtual identity stayed as it was.  What changes is the virtual identity, by the rules the kernel has (pkg/simulation/creds.go); the real ID the kernel sees never does, and the supervisor never calls setuid itself.

package ptrace

import (
	"encoding/binary"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

const ngroupsMax = 65536 // the kernel's NGROUPS_MAX

// handleSetID serves setuid, setgid, and their re, res and fs forms.
func (s *supervisor) handleSetID(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	c := ctx.Process.Creds()
	a, b, d := uint32(ctx.Args[0]), uint32(ctx.Args[1]), uint32(ctx.Args[2])
	var errno syscall.Errno
	switch ctx.Nr {
	case unix.SYS_SETFSUID: // reports no errors: the answer is always the ID that was in force
		s.intercept(ctx.Thread, regs, uint64(c.Setfsuid(a)))
		return
	case unix.SYS_SETFSGID:
		s.intercept(ctx.Thread, regs, uint64(c.Setfsgid(a)))
		return
	case unix.SYS_SETUID:
		errno = c.Setuid(a)
	case unix.SYS_SETGID:
		errno = c.Setgid(a)
	case unix.SYS_SETREUID:
		errno = c.Setreuid(a, b)
	case unix.SYS_SETREGID:
		errno = c.Setregid(a, b)
	case unix.SYS_SETRESUID:
		errno = c.Setresuid(a, b, d)
	case unix.SYS_SETRESGID:
		errno = c.Setresgid(a, b, d)
	}
	s.intercept(ctx.Thread, regs, result(errno))
}

// handleSetgroups serves setgroups(size, list).
func (s *supervisor) handleSetgroups(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	c := ctx.Process.Creds()
	size := uint32(ctx.Args[0])
	switch {
	case !c.MaySetGroups():
		s.intercept(ctx.Thread, regs, negErrno(syscall.EPERM))
		return
	case size > ngroupsMax:
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
		return
	}
	raw := make([]byte, 4*size)
	if size > 0 {
		if err := s.readMem(ctx.HostPID, ctx.Args[1], raw); err != nil {
			s.intercept(ctx.Thread, regs, negErrno(syscall.EFAULT))
			return
		}
	}
	list := make([]uint32, size)
	for i := range list {
		list[i] = binary.LittleEndian.Uint32(raw[4*i:])
	}
	s.intercept(ctx.Thread, regs, result(c.Setgroups(list)))
}

// result is the return value of a call that succeeds if it has no error.
func result(errno syscall.Errno) uint64 {
	if errno == 0 {
		return 0
	}
	return negErrno(errno)
}
