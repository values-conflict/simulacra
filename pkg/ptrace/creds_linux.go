//go:build linux

// The setuid family.  None of it reaches the kernel, whose credentials are simulacra's own: under a root supervisor a guest could really change them, and otherwise would be told it had while its virtual identity stayed as it was.  Changing the virtual identity is phase 4's, so for now a call succeeds only if it asks for what the process already has.

package ptrace

import (
	"encoding/binary"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

const ngroupsMax = 65536 // the kernel's NGROUPS_MAX

// handleSetID serves setuid, setgid, and their re, res and fs forms.
func (s *supervisor) handleSetID(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
	c := ctx.Process.Creds()
	a, b, d := uint32(ctx.Args[0]), uint32(ctx.Args[1]), uint32(ctx.Args[2])
	var kept bool
	switch ctx.Nr {
	case unix.SYS_SETFSUID: // reports no errors: the answer is always the ID that was in force
		s.intercept(ctx.Thread, regs, uint64(c.VirtualFsUID))
		return
	case unix.SYS_SETFSGID:
		s.intercept(ctx.Thread, regs, uint64(c.VirtualFsGID))
		return
	case unix.SYS_SETUID, unix.SYS_SETGID:
		if a == simulation.KeepID { // not an ID
			s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
			return
		}
		if ctx.Nr == unix.SYS_SETUID {
			kept = c.SetuidKeeps(a)
		} else {
			kept = c.SetgidKeeps(a)
		}
	case unix.SYS_SETREUID:
		kept = c.SetreuidKeeps(a, b)
	case unix.SYS_SETREGID:
		kept = c.SetregidKeeps(a, b)
	case unix.SYS_SETRESUID:
		kept = c.SetresuidKeeps(a, b, d)
	case unix.SYS_SETRESGID:
		kept = c.SetresgidKeeps(a, b, d)
	}
	s.intercept(ctx.Thread, regs, keptResult(kept))
}

// handleSetgroups serves setgroups(size, list).
func (s *supervisor) handleSetgroups(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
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
	s.intercept(ctx.Thread, regs, keptResult(c.SetgroupsKeeps(list)))
}

// keptResult is the answer to a call that succeeds only if it changes nothing.
func keptResult(kept bool) uint64 {
	if kept {
		return 0
	}
	return negErrno(syscall.EPERM)
}
