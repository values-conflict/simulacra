//go:build linux

// Task IDs that are not plain syscall arguments: fields of structures in guest memory, and fcntl's overloaded ones.

package ptrace

import (
	"encoding/binary"
	"log/slog"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// offsets of the PID field within the structures that carry one (amd64)
const (
	capHeaderPID = 4  // struct __user_cap_header_struct
	ownerExPID   = 4  // struct f_owner_ex
	flockPID     = 24 // struct flock
)

// types of struct f_owner_ex
const (
	ownerTID     = 0
	ownerPID     = 1
	ownerProcess = 2 // F_OWNER_PGRP
)

// substituteField makes the virtual task ID at addr in guest memory real for the duration of the syscall.  A structure that cannot be read is left for the kernel to report.
func (s *supervisor) substituteField(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs, addr uintptr) {
	var field [4]byte
	if ctx.ReadMem(addr, field[:]) != nil {
		return
	}
	id := int32(binary.LittleEndian.Uint32(field[:]))
	if id <= 0 {
		return
	}
	hostID, ok := s.targetTask(simulation.VirtualPID(id))
	if !ok {
		s.intercept(ctx.Thread, regs, negErrno(syscall.ESRCH))
		return
	}
	if err := rewriteMem(ctx, addr, binary.LittleEndian.AppendUint32(nil, uint32(hostID))); err != nil {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EFAULT))
	}
}

// handleCapability translates the PID in the header of capget(2) and capset(2).
func (s *supervisor) handleCapability(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
	s.substituteField(ctx, regs, ctx.Args[0]+capHeaderPID)
}

// handleFcntlPIDs serves the fcntl commands that name or report a task, returning false for every other command.  Process group owners are refused until phase 6 virtualizes groups: the host's reach processes outside the simulation.
func (s *supervisor) handleFcntlPIDs(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) bool {
	arg := ctx.Args[2]
	switch uint32(ctx.Args[1]) {
	case unix.F_SETOWN:
		if int32(arg) < 0 {
			s.intercept(ctx.Thread, regs, negErrno(syscall.EPERM))
		} else {
			s.translatePIDs(ctx, regs, thirdArg)
		}
	case unix.F_GETOWN:
		ctx.Thread.PendingPID = &simulation.PendingPID{}
	case unix.F_SETOWN_EX:
		var kind [4]byte
		if ctx.ReadMem(arg, kind[:]) != nil {
			break
		}
		switch binary.LittleEndian.Uint32(kind[:]) {
		case ownerTID, ownerPID:
			s.substituteField(ctx, regs, arg+ownerExPID)
		case ownerProcess:
			s.intercept(ctx.Thread, regs, negErrno(syscall.EPERM))
		}
	case unix.F_GETOWN_EX:
		ctx.Thread.PendingPID = &simulation.PendingPID{Addr: arg + ownerExPID}
	case unix.F_GETLK, unix.F_OFD_GETLK:
		ctx.Thread.PendingPID = &simulation.PendingPID{Addr: arg + flockPID}
	default:
		return false
	}
	return true
}

// finishPID makes virtual a task ID the kernel has just reported: in the return value, or at an address in guest memory.  One with no virtual counterpart reads as zero, or for a group or session as the initial process.
func (s *supervisor) finishPID(hostPID int, ns *simulation.PIDNamespace, pending *simulation.PendingPID, regs *syscall.PtraceRegs) {
	if int64(regs.Rax) < 0 || ns.Identity() {
		return
	}
	virtual := func(id int32) int32 {
		if id <= 0 {
			return id // unset, or not a task
		}
		v, ok := ns.VirtualID(int(id))
		if !ok && pending.Group {
			return int32(simulation.InitVirtualPID)
		}
		return int32(v)
	}
	if pending.Addr == 0 {
		regs.Rax = uint64(int64(virtual(int32(regs.Rax))))
		return
	}
	var field [4]byte
	err := s.readMem(hostPID, pending.Addr, field[:])
	if err == nil {
		id := virtual(int32(binary.LittleEndian.Uint32(field[:])))
		err = s.writeMem(hostPID, pending.Addr, binary.LittleEndian.AppendUint32(nil, uint32(id)))
	}
	if err != nil {
		slog.Debug("translate reported PID", "pid", hostPID, "err", err)
	}
}
