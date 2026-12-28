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

// the lock queries, by the numbers the kernel has for them: x/sys's F_GETLK is not one of them on a 32-bit build, where it is the 64-bit-offset query that those builds' C libraries make (12), so the names here are the kernel's
const (
	fGetlk    = 5  // struct flock
	fGetlk64  = 12 // a 32-bit ABI's only: struct flock64 (x86-64 and arm64 have no such number)
	fOFDGetlk = 36 // struct flock, or on a 32-bit ABI struct flock64
)

// flockPIDOffset is where l_pid is in the structure that the lock query cmd of an ABI takes.  A 32-bit ABI's F_GETLK has struct flock of 32-bit offsets, whose l_pid is at 12; the others have 64-bit ones, which i386 packs (l_pid at 20) and the ARM EABI aligns to 8 (24).
func flockPIDOffset(narrow bool, cmd uint32) uintptr {
	return flockPIDOffsetFor(narrow, narrowPadsWideArgs, cmd)
}

// flockPIDOffsetFor is [flockPIDOffset] for a build whose 32-bit ABI aligns its wide arguments as pads says, which is what the one build has of its own.
func flockPIDOffsetFor(narrow, pads bool, cmd uint32) uintptr {
	switch {
	case !narrow:
		return flockPID
	case cmd == fGetlk:
		return 12
	case pads:
		return 24
	default:
		return 20
	}
}

// types of struct f_owner_ex
const (
	ownerTID     = 0
	ownerPID     = 1
	ownerProcess = 2 // F_OWNER_PGRP
)

// substituteField makes the virtual task ID at addr in guest memory real for the duration of the syscall.  A structure that cannot be read is left for the kernel to report.
func (s *supervisor) substituteField(ctx *simulation.SyscallCtx, regs *ptraceRegs, addr uintptr) {
	var field [4]byte
	if ctx.ReadMem(addr, field[:]) != nil {
		return
	}
	id := int32(binary.LittleEndian.Uint32(field[:]))
	if id <= 0 {
		return
	}
	hostID, ok := s.targetTask(simulation.VirtualPID(id))
	if !ok && ctx.Nr == unix.SYS_CAPSET {
		hostID, ok = noSuchPID, true // capset refuses a task that is not the caller (EPERM) before it looks for one, so that a number that is none is refused as one that is
	}
	if !ok {
		s.intercept(ctx.Thread, regs, negErrno(syscall.ESRCH))
		return
	}
	if err := rewriteMem(ctx, addr, binary.LittleEndian.AppendUint32(nil, uint32(hostID))); err != nil {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EFAULT))
	}
}

// handleCapability translates the PID in the header of capget(2) and capset(2).
func (s *supervisor) handleCapability(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	s.substituteField(ctx, regs, ctx.Args[0]+capHeaderPID)
}

// handleFcntlPIDs serves the fcntl commands that name or report a task, returning false for every other command.  Process group owners are refused until phase 6 virtualizes groups: the host's reach processes outside the simulation.
func (s *supervisor) handleFcntlPIDs(ctx *simulation.SyscallCtx, regs *ptraceRegs) bool {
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
	case fGetlk, fGetlk64, fOFDGetlk:
		narrow := isNarrow(ctx)
		if !narrow && uint32(ctx.Args[1]) == fGetlk64 {
			return false // no such command for a 64-bit task: the kernel refuses it
		}
		ctx.Thread.PendingPID = &simulation.PendingPID{Addr: arg + flockPIDOffset(narrow, uint32(ctx.Args[1]))}
	default:
		return false
	}
	return true
}

// finishPID makes virtual a task ID the kernel has just reported: in the return value, or at an address in guest memory.  One with no virtual counterpart reads as zero, or for a group or session as the initial process.
func (s *supervisor) finishPID(hostPID int, ns *simulation.PIDNamespace, pending *simulation.PendingPID, regs *ptraceRegs) {
	if int64(regs.result()) < 0 || ns.Identity() {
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
		regs.setResult(uint64(int64(virtual(int32(regs.result())))))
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

// sigevThreadID is the notification flag that names a thread (SIGEV_THREAD_ID)
const sigevThreadID = 4

// sigeventOffsets returns where struct sigevent of the ABI holds the notification method and the thread ID that SIGEV_THREAD_ID names: after the value (a pointer wide) and the signal number, and a union that starts after those.
func sigeventOffsets(a abi) (notify, threadID uintptr) {
	if a == abiNarrow {
		return 8, 12
	}
	return 12, 16
}

// handleTimerCreate translates the thread ID in the struct sigevent of timer_create(2) for the kernel, which looks it up as a host thread: without it, the C library's SIGEV_THREAD (its helper thread's ID is a virtual one) and SIGEV_THREAD_ID fail EINVAL.  An ID that names no thread of the caller's is EINVAL, as the kernel reports it.  The guest's structure is put back at the exit stop.
func (s *supervisor) handleTimerCreate(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	sevp := uintptr(ctx.Args[1])
	if sevp == 0 {
		return
	}
	notify, threadID := sigeventOffsets(abi(ctx.Thread.ABI))
	var event [20]byte
	if ctx.ReadMem(sevp, event[:threadID+4]) != nil {
		return // the kernel reports EFAULT
	}
	if int32(binary.LittleEndian.Uint32(event[notify:]))&sigevThreadID == 0 {
		return
	}
	id := int32(binary.LittleEndian.Uint32(event[threadID:]))
	hostID, ok := s.targetTask(simulation.VirtualPID(id))
	if id <= 0 || !ok {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
		return
	}
	// ISOLATION: native syscall naming a thread by host ID.
	// Checked against: the isolation invariant -- a timer signals only a thread of the caller's own process.
	// Safe because: only IDs of supervised tasks resolve, and the kernel requires the thread to be in the caller's thread group.
	if err := rewriteMem(ctx, sevp+threadID, binary.LittleEndian.AppendUint32(nil, uint32(hostID))); err != nil {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EFAULT))
	}
}
