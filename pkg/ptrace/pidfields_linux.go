//go:build linux

// Task IDs that are not plain syscall arguments: fields of structures in guest memory, and fcntl's overloaded ones.

package ptrace

import (
	"encoding/binary"
	"log/slog"
	"math"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// offsets of the PID field within the structures that carry one (amd64)
const (
	ownerExPID = 4  // struct f_owner_ex
	flockPID   = 24 // struct flock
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
	if !ok {
		s.intercept(ctx.Thread, regs, negErrno(syscall.ESRCH))
		return
	}
	if err := rewriteMem(ctx, addr, binary.LittleEndian.AppendUint32(nil, uint32(hostID))); err != nil {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EFAULT))
	}
}

// hostGroup is the process group of the host that a group of the guest's is: one that a supervised task leads is the host's group of that task's ID, and, where withInit says so, the initial process's, which is the group that the supervisor and the terminal it runs in have, is that group, whoever leads it.  The initial process's group is for a terminal, and for a choice among the supervised tasks in it; it is no group to give a signal to by the kernel, which would reach the supervisor and the programs that started it.  A group that is none of these is none.
func (s *supervisor) hostGroup(virtual simulation.VirtualPID, withInit bool) (int, bool) {
	ns := s.sim.RootPIDNS
	if ns.Identity() {
		return int(virtual), virtual > 0
	}
	if host, ok := ns.HostTID(virtual); ok {
		if g, err := syscall.Getpgid(host); err == nil && g == host {
			return host, true // it leads a group of its own
		}
	}
	if withInit && virtual == simulation.InitVirtualPID {
		g, err := syscall.Getpgid(s.initHostPID)
		return g, err == nil
	}
	return 0, false
}

// substituteGroup rewrites the process group that the guest gives in the int at addr (the terminal's, or a task's owner) to the host's for the length of the call, and fails the call ESRCH for one that the guest has none of, and EPERM for the initial process's where that is no group to name (see hostGroup).
func (s *supervisor) substituteGroup(ctx *simulation.SyscallCtx, regs *ptraceRegs, addr uintptr, withInit bool) {
	var field [4]byte
	if ctx.ReadMem(addr, field[:]) != nil {
		return // the kernel says EFAULT
	}
	id := int32(binary.LittleEndian.Uint32(field[:]))
	if id <= 0 || s.sim.RootPIDNS.Identity() {
		return // the kernel says what it says of a number that is no group
	}
	host, ok := s.hostGroup(simulation.VirtualPID(id), withInit)
	if !ok {
		s.intercept(ctx.Thread, regs, negErrno(s.noGroup(simulation.VirtualPID(id))))
		return
	}
	if err := rewriteMem(ctx, addr, binary.LittleEndian.AppendUint32(nil, uint32(host))); err != nil { // coverage exception: the address was read a moment ago, and a page that the supervisor can read and not write is none that it is refused (it writes as the kernel does, through a page that is read-only)
		s.intercept(ctx.Thread, regs, negErrno(syscall.EFAULT))
	}
}

// noGroup is what a group that hostGroup would not give is refused with: the initial process's is EPERM, as a group that the guest may not signal, and any other ESRCH, as one that is not there.
func (s *supervisor) noGroup(virtual simulation.VirtualPID) syscall.Errno {
	if virtual == simulation.InitVirtualPID {
		return syscall.EPERM
	}
	return syscall.ESRCH
}

// handleFcntlPIDs serves the fcntl commands that name or report a task, returning false for every other command.  A process group owner is a group of the host's that a supervised task leads, or the initial process's, and none else: the host's groups reach processes outside the simulation.
func (s *supervisor) handleFcntlPIDs(ctx *simulation.SyscallCtx, regs *ptraceRegs) bool {
	arg := ctx.Args[2]
	switch uint32(ctx.Args[1]) {
	case unix.F_SETOWN:
		if who := int32(arg); who < 0 && !s.sim.RootPIDNS.Identity() && who != math.MinInt32 {
			host, ok := s.hostGroup(simulation.VirtualPID(-who), false)
			if !ok {
				s.intercept(ctx.Thread, regs, negErrno(s.noGroup(simulation.VirtualPID(-who))))
				break
			}
			setArg(ctx.Thread, regs, 2, uint64(int64(-host)))
		} else if who > 0 {
			s.translatePIDs(ctx, regs, thirdArg)
		}
	case unix.F_GETOWN:
		ctx.Thread.PendingPID = &simulation.PendingPID{} // a group is a negative number, which is not told from an error below 4096: what the kernel says of one is left as it says it, as no C library asks (they ask F_GETOWN_EX)
	case unix.F_SETOWN_EX:
		var kind [4]byte
		if ctx.ReadMem(arg, kind[:]) != nil {
			break
		}
		switch binary.LittleEndian.Uint32(kind[:]) {
		case ownerTID, ownerPID:
			s.substituteField(ctx, regs, arg+ownerExPID)
		case ownerProcess:
			s.substituteGroup(ctx, regs, arg+ownerExPID, false)
		}
	case unix.F_GETOWN_EX:
		ctx.Thread.PendingPID = &simulation.PendingPID{Addr: arg + ownerExPID, Owner: true, TypeAddr: arg}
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
	virtual := func(id int32, group bool) int32 {
		if id <= 0 {
			return id // unset, or not a task
		}
		v, ok := ns.VirtualID(int(id))
		if !ok && group {
			return int32(simulation.InitVirtualPID)
		}
		return int32(v)
	}
	if pending.Addr == 0 {
		regs.setResult(uint64(int64(virtual(int32(regs.result()), pending.Group))))
		return
	}
	group := pending.Group
	var field [4]byte
	err := s.readMem(hostPID, pending.Addr, field[:])
	if err == nil && pending.Owner {
		var kind [4]byte // F_OWNER_PGRP makes the ID a group's, which the kernel has said
		if err = s.readMem(hostPID, pending.TypeAddr, kind[:]); err == nil {
			group = binary.LittleEndian.Uint32(kind[:]) == ownerProcess
		}
	}
	if err == nil {
		id := virtual(int32(binary.LittleEndian.Uint32(field[:])), group)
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
