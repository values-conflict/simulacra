//go:build linux

// Robust futexes.  A guest thread writes its virtual TID into the lock words it owns, but when it dies the kernel releases only the words holding its host TID.  Just before the kernel walks a thread's robust list (at its exit stop, or on entry to execve) the supervisor swaps the host TID in.

package ptrace

import (
	"encoding/binary"
	"log/slog"
	"unsafe"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

const (
	futexTIDMask    = 0x3fffffff // FUTEX_TID_MASK
	robustListLimit = 2048       // ROBUST_LIST_LIMIT

	// the owner is rewritten three bytes at a time: every TID fits (pid_max is at most 2^22), and the top byte, where contenders atomically set FUTEX_WAITERS, is left alone
	futexOwnerBytes = 3
)

// robustHeadSize is the size of `struct robust_list_head`, which holds three pointers (the list, the offset of a lock word from its entry, and the lock being taken or released): the width of a pointer of the ABI that registered it.
func robustHeadSize(w uintptr) uintptr { return 3 * w }

// ownedRobustLocks returns the addresses of the lock words on hostTID's robust lists that name owner: the native one the kernel reports, and the one a 32-bit task registered (compatHead, which the supervisor recorded, since the kernel reports it only to a 32-bit caller).  Where the build is a 32-bit one the two are the same list, which the kernel reports as the native one, and it is walked once: a lock that was found twice would be rewritten twice, and what is put back after a failed execve would be the second rewrite's idea of what the guest had, which is the host's own thread ID.
func (s *supervisor) ownedRobustLocks(hostTID int, owner simulation.VirtualPID, compatHead uintptr) []uintptr {
	read := func(addr uintptr, buf []byte) error { return s.readMem(hostTID, addr, buf) }
	native := nativeHead(hostTID)
	locks := robustLocks(read, native, unsafe.Sizeof(uintptr(0)), owner) // the list of the build's own word
	if compatHead != 0 && compatHead != native {
		locks = append(locks, robustLocks(read, compatHead, 4, owner)...)
	}
	return locks
}

// nativeHead returns the head of the native robust list of the thread hostTID, or zero.
func nativeHead(hostTID int) uintptr {
	var head, size uintptr
	// ISOLATION: native get_robust_list on a guest thread.
	// Checked against: the isolation invariant -- it only reads, and only a supervised thread.
	// Safe because: hostTID is the guest thread whose stop is being handled.
	if _, _, errno := unix.Syscall(unix.SYS_GET_ROBUST_LIST, uintptr(hostTID), uintptr(unsafe.Pointer(&head)), uintptr(unsafe.Pointer(&size))); errno != 0 {
		slog.Debug("get_robust_list", "pid", hostTID, "errno", errno)
		return 0
	}
	return head
}

// robustLocks walks the robust list whose head is at head, of pointers w bytes wide, and returns the addresses of the lock words that name owner.
func robustLocks(read func(uintptr, []byte) error, head, w uintptr, owner simulation.VirtualPID) []uintptr {
	if head == 0 {
		return nil
	}
	var hdr [24]byte
	if read(head, hdr[:robustHeadSize(w)]) != nil {
		return nil
	}
	next := word(hdr[0:], w)
	offset := word(hdr[w:], w) // signed: the addition wraps as intended, at the width of a pointer
	pending := word(hdr[2*w:], w)
	wrap := func(addr uintptr) uintptr { return addr & (1<<(8*w) - 1) }

	var locks []uintptr
	check := func(entry uintptr) {
		addr := wrap(entry&^1 + offset) // the low bit of an entry marks a priority-inheritance lock
		var lock [4]byte
		if read(addr, lock[:]) == nil && binary.LittleEndian.Uint32(lock[:])&futexTIDMask == uint32(owner) {
			locks = append(locks, addr)
		}
	}
	for n := 0; n < robustListLimit && next != 0 && next&^1 != head; n++ {
		var link [8]byte
		if read(next&^1, link[:w]) != nil {
			break
		}
		check(next)
		next = word(link[:], w)
	}
	if pending&^1 != 0 {
		check(pending) // a lock being taken or released when the thread stopped
	}
	return locks
}

func hostOwner(hostTID int) []byte {
	return binary.LittleEndian.AppendUint32(nil, uint32(hostTID))[:futexOwnerBytes]
}

// releaseRobustOnExit prepares an exiting thread's robust locks for the kernel's release of them.
func (s *supervisor) releaseRobustOnExit(hostTID int, proc *simulation.Process, thread *simulation.TracedThread) {
	if int(proc.VirtualTID()) == hostTID {
		return // --pid=host: the words already name the host TID
	}
	for _, addr := range s.ownedRobustLocks(hostTID, proc.VirtualTID(), thread.CompatRobustList) {
		if err := s.writeMem(hostTID, addr, hostOwner(hostTID)); err != nil {
			slog.Debug("robust lock rewrite", "pid", hostTID, "err", err)
		}
	}
}

// releaseRobustOnExec does the same ahead of execve, which releases the caller's robust locks.  The rewrite is temporary, so that a failed execve leaves the locks as the guest holds them.  A non-leader thread is skipped: the kernel renames it to the leader before releasing, so on a real host its locks are not released either.
func (s *supervisor) releaseRobustOnExec(ctx *simulation.SyscallCtx) {
	if int(ctx.Process.VirtualTID()) == ctx.HostPID || ctx.HostPID != ctx.Process.HostTGID() {
		return
	}
	for _, addr := range s.ownedRobustLocks(ctx.HostPID, ctx.Process.VirtualTID(), ctx.Thread.CompatRobustList) {
		if err := rewriteMem(ctx, addr, hostOwner(ctx.HostPID)); err != nil {
			slog.Debug("robust lock rewrite", "pid", ctx.HostPID, "err", err)
		}
	}
}
