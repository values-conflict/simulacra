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
	robustHeadSize  = 24         // struct robust_list_head
	robustListLimit = 2048       // ROBUST_LIST_LIMIT

	// the owner is rewritten three bytes at a time: every TID fits (pid_max is at most 2^22), and the top byte, where contenders atomically set FUTEX_WAITERS, is left alone
	futexOwnerBytes = 3
)

// ownedRobustLocks returns the addresses of the lock words on hostTID's robust list that name owner.
func (s *supervisor) ownedRobustLocks(hostTID int, owner simulation.VirtualPID) []uintptr {
	var head, size uintptr
	// ISOLATION: native get_robust_list on a guest thread.
	// Checked against: the isolation invariant -- it only reads, and only a supervised thread.
	// Safe because: hostTID is the guest thread whose stop is being handled.
	if _, _, errno := unix.Syscall(unix.SYS_GET_ROBUST_LIST, uintptr(hostTID), uintptr(unsafe.Pointer(&head)), uintptr(unsafe.Pointer(&size))); errno != 0 {
		slog.Debug("get_robust_list", "pid", hostTID, "errno", errno)
		return nil
	}
	var hdr [robustHeadSize]byte
	if head == 0 || s.readMem(hostTID, head, hdr[:]) != nil {
		return nil
	}
	next := uintptr(binary.LittleEndian.Uint64(hdr[0:8]))
	offset := uintptr(binary.LittleEndian.Uint64(hdr[8:16])) // signed: the addition wraps as intended
	pending := uintptr(binary.LittleEndian.Uint64(hdr[16:24]))

	var locks []uintptr
	check := func(entry uintptr) {
		addr := entry&^1 + offset // the low bit of an entry marks a priority-inheritance lock
		var word [4]byte
		if s.readMem(hostTID, addr, word[:]) == nil && binary.LittleEndian.Uint32(word[:])&futexTIDMask == uint32(owner) {
			locks = append(locks, addr)
		}
	}
	for n := 0; n < robustListLimit && next != 0 && next&^1 != head; n++ {
		var link [8]byte
		if s.readMem(hostTID, next&^1, link[:]) != nil {
			break
		}
		check(next)
		next = uintptr(binary.LittleEndian.Uint64(link[:]))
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
func (s *supervisor) releaseRobustOnExit(hostTID int, proc *simulation.Process) {
	if int(proc.VirtualTID()) == hostTID {
		return // --pid=host: the words already name the host TID
	}
	for _, addr := range s.ownedRobustLocks(hostTID, proc.VirtualTID()) {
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
	for _, addr := range s.ownedRobustLocks(ctx.HostPID, ctx.Process.VirtualTID()) {
		if err := rewriteMem(ctx, addr, hostOwner(ctx.HostPID)); err != nil {
			slog.Debug("robust lock rewrite", "pid", ctx.HostPID, "err", err)
		}
	}
}
