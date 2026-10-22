//go:build linux

// Temporary rewrites of guest syscall arguments: the supervisor translates a value for the kernel at the entry stop and puts the guest's own back at the exit stop, so the guest never observes it and an interrupted syscall restarts from what the guest wrote.

package ptrace

import (
	"log/slog"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// argReg returns the register holding syscall argument i (0-5) in the amd64 ABI.
func argReg(regs *syscall.PtraceRegs, i int) *uint64 {
	return [...]*uint64{&regs.Rdi, &regs.Rsi, &regs.Rdx, &regs.R10, &regs.R8, &regs.R9}[i]
}

// setArg replaces syscall argument i for the duration of the syscall.
func setArg(thread *simulation.TracedThread, regs *syscall.PtraceRegs, i int, v uint64) {
	reg := argReg(regs, i)
	thread.SavedArgs = append(thread.SavedArgs, simulation.SavedArg{Index: i, Value: *reg})
	*reg = v
}

// setNumber has the kernel run syscall nr in place of the guest's, which setArg may then give other arguments.
func setNumber(thread *simulation.TracedThread, regs *syscall.PtraceRegs, nr uint64) {
	thread.SavedNr = regs.Orig_rax
	regs.Orig_rax = nr
}

// rewriteMem replaces len(data) bytes of guest memory at addr for the duration of the syscall.
func rewriteMem(ctx *simulation.SyscallCtx, addr uintptr, data []byte) error {
	orig := make([]byte, len(data))
	if err := ctx.ReadMem(addr, orig); err != nil {
		return err
	}
	if err := ctx.WriteMem(addr, data); err != nil {
		return err
	}
	ctx.Thread.SavedMem = append(ctx.Thread.SavedMem, simulation.SavedMem{Addr: addr, Data: orig})
	return nil
}

// restoreRewrites undoes every temporary rewrite, reporting whether regs changed.
func (s *supervisor) restoreRewrites(hostPID int, thread *simulation.TracedThread, regs *syscall.PtraceRegs) bool {
	for _, m := range thread.SavedMem {
		if err := s.writeMem(hostPID, m.Addr, m.Data); err != nil {
			slog.Debug("restore guest memory", "pid", hostPID, "err", err)
		}
	}
	thread.SavedMem = nil
	releaseScratch(thread) // the kernel has read what it was going to
	changed := len(thread.SavedArgs) > 0
	// newest first, so that an argument rewritten twice ends up as the guest had it
	for i := len(thread.SavedArgs) - 1; i >= 0; i-- {
		*argReg(regs, thread.SavedArgs[i].Index) = thread.SavedArgs[i].Value
	}
	thread.SavedArgs = nil
	if thread.SavedNr != 0 {
		regs.Orig_rax, thread.SavedNr = thread.SavedNr, 0
		changed = true
	}
	return changed
}

// clearPending drops all state tied to the syscall in flight, for when its exit stop will never be processed normally.  Exec survives: PTRACE_EVENT_EXEC consumes it after the old image is gone.
func clearPending(thread *simulation.TracedThread) {
	thread.HasPendingRaxRewrite = false
	thread.PendingWrites = nil
	thread.ClearPendingOpenState()
	releaseScratch(thread)
	thread.PendingDupIsNew = false
	thread.PendingWait = nil
	thread.PendingRecv = nil
	thread.PendingSiginfo = 0
	thread.PendingPID = nil
	thread.PendingUnshare = 0
	thread.SavedArgs = nil
	thread.SavedMem = nil
	thread.SavedNr = 0
	thread.PendingSentOne = 0
}
