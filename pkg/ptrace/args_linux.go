//go:build linux

// Temporary rewrites of guest syscall arguments: the supervisor translates a value for the kernel at the entry stop and puts the guest's own back at the exit stop, so the guest never observes it and an interrupted syscall restarts from what the guest wrote.

package ptrace

import (
	"errors"
	"log/slog"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// argReg returns the register holding syscall argument i (0-5).
func argReg(regs *ptraceRegs, i int) *uint64 {
	return regs.arg(i)
}

// setArg replaces syscall argument i for the duration of the syscall.
func setArg(thread *simulation.TracedThread, regs *ptraceRegs, i int, v uint64) {
	reg := argReg(regs, i)
	thread.SavedArgs = append(thread.SavedArgs, simulation.SavedArg{Index: i, Value: *reg})
	*reg = v
}

// setNumber has the kernel run the call of the native ABI that nr names (in the number of the task's own ABI) in place of the guest's, which setArg may then give other arguments.
func setNumber(thread *simulation.TracedThread, regs *ptraceRegs, nr uint64) {
	if thread.SavedNr == 0 { // the first: a call that is rewritten again must come back as the guest's
		thread.SavedNr = regs.nr()
	}
	regs.setNr(regs.numberOf(nr))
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
func (s *supervisor) restoreRewrites(hostPID int, thread *simulation.TracedThread, regs *ptraceRegs) bool {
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
		if saved := thread.SavedArgs[i]; regs.argSurvivesExit(saved.Index) {
			*argReg(regs, saved.Index) = saved.Value
		} else if restartsCall(regs.result()) {
			thread.RestartArg, thread.HasRestartArg = saved, true // the oldest, which comes last, is the guest's
		}
	}
	thread.SavedArgs = nil
	if thread.HasSavedNumberReg {
		regs.restoreNumberRegister(thread.SavedNumberReg)
		thread.HasSavedNumberReg = false
		changed = true
	}
	if thread.SavedNr != 0 {
		regs.setNr(thread.SavedNr)
		thread.SavedNr = 0
		changed = true
	}
	return changed
}

// clearPending drops all state tied to the syscall in flight, for when its exit stop will never be processed normally.  Exec survives: PTRACE_EVENT_EXEC consumes it after the old image is gone.
func clearPending(thread *simulation.TracedThread) {
	thread.HasPendingRaxRewrite = false
	thread.PendingWrites = nil
	thread.ClearPendingOpenState()
	thread.MemSyncHold = nil
	thread.HasSavedNumberReg = false
	releaseScratch(thread)
	thread.PendingDupIsNew = false
	thread.PendingWait = nil
	thread.PendingRecv = nil
	thread.PendingSiginfo = 0
	thread.PendingPID = nil
	thread.PendingUnshare = 0
	thread.CloneNewUTS = false
	thread.SavedArgs = nil
	thread.HasRestartArg = false
	thread.SavedMem = nil
	thread.SavedNr = 0
	thread.PendingSentOne = 0
	thread.OnExit = nil
	thread.ProgramFD = nil // the exec closed it, or the task is gone
}

// restartsCall reports whether a result is one the kernel never shows a guest, that it answers an interrupted call with when the call is to run again.
func restartsCall(result uint64) bool {
	switch int64(result) {
	case -512, -513, -514: // ERESTARTSYS, ERESTARTNOINTR, ERESTARTNOHAND (not ERESTART_RESTARTBLOCK, which runs restart_syscall, with no arguments, instead)
		return true
	}
	return false
}

// restoreRestartArg puts the guest's own argument back in the registers of a call that is to run again, when the signal that interrupted it stops the task (handleSyscallEntry does it where no signal stop comes): the kernel has by now loaded the call's first argument from a copy of its own, which holds what the supervisor rewrote it to.
func (s *supervisor) restoreRestartArg(hostPID int, thread *simulation.TracedThread) {
	if !thread.HasRestartArg {
		return
	}
	saved := thread.RestartArg
	thread.HasRestartArg = false
	regs, err := s.ptraceGetRegs(hostPID)
	if err != nil { // coverage exception: a task that is stopped gives its registers, and one that is gone is the other case
		return // gone
	}
	regs.abi = abi(thread.ABI)
	*argReg(regs, saved.Index) = saved.Value
	if err := s.ptraceSetRegs(hostPID, regs); err != nil && !errors.Is(err, syscall.ESRCH) { // coverage exception: a task that is stopped takes its registers back, and one that is gone is the other case
		slog.Error("PTRACE_SETREGS restoring an argument for a restarted call", "pid", hostPID, "err", err)
	}
}
