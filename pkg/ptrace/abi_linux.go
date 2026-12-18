//go:build linux

// Which syscall the kernel is about to run.  The supervisor must read the registers exactly as the kernel does, or it takes one call for another and lets the kernel act on the host: the ABI a syscall entered by is what the kernel reports for that entry (a 64-bit process can enter by `int $0x80`), the number is the low 32 bits of the register, and an ABI the supervisor has no table for (x32) fails with ENOSYS.

package ptrace

//go:generate go run gen_sysnames.go

import (
	"errors"
	"log/slog"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// abi is the ABI a syscall entered the kernel by.
type abi uint8

const (
	abiNative abi = iota // the build's own 64-bit ABI
	abiNarrow            // the 32-bit ABI of this architecture, which the host may or may not run: i386 on x86-64
)

// String names the ABI for the log, where a call's number is the native ABI's for it, whichever the task entered by.
func (a abi) String() string {
	if a == abiNarrow {
		return "32-bit"
	}
	return "native"
}

// syscallInfo is the leading part of the kernel's struct ptrace_syscall_info.
type syscallInfo struct {
	op   uint8
	_    [3]uint8
	arch uint32 // AUDIT_ARCH_* of the entry point in use
}

// syscallNumber returns the number the kernel dispatches on for the register value origRax.
func syscallNumber(origRax uint64) uintptr { return uintptr(uint32(origRax)) }

// entryABI sets the ABI of the syscall that entered the kernel through arch in regs, reporting whether the supervisor has a table for it.
func entryABI(regs *ptraceRegs, arch uint32) bool {
	a, ok := abiOf(arch, syscallNumber(regs.nr()))
	if ok {
		regs.abi = a
	}
	return ok
}

// refuseForeignABI fails the syscall at this entry stop, which came through an ABI the supervisor has no table for.
func (s *supervisor) refuseForeignABI(hostPID int, proc *simulation.Process, thread *simulation.TracedThread, regs *ptraceRegs, arch uint32) {
	slog.Debug("refused a syscall from an unsupported ABI", "pid", proc.VirtualPID(), "arch", arch, "nr", syscallNumber(regs.nr()))
	s.refuseEntry(hostPID, thread, regs)
}

// refuseEntry fails the syscall at this entry stop with ENOSYS, and resumes the task.  No table has a call -1, so nothing runs: a replacement number would mean something else in another table.
func (s *supervisor) refuseEntry(hostPID int, thread *simulation.TracedThread, regs *ptraceRegs) {
	regs.setNr(^uint64(0))
	if err := s.ptraceSetRegs(hostPID, regs); err != nil && !errors.Is(err, syscall.ESRCH) {
		slog.Error("PTRACE_SETREGS refusing a syscall", "pid", hostPID, "err", err)
	}
	thread.HasPendingRaxRewrite = true
	thread.PendingRax = negErrno(syscall.ENOSYS)
	thread.AwaitingPassthroughExit = true
	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
}
