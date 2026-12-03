//go:build linux

// Which syscall the kernel is about to run.  The supervisor must read the registers exactly as the kernel does, or it takes one call for another and lets the kernel act on the host: the number is the low 32 bits of the register, and only the native 64-bit ABI is supervised.  The 32-bit entry points, which any process can use (int $0x80), and the x32 variants number their calls differently, so they all fail with ENOSYS.

package ptrace

import (
	"errors"
	"log/slog"
	"syscall"
	"unsafe"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// x32SyscallBit marks a syscall number as belonging to the x32 ABI.
const x32SyscallBit = 0x40000000

// syscallInfo is the leading part of the kernel's struct ptrace_syscall_info.
type syscallInfo struct {
	op   uint8
	_    [3]uint8
	arch uint32 // AUDIT_ARCH_* of the entry point in use
}

// syscallNumber returns the number the kernel dispatches on for the register value origRax.
func syscallNumber(origRax uint64) uintptr { return uintptr(uint32(origRax)) }

// isSupervisedABI reports whether a syscall entered through arch with number nr is one of the native table's.
func isSupervisedABI(arch uint32, nr uintptr) bool {
	return arch == unix.AUDIT_ARCH_X86_64 && nr&x32SyscallBit == 0
}

// ptraceEntry returns the registers of a task at a syscall-entry stop, and which ABI the syscall came through.
func (s *supervisor) ptraceEntry(pid int) (*syscall.PtraceRegs, syscallInfo, error) {
	regs, info := new(syscall.PtraceRegs), new(syscallInfo)
	err := s.sendPtraceReq(ptraceReq{
		op: unix.PTRACE_GETREGS, pid: pid, dataPtr: unsafe.Pointer(regs),
		then:     &ptraceReq{op: unix.PTRACE_GET_SYSCALL_INFO, pid: pid, addr: unsafe.Sizeof(*info), dataPtr: unsafe.Pointer(info)},
		resultCh: make(chan error, 1),
	})
	return regs, *info, err
}

// refuseForeignABI fails the syscall at this entry stop if it did not come through the supervised ABI, reporting whether it did so.
func (s *supervisor) refuseForeignABI(hostPID int, proc *simulation.Process, thread *simulation.TracedThread, regs *syscall.PtraceRegs, arch uint32) bool {
	if isSupervisedABI(arch, syscallNumber(regs.Orig_rax)) {
		return false
	}
	slog.Debug("refused a syscall from an unsupported ABI", "pid", proc.VirtualPID(), "arch", arch, "nr", syscallNumber(regs.Orig_rax))
	// no table has a call -1, so nothing runs: a replacement number would mean something else in another table
	regs.Orig_rax = ^uint64(0)
	if err := s.ptraceSetRegs(hostPID, regs); err != nil && !errors.Is(err, syscall.ESRCH) {
		slog.Error("PTRACE_SETREGS refusing a syscall", "pid", hostPID, "err", err)
	}
	thread.HasPendingRaxRewrite = true
	thread.PendingRax = negErrno(syscall.ENOSYS)
	thread.AwaitingPassthroughExit = true
	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
	return true
}
