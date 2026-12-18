//go:build linux && amd64

// A task's registers, as ptrace presents them on x86-64.  This file and its siblings for other architectures are the only ones that name a register: the rest of the supervisor asks for the syscall number, an argument, the result, or the program counter, so that another architecture changes where they live and nothing else.

package ptrace

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ptraceRegs is a task's registers.  abi is the ABI of the syscall they are of, which only the kernel can say (a 64-bit task can enter by `int $0x80`): the code that reads them from a stop sets it, and it decides which register is which argument.
type ptraceRegs struct {
	u   syscall.PtraceRegs
	abi abi
}

// syscallLen is the length of the instruction that enters the kernel (`syscall`, `int $0x80`, and the 32-bit `sysenter` the vDSO's restart is made for), which a task stopped after it is rewound by to run the call again.
func (r *ptraceRegs) syscallLen() uint64 { return 2 }

// nr is the number of the syscall in flight, as the kernel will dispatch on it once syscallNumber has read it.
func (r *ptraceRegs) nr() uint64 { return r.u.Orig_rax }

func (r *ptraceRegs) setNr(v uint64) { r.u.Orig_rax = v }

// result is the register that holds a syscall's return value: at an entry stop the kernel has put -ENOSYS there.  The i386 ABI returns a 32-bit value (see narrowResult).
func (r *ptraceRegs) result() uint64 {
	if r.abi == abiNarrow {
		return narrowResult(r.u.Rax)
	}
	return r.u.Rax
}

func (r *ptraceRegs) setResult(v uint64) { r.u.Rax = v }

func (r *ptraceRegs) pc() uint64 { return r.u.Rip }

func (r *ptraceRegs) setPC(v uint64) { r.u.Rip = v }

func (r *ptraceRegs) sp() uint64 { return r.u.Rsp }

// arg returns the register holding syscall argument i (0-5): the i386 ABI has its own, and a task that entered by it has the 32-bit values in the low halves of the 64-bit registers.
func (r *ptraceRegs) arg(i int) *uint64 {
	if r.abi == abiNarrow {
		return [...]*uint64{&r.u.Rbx, &r.u.Rcx, &r.u.Rdx, &r.u.Rsi, &r.u.Rdi, &r.u.Rbp}[i]
	}
	return [...]*uint64{&r.u.Rdi, &r.u.Rsi, &r.u.Rdx, &r.u.R10, &r.u.R8, &r.u.R9}[i]
}

// ptraceGetRegs reads a stopped task's registers.
func (s *supervisor) ptraceGetRegs(pid int) (*ptraceRegs, error) {
	regs := new(ptraceRegs)
	err := s.sendPtraceReq(ptraceReq{
		op: unix.PTRACE_GETREGS, pid: pid, dataPtr: unsafe.Pointer(&regs.u),
		resultCh: make(chan error, 1),
	})
	return regs, err
}

func (s *supervisor) ptraceSetRegs(pid int, regs *ptraceRegs) error {
	return s.sendPtraceReq(ptraceReq{
		op: unix.PTRACE_SETREGS, pid: pid, dataPtr: unsafe.Pointer(&regs.u),
		resultCh: make(chan error, 1),
	})
}

// ptraceEntry returns the registers of a task at a syscall stop, and what the kernel says of the stop: whether it is an entry or an exit, and which ABI the syscall came through.
func (s *supervisor) ptraceEntry(pid int) (*ptraceRegs, syscallInfo, error) {
	regs, info := new(ptraceRegs), new(syscallInfo)
	err := s.sendPtraceReq(ptraceReq{
		op: unix.PTRACE_GETREGS, pid: pid, dataPtr: unsafe.Pointer(&regs.u),
		then:     &ptraceReq{op: unix.PTRACE_GET_SYSCALL_INFO, pid: pid, addr: unsafe.Sizeof(*info), dataPtr: unsafe.Pointer(info)},
		resultCh: make(chan error, 1),
	})
	return regs, *info, err
}

// setSyscall has the kernel run the call of the native ABI that call names (in the task's own ABI's number for it) when the task resumes from a syscall-entry stop.  The kernel dispatches on the original value of the number register, and the result register is primed with it too, as the kernel itself does for a syscall that has just been entered.
func (r *ptraceRegs) setSyscall(call uint64) {
	nr := r.numberOf(call)
	r.u.Orig_rax = nr
	r.u.Rax = nr
}

// setInjected is setSyscall for a call the supervisor runs by rewinding the task onto its syscall instruction, which reads the number afresh: on x86-64 that is the register setSyscall already primed.
func (r *ptraceRegs) setInjected(call uint64) { r.setSyscall(call) }

// rearm makes the registers what a rewound task needs to run the syscall that nr names again: the instruction that enters the kernel reads its number from the result register.
func (r *ptraceRegs) rearm() { r.u.Rax = r.u.Orig_rax }

// numberForReplay makes the register that the syscall instruction takes the number from hold the number the kernel is to run, for a call that was redirected at an entry stop (only the kernel's own copy of the number was changed, so that the guest's register stays as it is for after) and is now to be run by rewinding the task onto its instruction, which reads the register afresh.  It gives what the register held, for restoreNumberRegister to put back at the exit stop, and false where there is nothing to do because the rewind takes the number from the kernel's copy.
func (r *ptraceRegs) numberForReplay() (uint64, bool) { return 0, false }

// restoreNumberRegister puts back what numberForReplay saved.
func (r *ptraceRegs) restoreNumberRegister(uint64) {}

// argSurvivesExit reports whether argument i still holds the guest's own value at an exit stop, and so can be put back there.  Every argument register does on x86-64.
func (r *ptraceRegs) argSurvivesExit(i int) bool { return true }

// cloneChildTIDArg is which argument of clone(2) is the child's thread ID word, an ABI's order of the last two arguments being its own: x86-64 takes the child's thread ID before the TLS, and i386 the TLS before it.
func (r *ptraceRegs) cloneChildTIDArg() int {
	if r.abi == abiNarrow {
		return 4
	}
	return 3
}

// user32CS is the code segment of a task running in 32-bit mode, which the kernel loads for it when it starts a 32-bit image.
const user32CS = 0x23

// imageABI is the ABI of the program the task is running, for a stop that is not a syscall's (a 64-bit task that has entered by `int $0x80` is not a 32-bit program).
func (r *ptraceRegs) imageABI() abi {
	if r.u.Cs == user32CS {
		return abiNarrow
	}
	return abiNative
}

// call is the call of the native ABI that the syscall in flight is, which is how the supervisor's handlers name every call; ok is false for a number of the task's ABI that no row of its table gives a call.
func (r *ptraceRegs) call() (call uintptr, ok bool) {
	nr := syscallNumber(r.u.Orig_rax)
	if r.abi == abiNarrow {
		return narrowCall(nr)
	}
	return nr, true
}

// numberOf is the number the task's ABI gives the call of the native ABI that call names, or the number no ABI has when there is none, which the kernel answers ENOSYS.
func (r *ptraceRegs) numberOf(call uint64) uint64 {
	if r.abi == abiNarrow {
		if nr, ok := narrowNumber(uintptr(call)); ok {
			return uint64(nr)
		}
		return ^uint64(0)
	}
	return call
}
