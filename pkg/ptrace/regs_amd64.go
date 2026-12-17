//go:build linux && amd64

// A task's registers, as ptrace presents them on x86-64.  This file and its siblings for other architectures are the only ones that name a register: the rest of the supervisor asks for the syscall number, an argument, the result, or the program counter, so that another architecture changes where they live and nothing else.

package ptrace

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ptraceRegs is a task's registers.
type ptraceRegs struct{ u syscall.PtraceRegs }

// syscallInstructionLen is the length of the instruction that enters the kernel, which a task stopped after it is rewound by to run the call again.
const syscallInstructionLen = 2

// nr is the number of the syscall in flight, as the kernel will dispatch on it once syscallNumber has read it.
func (r *ptraceRegs) nr() uint64 { return r.u.Orig_rax }

func (r *ptraceRegs) setNr(v uint64) { r.u.Orig_rax = v }

// result is the register that holds a syscall's return value: at an entry stop the kernel has put -ENOSYS there.
func (r *ptraceRegs) result() uint64 { return r.u.Rax }

func (r *ptraceRegs) setResult(v uint64) { r.u.Rax = v }

func (r *ptraceRegs) pc() uint64 { return r.u.Rip }

func (r *ptraceRegs) setPC(v uint64) { r.u.Rip = v }

func (r *ptraceRegs) sp() uint64 { return r.u.Rsp }

// arg returns the register holding syscall argument i (0-5).
func (r *ptraceRegs) arg(i int) *uint64 {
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

// setSyscall has the kernel run syscall nr when the task resumes from a syscall-entry stop.  The kernel dispatches on the original value of the number register, and the result register is primed with it too, as the kernel itself does for a syscall that has just been entered.
func (r *ptraceRegs) setSyscall(nr uint64) {
	r.u.Orig_rax = nr
	r.u.Rax = nr
}

// setInjected is setSyscall for a call the supervisor runs by rewinding the task onto its syscall instruction, which reads the number afresh: on x86-64 that is the register setSyscall already primed.
func (r *ptraceRegs) setInjected(nr uint64) { r.setSyscall(nr) }

// rearm makes the registers what a rewound task needs to run the syscall that nr names again: the instruction that enters the kernel reads its number from the result register.
func (r *ptraceRegs) rearm() { r.u.Rax = r.u.Orig_rax }

// argSurvivesExit reports whether argument i still holds the guest's own value at an exit stop, and so can be put back there.  Every argument register does on x86-64.
func (r *ptraceRegs) argSurvivesExit(i int) bool { return true }

// cloneChildTIDArg is which argument of clone(2) is the child's thread ID word, an architecture's order of the last two arguments being its own: x86-64 takes the child's thread ID before the TLS.
const cloneChildTIDArg = 3
