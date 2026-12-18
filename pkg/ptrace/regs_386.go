//go:build linux && 386

// A task's registers, as ptrace presents them on a 386 build.  Its tasks are all i386, so the i386 ABI is the build's own, and it is served as the 32-bit ABI of the 64-bit builds is: by the rows of abi_linux.go.  See regs_amd64.go for what the rest of the supervisor asks of this file.
//
// The registers are 32-bit words, and the rest of the supervisor holds them as 64-bit ones through pointers (`*regs.arg(i)`), so they are widened as they are read and narrowed as they are written.

package ptrace

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// the places of the registers among the ones of syscall.PtraceRegs, in its order
const (
	regEBX = iota
	regECX
	regEDX
	regESI
	regEDI
	regEBP
	regEAX
	_ // ds, es, fs, gs
	_
	_
	_
	regOrigEAX
	regEIP
	_ // cs
	_ // eflags
	regESP
	regCount = 17
)

// ptraceRegs is a task's registers.  abi is always the i386 one, the build's own.
type ptraceRegs struct {
	raw syscall.PtraceRegs // as the kernel gives them
	w   [regCount]uint64   // the same, widened, by position
	abi abi
}

// widen takes the registers the kernel gave.
func (r *ptraceRegs) widen() {
	words := (*[regCount]int32)(unsafe.Pointer(&r.raw))
	for i, v := range words {
		r.w[i] = uint64(uint32(v))
	}
	r.abi = abiNarrow
}

// narrow puts the registers into what the kernel is given.
func (r *ptraceRegs) narrow() {
	words := (*[regCount]int32)(unsafe.Pointer(&r.raw))
	for i, v := range r.w {
		words[i] = int32(uint32(v))
	}
}

// syscallLen is the length of the instruction that enters the kernel (`int $0x80`, and the `sysenter` the vDSO's restart is made for), which a task stopped after it is rewound by to run the call again.
func (r *ptraceRegs) syscallLen() uint64 { return 2 }

func (r *ptraceRegs) nr() uint64 { return r.w[regOrigEAX] }

func (r *ptraceRegs) setNr(v uint64) { r.w[regOrigEAX] = v }

// result is eax: at an entry stop the kernel has put -ENOSYS there.  The i386 ABI returns a 32-bit value (see narrowResult).
func (r *ptraceRegs) result() uint64 { return narrowResult(r.w[regEAX]) }

func (r *ptraceRegs) setResult(v uint64) { r.w[regEAX] = v }

func (r *ptraceRegs) pc() uint64 { return r.w[regEIP] }

func (r *ptraceRegs) setPC(v uint64) { r.w[regEIP] = v }

func (r *ptraceRegs) sp() uint64 { return r.w[regESP] }

// arg returns the register holding syscall argument i (0-5): ebx, ecx, edx, esi, edi, and ebp.
func (r *ptraceRegs) arg(i int) *uint64 { return &r.w[i] }

// ptraceGetRegs reads a stopped task's registers.
func (s *supervisor) ptraceGetRegs(pid int) (*ptraceRegs, error) {
	regs := new(ptraceRegs)
	err := s.sendPtraceReq(ptraceReq{
		op: unix.PTRACE_GETREGS, pid: pid, dataPtr: unsafe.Pointer(&regs.raw),
		resultCh: make(chan error, 1),
	})
	if err == nil {
		regs.widen()
	}
	return regs, err
}

func (s *supervisor) ptraceSetRegs(pid int, regs *ptraceRegs) error {
	regs.narrow()
	return s.sendPtraceReq(ptraceReq{
		op: unix.PTRACE_SETREGS, pid: pid, dataPtr: unsafe.Pointer(&regs.raw),
		resultCh: make(chan error, 1),
	})
}

// ptraceEntry returns the registers of a task at a syscall stop, and what the kernel says of the stop: whether it is an entry or an exit, and which ABI the syscall came through.
func (s *supervisor) ptraceEntry(pid int) (*ptraceRegs, syscallInfo, error) {
	regs, info := new(ptraceRegs), new(syscallInfo)
	err := s.sendPtraceReq(ptraceReq{
		op: unix.PTRACE_GETREGS, pid: pid, dataPtr: unsafe.Pointer(&regs.raw),
		then:     &ptraceReq{op: unix.PTRACE_GET_SYSCALL_INFO, pid: pid, addr: unsafe.Sizeof(*info), dataPtr: unsafe.Pointer(info)},
		resultCh: make(chan error, 1),
	})
	if err == nil {
		regs.widen()
	}
	return regs, *info, err
}

// setSyscall has the kernel run the call of the build's own ABI that call names when the task resumes from a syscall-entry stop.  The kernel dispatches on the original value of the number register, and the result register is primed with it too, as the kernel itself does for a syscall that has just been entered.
func (r *ptraceRegs) setSyscall(call uint64) {
	nr := r.numberOf(call)
	r.w[regOrigEAX] = nr
	r.w[regEAX] = nr
}

// setInjected is setSyscall for a call the supervisor runs by rewinding the task onto its syscall instruction, which reads the number afresh: that is the register setSyscall already primed.
func (r *ptraceRegs) setInjected(call uint64) { r.setSyscall(call) }

// rearm makes the registers what a rewound task needs to run the syscall that nr names again: the instruction that enters the kernel reads its number from eax.
func (r *ptraceRegs) rearm() { r.w[regEAX] = r.w[regOrigEAX] }

// numberForReplay makes the register that the syscall instruction takes the number from hold the number the kernel is to run, for a call that was redirected at an entry stop (only the kernel's own copy of the number was changed, so that the guest's register stays as it is for after) and is now to be run by rewinding the task onto its instruction, which reads the register afresh.  It gives what the register held, for restoreNumberRegister to put back at the exit stop, and false where there is nothing to do because the rewind takes the number from the kernel's copy.
func (r *ptraceRegs) numberForReplay() (uint64, bool) { return 0, false }

// restoreNumberRegister puts back what numberForReplay saved.
func (r *ptraceRegs) restoreNumberRegister(uint64) {}

// argSurvivesExit reports whether argument i still holds the guest's own value at an exit stop, and so can be put back there.  Every argument register does.
func (r *ptraceRegs) argSurvivesExit(i int) bool { return true }

// cloneChildTIDArg is which argument of clone(2) is the child's thread ID word: i386 takes the TLS before it.
func (r *ptraceRegs) cloneChildTIDArg() int { return 4 }

// imageABI is the ABI of the program the task is running: every program of this build is i386.
func (r *ptraceRegs) imageABI() abi { return abiNarrow }

// call is the call that the syscall in flight is, which is how the supervisor's handlers name every call; ok is false for a number that no row of the table gives a call.
func (r *ptraceRegs) call() (call uintptr, ok bool) { return narrowCall(syscallNumber(r.nr())) }

// numberOf is the number the ABI gives the call that call names, or the number no ABI has when there is none, which the kernel answers ENOSYS.
func (r *ptraceRegs) numberOf(call uint64) uint64 {
	if nr, ok := narrowNumber(uintptr(call)); ok {
		return uint64(nr)
	}
	return ^uint64(0)
}
