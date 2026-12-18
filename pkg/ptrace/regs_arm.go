//go:build linux && arm

// A task's registers, as ptrace presents them on an arm build.  Its tasks are all arm32, so that is the build's own ABI, served as the 32-bit ABI of the arm64 build is, by the rows of abi_linux.go.  See regs_amd64.go for what the rest of the supervisor asks of this file.
//
// The registers are 32-bit words, and the rest of the supervisor holds them as 64-bit ones through pointers (`*regs.arg(i)`), so they are widened as they are read and narrowed as they are written.  The number of the syscall in flight is r7, which the kernel has already read when the task stops: changing what it runs takes PTRACE_SET_SYSCALL.

package ptrace

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// the places of the registers in syscall.PtraceRegs: r0 to r15, cpsr, and the original r0
const (
	regSP      = 13
	regPC      = 15
	regCPSR    = 16
	regSyscall = 7 // r7: the number, in the EABI
	regCount   = 18
	psrThumb   = 1 << 5 // PSR_AA32_T_BIT: the task is running Thumb code

	ptraceSetSyscall = 23 // PTRACE_SET_SYSCALL
)

// ptraceRegs is a task's registers.  abi is always the arm32 one, the build's own.
type ptraceRegs struct {
	raw   syscall.PtraceRegs // as the kernel gives them
	w     [regCount]uint64   // the same, widened
	sysno int32              // the syscall in flight
	nrSet bool               // setNr changed it, so it has to be set by PTRACE_SET_SYSCALL
	abi   abi
}

func (r *ptraceRegs) widen() {
	for i, v := range r.raw.Uregs {
		r.w[i] = uint64(v)
	}
	r.sysno = int32(r.raw.Uregs[regSyscall])
	r.abi = abiNarrow
}

func (r *ptraceRegs) narrow() {
	for i, v := range r.w {
		r.raw.Uregs[i] = uint32(v)
	}
}

// syscallLen is the length of the instruction that enters the kernel, which a task stopped after it is rewound by to run the call again: 4 bytes, but 2 for the `svc` of Thumb code.
func (r *ptraceRegs) syscallLen() uint64 {
	if r.w[regCPSR]&psrThumb != 0 {
		return 2
	}
	return 4
}

func (r *ptraceRegs) nr() uint64 { return uint64(int64(r.sysno)) }

func (r *ptraceRegs) setNr(v uint64) {
	r.sysno = int32(v)
	r.nrSet = true
}

// result is r0: at an entry stop it is still the first argument, and the result only at an exit stop.  The arm32 ABI returns a 32-bit value (see narrowResult).
func (r *ptraceRegs) result() uint64 { return narrowResult(r.w[0]) }

func (r *ptraceRegs) setResult(v uint64) { r.w[0] = v }

func (r *ptraceRegs) pc() uint64 { return r.w[regPC] }

func (r *ptraceRegs) setPC(v uint64) { r.w[regPC] = v }

func (r *ptraceRegs) sp() uint64 { return r.w[regSP] }

// arg returns the register holding syscall argument i (0-5): r0 to r5.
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

// ptraceSetRegs writes a stopped task's registers, and the number of its syscall if that was changed.
func (s *supervisor) ptraceSetRegs(pid int, regs *ptraceRegs) error {
	regs.narrow()
	req := ptraceReq{
		op: unix.PTRACE_SETREGS, pid: pid, dataPtr: unsafe.Pointer(&regs.raw),
		resultCh: make(chan error, 1),
	}
	if regs.nrSet {
		req.then = &ptraceReq{op: ptraceSetSyscall, pid: pid, dataVal: uintptr(regs.sysno)}
	}
	err := s.sendPtraceReq(req)
	if err == nil {
		regs.nrSet = false
	}
	return err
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

// setSyscall has the kernel run the call that call names when the task resumes from a syscall-entry stop: only the number the kernel dispatches on changes, and r0 stays the first argument.
func (r *ptraceRegs) setSyscall(call uint64) { r.setNr(r.numberOf(call)) }

// setInjected is setSyscall for a call the supervisor runs by rewinding the task onto its syscall instruction.  That instruction takes the number from r7, whatever the tracer set the kernel's own copy to at an earlier stop, so r7 is set too; it is not for a call redirected at an entry stop, where the guest's r7 is still in use after the call and must stay so (a C library may reuse it).
func (r *ptraceRegs) setInjected(call uint64) {
	r.setSyscall(call)
	r.w[regSyscall] = r.numberOf(call)
}

// rearm makes the registers what a rewound task needs to run its syscall again: nothing, since the copy of the registers it was displaced with still holds the guest's own r7.
func (r *ptraceRegs) rearm() {}

// numberForReplay makes the register that the syscall instruction takes the number from hold the number the kernel is to run, for a call that was redirected at an entry stop (only the kernel's own copy of the number was changed, so that the guest's register stays as it is for after) and is now to be run by rewinding the task onto its instruction, which reads the register afresh.  It gives what the register held, for restoreNumberRegister to put back at the exit stop, and false where there is nothing to do because the rewind takes the number from the kernel's copy.
func (r *ptraceRegs) numberForReplay() (uint64, bool) {
	saved := r.w[regSyscall]
	r.w[regSyscall] = uint64(uint32(r.sysno))
	return saved, true
}

// restoreNumberRegister puts back what numberForReplay saved.
func (r *ptraceRegs) restoreNumberRegister(v uint64) { r.w[regSyscall] = v }

// argSurvivesExit reports whether argument i still holds the guest's own value at an exit stop, and so can be put back there: not the first, whose register holds the result.
func (r *ptraceRegs) argSurvivesExit(i int) bool { return i != 0 }

// cloneChildTIDArg is which argument of clone(2) is the child's thread ID word: arm32 takes the TLS before it.
func (r *ptraceRegs) cloneChildTIDArg() int { return 4 }

// imageABI is the ABI of the program the task is running: every program of this build is arm32.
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
