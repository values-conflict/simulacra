//go:build linux && arm64

// A task's registers, as ptrace presents them on arm64.  See regs_amd64.go for what the rest of the supervisor asks of this file.
//
// What differs from x86-64, and why the methods are what they are:
//   - there is no PTRACE_GETREGS: the registers are read and written as register sets, with a request each
//   - the syscall number is in x8 for the guest, but the kernel dispatches on a separate value that only the NT_ARM_SYSTEM_CALL register set reaches, so that is what nr and setNr read and write; x8 is not touched for a syscall that is redirected, since the guest's own copy of it is still in use after the call, but is for one that runs by rewinding the task onto its syscall instruction, which reads x8 afresh (see setInjected)
//   - x0 is both the first argument and the result: an exit stop shows the result, so the first argument cannot be put back there, and the kernel itself restores it from a copy of its own when it restarts a call
//   - an AArch32 task's registers come as another, smaller set (r0 to r15, cpsr, and the original r0, as 32-bit words: 72 bytes, where a 64-bit task's are 272), which is how the kernel says what the task is.  They are widened into the same fields, so that r0 to r5, the arguments, are Regs[0] to Regs[5] as x0 to x5 are, and narrowed again to be written; its syscall number is r7 where a 64-bit task's is x8, and the instruction that enters the kernel is 4 bytes long, or 2 in Thumb

package ptrace

import (
	"encoding/binary"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ntPrstatus      = 1     // NT_PRSTATUS: the general-purpose registers
	ntArmSystemCall = 0x404 // NT_ARM_SYSTEM_CALL: the number of the syscall in flight

	compatRegs     = 18             // r0 to r15, cpsr, and the original r0
	compatRegsSize = 4 * compatRegs // the size of an AArch32 task's register set
	regCPSR        = 16             // the index of cpsr among them
	psrThumb       = 1 << 5         // PSR_AA32_T_BIT: the task is running Thumb code
	regSP, regPC   = 13, 15         // r13 and r15
	regSyscall     = 7              // r7: the number, in the EABI
)

// ptraceRegs is a task's registers.  abi is the ABI of the syscall they are of, which the code that reads them from a stop sets; compat is what the kernel gave them as, and so what they are written back as.
type ptraceRegs struct {
	u      syscall.PtraceRegs // x0 to x30, sp, pc, pstate; an AArch32 task's r0 to r15, cpsr and original r0 are in Regs[0:18]
	sysno  int32              // the syscall in flight, -1 for none
	nrSet  bool               // setNr changed it, so it has to be written back
	abi    abi
	compat bool                 // an AArch32 task's
	read   unix.Iovec           // the buffer the kernel read them to, and then the length it gave
	write  unix.Iovec           // the buffer they are written from
	out    [compatRegsSize]byte // an AArch32 task's, narrowed
}

// syscallLen is the length of the instruction that enters the kernel, which a task stopped after it is rewound by to run the call again: 4 bytes, but 2 for the `svc` of Thumb code.
func (r *ptraceRegs) syscallLen() uint64 {
	if r.compat && r.u.Regs[regCPSR]&psrThumb != 0 {
		return 2
	}
	return 4
}

func (r *ptraceRegs) nr() uint64 { return uint64(int64(r.sysno)) }

func (r *ptraceRegs) setNr(v uint64) {
	r.sysno = int32(v)
	r.nrSet = true
}

// result is x0 (r0): at an entry stop it is still the first argument, and the result only at an exit stop.  An AArch32 task's is a 32-bit value (see narrowResult).
func (r *ptraceRegs) result() uint64 {
	if r.abi == abiNarrow {
		return narrowResult(r.u.Regs[0])
	}
	return r.u.Regs[0]
}

func (r *ptraceRegs) setResult(v uint64) { r.u.Regs[0] = v }

func (r *ptraceRegs) pc() uint64 {
	if r.compat {
		return r.u.Regs[regPC]
	}
	return r.u.Pc
}

func (r *ptraceRegs) setPC(v uint64) {
	if r.compat {
		r.u.Regs[regPC] = v
		return
	}
	r.u.Pc = v
}

func (r *ptraceRegs) sp() uint64 {
	if r.compat {
		return r.u.Regs[regSP]
	}
	return r.u.Sp
}

// arg returns the register holding syscall argument i (0-5): x0 to x5, or r0 to r5.
func (r *ptraceRegs) arg(i int) *uint64 { return &r.u.Regs[i] }

// setSyscall has the kernel run the call of the native ABI that call names (in the number of the task's own ABI) when the task resumes from a syscall-entry stop: only the number the kernel dispatches on changes, and x0 stays the first argument.
func (r *ptraceRegs) setSyscall(call uint64) { r.setNr(r.numberOf(call)) }

// call is the call of the native ABI that the syscall in flight is, which is how the supervisor's handlers name every call; ok is false for a number of the task's ABI that no row of its table gives a call.
func (r *ptraceRegs) call() (uintptr, bool) {
	nr := syscallNumber(r.nr())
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

// imageABI is the ABI of the program the task is running: the kernel gave an AArch32 task's registers as such.
func (r *ptraceRegs) imageABI() abi {
	if r.compat {
		return abiNarrow
	}
	return abiNative
}

// setInjected is setSyscall for a call the supervisor runs by rewinding the task onto its syscall instruction.  That instruction takes the number from x8 (r7 for an AArch32 task), whatever the tracer wrote to the kernel's own copy at an earlier stop, so the register is set too; it is not for a call redirected at an entry stop, where the guest's own is still in use after the call and must stay so (a C library may reuse it).
func (r *ptraceRegs) setInjected(call uint64) {
	r.setSyscall(call)
	if r.compat {
		r.u.Regs[regSyscall] = r.numberOf(call)
		return
	}
	r.u.Regs[8] = call
}

// rearm makes the registers what a rewound task needs to run its syscall again: nothing, since the copy of the registers it was displaced with still holds the guest's own x8 (or r7).
func (r *ptraceRegs) rearm() {}

// numberForReplay makes the register that the syscall instruction takes the number from hold the number the kernel is to run, for a call that was redirected at an entry stop (only the kernel's own copy of the number was changed, so that the guest's register stays as it is for after) and is now to be run by rewinding the task onto its instruction, which reads the register afresh.  It gives what the register held, for restoreNumberRegister to put back at the exit stop, and false where there is nothing to do because the rewind takes the number from the kernel's copy.
func (r *ptraceRegs) numberForReplay() (uint64, bool) {
	i := numberRegister(r.compat)
	saved := r.u.Regs[i]
	r.u.Regs[i] = uint64(uint32(r.sysno))
	return saved, true
}

// restoreNumberRegister puts back what numberForReplay saved.
func (r *ptraceRegs) restoreNumberRegister(v uint64) { r.u.Regs[numberRegister(r.compat)] = v }

// numberRegister is the index of the register the syscall number is in: x8, or r7 for an AArch32 task.
func numberRegister(compat bool) int {
	if compat {
		return regSyscall
	}
	return 8
}

// argSurvivesExit reports whether argument i still holds the guest's own value at an exit stop, and so can be put back there: not the first, whose register holds the result.
func (r *ptraceRegs) argSurvivesExit(i int) bool { return i != 0 }

// cloneChildTIDArg is which argument of clone(2) is the child's thread ID word: arm64 and arm32 take the TLS before it.
func (r *ptraceRegs) cloneChildTIDArg() int { return 4 }

// regsIovec is the buffer the kernel reads the register set into, whose length it sets to the size of what it gave.
func (r *ptraceRegs) regsIovec() *unix.Iovec {
	r.read = unix.Iovec{Base: (*byte)(unsafe.Pointer(&r.u)), Len: uint64(unsafe.Sizeof(r.u))}
	return &r.read
}

// finishRead makes sense of the set the kernel gave: an AArch32 task's is the size of its own, and is widened into the fields a 64-bit task's fill.
func (r *ptraceRegs) finishRead() {
	r.compat = r.read.Len == compatRegsSize
	if !r.compat {
		r.abi = abiNative
		return
	}
	r.abi = abiNarrow
	raw := (*[compatRegsSize]byte)(unsafe.Pointer(&r.u))
	var words [compatRegs]uint32
	for i := range words {
		words[i] = binary.LittleEndian.Uint32(raw[4*i:])
	}
	r.u = syscall.PtraceRegs{}
	for i, w := range words {
		r.u.Regs[i] = uint64(w)
	}
}

// regsToWrite is what the kernel is given to set the registers: the set as it came, or an AArch32 task's narrowed again.
func (r *ptraceRegs) regsToWrite() *unix.Iovec {
	if !r.compat {
		r.write = unix.Iovec{Base: (*byte)(unsafe.Pointer(&r.u)), Len: uint64(unsafe.Sizeof(r.u))}
		return &r.write
	}
	for i := range compatRegs {
		binary.LittleEndian.PutUint32(r.out[4*i:], uint32(r.u.Regs[i]))
	}
	r.write = unix.Iovec{Base: &r.out[0], Len: compatRegsSize}
	return &r.write
}

func (r *ptraceRegs) sysnoIovec() *unix.Iovec {
	return &unix.Iovec{Base: (*byte)(unsafe.Pointer(&r.sysno)), Len: uint64(unsafe.Sizeof(r.sysno))}
}

// getRequest reads the registers, then the number of the syscall in flight.
func (r *ptraceRegs) getRequest(pid int) *ptraceReq {
	return &ptraceReq{
		op: unix.PTRACE_GETREGSET, pid: pid, addr: ntPrstatus, dataPtr: unsafe.Pointer(r.regsIovec()),
		then: &ptraceReq{op: unix.PTRACE_GETREGSET, pid: pid, addr: ntArmSystemCall, dataPtr: unsafe.Pointer(r.sysnoIovec())},
	}
}

// ptraceGetRegs reads a stopped task's registers.
func (s *supervisor) ptraceGetRegs(pid int) (*ptraceRegs, error) {
	regs := new(ptraceRegs)
	req := regs.getRequest(pid)
	req.resultCh = make(chan error, 1)
	err := s.sendPtraceReq(*req)
	if err == nil {
		regs.finishRead()
	}
	return regs, err
}

// ptraceSetRegs writes a stopped task's registers, and the number of its syscall if that was changed.
func (s *supervisor) ptraceSetRegs(pid int, regs *ptraceRegs) error {
	req := ptraceReq{
		op: unix.PTRACE_SETREGSET, pid: pid, addr: ntPrstatus, dataPtr: unsafe.Pointer(regs.regsToWrite()),
		resultCh: make(chan error, 1),
	}
	if regs.nrSet {
		req.then = &ptraceReq{op: unix.PTRACE_SETREGSET, pid: pid, addr: ntArmSystemCall, dataPtr: unsafe.Pointer(regs.sysnoIovec())}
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
	req := regs.getRequest(pid)
	req.then.then = &ptraceReq{op: unix.PTRACE_GET_SYSCALL_INFO, pid: pid, addr: unsafe.Sizeof(*info), dataPtr: unsafe.Pointer(info)}
	req.resultCh = make(chan error, 1)
	err := s.sendPtraceReq(*req)
	if err == nil {
		regs.finishRead()
	}
	return regs, *info, err
}
