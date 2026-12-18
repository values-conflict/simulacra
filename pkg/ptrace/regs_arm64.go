//go:build linux && arm64

// A task's registers, as ptrace presents them on arm64.  See regs_amd64.go for what the rest of the supervisor asks of this file.
//
// What differs from x86-64, and why the methods are what they are:
//   - there is no PTRACE_GETREGS: the registers are read and written as register sets, with a request each
//   - the syscall number is in x8 for the guest, but the kernel dispatches on a separate value that only the NT_ARM_SYSTEM_CALL register set reaches, so that is what nr and setNr read and write; x8 is not touched for a syscall that is redirected, since the guest's own copy of it is still in use after the call, but is for one that runs by rewinding the task onto its syscall instruction, which reads x8 afresh (see setInjected)
//   - x0 is both the first argument and the result: an exit stop shows the result, so the first argument cannot be put back there, and the kernel itself restores it from a copy of its own when it restarts a call

package ptrace

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ntPrstatus      = 1     // NT_PRSTATUS: the general-purpose registers
	ntArmSystemCall = 0x404 // NT_ARM_SYSTEM_CALL: the number of the syscall in flight
)

// ptraceRegs is a task's registers.  abi is the ABI of the syscall they are of, which the code that reads them from a stop sets; on arm64 there is only the native one so far.
type ptraceRegs struct {
	u     syscall.PtraceRegs // x0 to x30, sp, pc, pstate
	sysno int32              // the syscall in flight, -1 for none
	nrSet bool               // setNr changed it, so it has to be written back
	abi   abi
}

// syscallInstructionLen is the length of the instruction that enters the kernel, which a task stopped after it is rewound by to run the call again.
const syscallInstructionLen = 4

func (r *ptraceRegs) nr() uint64 { return uint64(int64(r.sysno)) }

func (r *ptraceRegs) setNr(v uint64) {
	r.sysno = int32(v)
	r.nrSet = true
}

// result is x0: at an entry stop it is still the first argument, and the result only at an exit stop.
func (r *ptraceRegs) result() uint64 { return r.u.Regs[0] }

func (r *ptraceRegs) setResult(v uint64) { r.u.Regs[0] = v }

func (r *ptraceRegs) pc() uint64 { return r.u.Pc }

func (r *ptraceRegs) setPC(v uint64) { r.u.Pc = v }

func (r *ptraceRegs) sp() uint64 { return r.u.Sp }

// arg returns the register holding syscall argument i (0-5).
func (r *ptraceRegs) arg(i int) *uint64 { return &r.u.Regs[i] }

// setSyscall has the kernel run syscall nr when the task resumes from a syscall-entry stop: only the number the kernel dispatches on changes, and x0 stays the first argument.
func (r *ptraceRegs) setSyscall(call uint64) { r.setNr(call) }

// call is the call of the native ABI that the syscall in flight is, which is how the supervisor's handlers name every call: with one ABI, its number.
func (r *ptraceRegs) call() (uintptr, bool) { return syscallNumber(r.nr()), true }

// numberOf is the number the task's ABI gives the call of the native ABI that call names.
func (r *ptraceRegs) numberOf(call uint64) uint64 { return call }

// imageABI is the ABI of the program the task is running.
func (r *ptraceRegs) imageABI() abi { return abiNative }

// setInjected is setSyscall for a call the supervisor runs by rewinding the task onto its syscall instruction.  That instruction takes the number from x8, whatever the tracer wrote to the kernel's own copy at an earlier stop, so x8 is set too; it is not for a call redirected at an entry stop, where the guest's x8 is still its own after the call and must stay so (a C library may reuse it).
func (r *ptraceRegs) setInjected(call uint64) {
	r.setSyscall(call)
	r.u.Regs[8] = call
}

// rearm makes the registers what a rewound task needs to run its syscall again: nothing, since the copy of the registers it was displaced with still holds the guest's own x8.
func (r *ptraceRegs) rearm() {}

// argSurvivesExit reports whether argument i still holds the guest's own value at an exit stop, and so can be put back there: not the first, whose register holds the result.
func (r *ptraceRegs) argSurvivesExit(i int) bool { return i != 0 }

// cloneChildTIDArg is which argument of clone(2) is the child's thread ID word: arm64 takes the TLS before it.
func (r *ptraceRegs) cloneChildTIDArg() int { return 4 }

func (r *ptraceRegs) regsIovec() *unix.Iovec {
	return &unix.Iovec{Base: (*byte)(unsafe.Pointer(&r.u)), Len: uint64(unsafe.Sizeof(r.u))}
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
	return regs, err
}

// ptraceSetRegs writes a stopped task's registers, and the number of its syscall if that was changed.
func (s *supervisor) ptraceSetRegs(pid int, regs *ptraceRegs) error {
	req := ptraceReq{
		op: unix.PTRACE_SETREGSET, pid: pid, addr: ntPrstatus, dataPtr: unsafe.Pointer(regs.regsIovec()),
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
	return regs, *info, err
}
