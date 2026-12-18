//go:build freebsd || solaris || (linux && posix_trap)

// Package posix implements syscall interception via a POSIX SIGILL handler. Binary rewriting replaces syscall instructions with an undefined one (ud2 on x86-64, udf on arm64); a SA_SIGINFO sigaction handler reads/writes registers via ucontext_t.  Used as the Linux posix_trap build-tag frontend and on FreeBSD/Solaris.
package posix

import (
	"unsafe"
)

// mcontextReg reads a register value from the Mcontext area, which holds them regSize bytes each.
func mcontextReg(uc *ucontext, reg int) uint64 {
	p := unsafe.Pointer(&uc.Mcontext[reg*regSize])
	if regSize == 4 {
		return uint64(*(*uint32)(p))
	}
	return *(*uint64)(p)
}

// mcontextSetReg writes a register value into the Mcontext area (the low 32 bits of it, on a 32-bit architecture).
func mcontextSetReg(uc *ucontext, reg int, val uint64) {
	p := unsafe.Pointer(&uc.Mcontext[reg*regSize])
	if regSize == 4 {
		*(*uint32)(p) = uint32(val)
		return
	}
	*(*uint64)(p) = val
}

// syscallNr extracts the syscall number, which the syscall instruction takes in a register of its architecture's choosing.
func syscallNr(uc *ucontext) uint64 { return mcontextReg(uc, regNr) }

// syscallArgs returns the six syscall arguments from the ucontext registers.
func syscallArgs(uc *ucontext) (args [6]uint64) {
	for i, reg := range regArgs {
		args[i] = mcontextReg(uc, reg)
	}
	return args
}

// setSyscallReturn writes the syscall return value to the result register and advances the program counter past the instruction that trapped, so execution continues normally.
func setSyscallReturn(uc *ucontext, retval uint64) {
	mcontextSetReg(uc, regResult, retval)
	mcontextSetReg(uc, regPC, mcontextReg(uc, regPC)+trapLen)
}

// SIGILLHandler is called from an assembly or cgo SA_SIGINFO SIGILL handler. It receives the ucontext_t pointer as the third signal handler argument.  The handler must be installed with SA_SIGINFO set (flag 0x4).
//
// Full implementation (binary rewriting + handler installation) is deferred to when the posix_trap frontend is wired end-to-end.  This file establishes the PtraceEngine-compatible interface and ucontext register layout.
func SIGILLHandler(ucPtr unsafe.Pointer) {
	_ = ucPtr // placeholder -- full dispatch deferred
}
