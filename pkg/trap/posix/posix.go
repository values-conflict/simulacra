//go:build freebsd || solaris || (linux && posix_trap)

// Package posix implements syscall interception via a POSIX SIGILL handler. Binary rewriting replaces syscall instructions with ud2 (0x0F 0x0B); a SA_SIGINFO sigaction handler reads/writes registers via ucontext_t.  Used as the Linux posix_trap build-tag frontend and on FreeBSD/Solaris.
package posix

import (
	"unsafe"
)

// ucontext64 matches the Linux x86-64 kernel struct ucontext / mcontext_t.  The Mcontext field holds the gregs array; register indices are:
//
//	REG_R8=0, REG_R9=1, REG_R10=2, REG_RDI=8, REG_RSI=9, REG_RDX=12, REG_RAX=13, REG_RIP=16
//
// Byte offsets in Mcontext: index*8 (each register is 8 bytes).
type ucontext64 struct {
	Flags    uint64
	Link     uintptr  // NOT *ucontext64 -- avoid GC scan of non-heap C pointer
	Stack    [24]byte // stack_t: ss_sp(8)+ss_flags(4)+pad(4)+ss_size(8)
	Mcontext [256]byte
}

// Register indices within Mcontext (each index * 8 = byte offset).
const (
	regRAX = 13
	regRIP = 16
	regRDI = 8
	regRSI = 9
	regRDX = 12
	regR10 = 2
	regR8  = 0
	regR9  = 1
)

// mcontextReg reads a register value from the Mcontext area.
func mcontextReg(uc *ucontext64, reg int) uint64 {
	off := reg * 8
	return *(*uint64)(unsafe.Pointer(&uc.Mcontext[off]))
}

// mcontextSetReg writes a register value into the Mcontext area.
func mcontextSetReg(uc *ucontext64, reg int, val uint64) {
	off := reg * 8
	*(*uint64)(unsafe.Pointer(&uc.Mcontext[off])) = val
}

// syscallNr extracts the syscall number (RAX at syscall entry).  On x86-64, the syscall instruction puts the syscall number in RAX.
func syscallNr(uc *ucontext64) uint64 { return mcontextReg(uc, regRAX) }

// syscallArgs returns the six syscall arguments from the ucontext registers.
func syscallArgs(uc *ucontext64) [6]uint64 {
	return [6]uint64{
		mcontextReg(uc, regRDI),
		mcontextReg(uc, regRSI),
		mcontextReg(uc, regRDX),
		mcontextReg(uc, regR10),
		mcontextReg(uc, regR8),
		mcontextReg(uc, regR9),
	}
}

// setSyscallReturn writes the syscall return value to RAX and advances RIP past the ud2 instruction (2 bytes) so execution continues normally.
func setSyscallReturn(uc *ucontext64, retval uint64) {
	mcontextSetReg(uc, regRAX, retval)
	rip := mcontextReg(uc, regRIP)
	mcontextSetReg(uc, regRIP, rip+2) // skip ud2 (0x0F 0x0B = 2 bytes)
}

// SIGILLHandler is called from an assembly or cgo SA_SIGINFO SIGILL handler. It receives the ucontext_t pointer as the third signal handler argument.  The handler must be installed with SA_SIGINFO set (flag 0x4).
//
// Full implementation (binary rewriting + handler installation) is deferred to when the posix_trap frontend is wired end-to-end.  This file establishes the PtraceEngine-compatible interface and ucontext register layout.
func SIGILLHandler(ucPtr unsafe.Pointer) {
	_ = ucPtr // placeholder -- full dispatch deferred
}
