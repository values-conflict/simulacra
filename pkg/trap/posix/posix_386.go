//go:build (freebsd || solaris || (linux && posix_trap)) && 386

package posix

// ucontext matches the Linux i386 kernel struct ucontext, whose uc_mcontext is a struct sigcontext: the segment registers (16 bits, padded to a word), the general registers, the trap number and error code, the instruction pointer, the flags, and the rest.  The Mcontext field holds them as the C library's gregs array does (each a word of 4 bytes); register indices are:
//
//	REG_EDI=4, REG_ESI=5, REG_EBP=6, REG_EBX=8, REG_EDX=9, REG_ECX=10, REG_EAX=11, REG_EIP=14
type ucontext struct {
	Flags    uint32
	Link     uintptr  // NOT *ucontext -- avoid GC scan of non-heap C pointer
	Stack    [12]byte // stack_t: ss_sp(4)+ss_flags(4)+ss_size(4)
	Mcontext [88]byte // 19 registers, then the floating-point state pointer, the old signal mask, and the faulting address
}

// Register indices within Mcontext (each index * 4 = byte offset).
const (
	regEDI = 4
	regESI = 5
	regEBP = 6
	regEBX = 8
	regEDX = 9
	regECX = 10
	regEAX = 11
	regEIP = 14
)

const regSize = 4 // each register of the Mcontext, in bytes

// What the rest of the package asks of the layout.
const (
	regNr     = regEAX // the syscall number, which the int $0x80 instruction takes in EAX
	regResult = regEAX
	regPC     = regEIP
	trapLen   = 2 // the ud2 (0x0F 0x0B) that stands in for int $0x80 (0xCD 0x80), which is as long
)

// regArgs are the registers of the six syscall arguments, in order.
var regArgs = [6]int{regEBX, regECX, regEDX, regESI, regEDI, regEBP}
