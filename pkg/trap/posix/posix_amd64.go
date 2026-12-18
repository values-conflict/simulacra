//go:build (freebsd || solaris || (linux && posix_trap)) && amd64

package posix

// ucontext matches the Linux x86-64 kernel struct ucontext / mcontext_t.  The Mcontext field holds the gregs array; register indices are:
//
//	REG_R8=0, REG_R9=1, REG_R10=2, REG_RDI=8, REG_RSI=9, REG_RDX=12, REG_RAX=13, REG_RIP=16
//
// Byte offsets in Mcontext: index*8 (each register is 8 bytes).
type ucontext struct {
	Flags    uint64
	Link     uintptr  // NOT *ucontext -- avoid GC scan of non-heap C pointer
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

// What the rest of the package asks of the layout.
const regSize = 8 // each register of the Mcontext, in bytes

const (
	regNr     = regRAX // the syscall number, which the syscall instruction takes in RAX
	regResult = regRAX
	regPC     = regRIP
	trapLen   = 2 // the ud2 (0x0F 0x0B) that stands in for the syscall instruction
)

// regArgs are the registers of the six syscall arguments, in order.
var regArgs = [6]int{regRDI, regRSI, regRDX, regR10, regR8, regR9}
