//go:build (freebsd || solaris || (linux && posix_trap)) && arm

package posix

// ucontext matches the Linux arm kernel struct ucontext, whose uc_mcontext is a struct sigcontext: the trap number, the error code and the old signal mask, then r0 to r10, fp, ip, sp, lr, pc, cpsr, and the faulting address, each a word of 4 bytes.
type ucontext struct {
	Flags    uint32
	Link     uintptr  // NOT *ucontext -- avoid GC scan of non-heap C pointer
	Stack    [12]byte // stack_t: ss_sp(4)+ss_flags(4)+ss_size(4)
	Mcontext [84]byte
}

// Register indices within Mcontext (each index * 4 = byte offset): the first three words are not registers, so r(n) is n+3.
const (
	regR0  = 3
	regR1  = 4
	regR2  = 5
	regR3  = 6
	regR4  = 7
	regR5  = 8
	regR7  = 10
	regPCr = 18 // after r10 (13), fp, ip, sp and lr
)

const regSize = 4 // each register of the Mcontext, in bytes

// What the rest of the package asks of the layout.
const (
	regNr     = regR7 // the syscall number, which the svc instruction takes in r7 in the EABI
	regResult = regR0
	regPC     = regPCr
	trapLen   = 4 // the udf that stands in for the svc instruction in ARM state, one instruction word; Thumb code's, which is 2 bytes, is what the rewriter must tell apart by the cpsr, which is not done here
)

// regArgs are the registers of the six syscall arguments, in order.
var regArgs = [6]int{regR0, regR1, regR2, regR3, regR4, regR5}
