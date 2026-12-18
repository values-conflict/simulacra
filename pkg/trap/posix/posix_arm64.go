//go:build (freebsd || solaris || (linux && posix_trap)) && arm64

package posix

// ucontext matches the Linux arm64 kernel struct ucontext, whose uc_mcontext is a struct sigcontext: the fault address, then x0 to x30, sp, pc and pstate, each 8 bytes, then the reserved space for extension records.
type ucontext struct {
	Flags    uint64
	Link     uintptr  // NOT *ucontext -- avoid GC scan of non-heap C pointer
	Stack    [24]byte // stack_t: ss_sp(8)+ss_flags(4)+pad(4)+ss_size(8)
	Sigmask  [128]byte
	_        [8]byte // uc_mcontext is aligned to 16 bytes
	Mcontext [4384]byte
}

// Register indices within Mcontext (each index * 8 = byte offset): the fault address is 0, so x(n) is n+1.
const (
	regX0  = 1
	regX1  = 2
	regX2  = 3
	regX3  = 4
	regX4  = 5
	regX5  = 6
	regX8  = 9
	regPCr = 33 // after sp, which is 32
)

// What the rest of the package asks of the layout.
const regSize = 8 // each register of the Mcontext, in bytes

const (
	regNr     = regX8 // the syscall number, which the svc instruction takes in x8
	regResult = regX0
	regPC     = regPCr
	trapLen   = 4 // the udf that stands in for the svc instruction, one instruction word
)

// regArgs are the registers of the six syscall arguments, in order.
var regArgs = [6]int{regX0, regX1, regX2, regX3, regX4, regX5}
