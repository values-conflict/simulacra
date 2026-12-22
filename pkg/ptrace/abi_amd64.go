//go:build linux && amd64

package ptrace

import (
	"debug/elf"

	"golang.org/x/sys/unix"
)

// nativeMachine is the ELF machine of the programs this build supervises natively.
const nativeMachine = elf.EM_X86_64

// isNarrowMachine reports whether a program of machine m that has 32-bit program headers is of the 32-bit ABI this build supervises too: i386, under the machine the kernel accepts for it as well as its own.
func isNarrowMachine(m elf.Machine) bool { return m == elf.EM_386 || m == elf.EM_486 }

// isRefusedNarrowMachine reports whether a program of machine m that has 32-bit program headers is of a 32-bit ABI this build has no table for: x32, which has the machine of the 64-bit ABI and not its header size.
func isRefusedNarrowMachine(m elf.Machine) bool { return m == elf.EM_X86_64 }

// sysNewfstatat is the call that stats a path relative to a directory.
const sysNewfstatat = unix.SYS_NEWFSTATAT

// isRefusedWideMachine reports whether a program of machine m that has 64-bit program headers is one this build cannot supervise: none.
func isRefusedWideMachine(m elf.Machine) bool { return false }

// x32SyscallBit marks a syscall number as belonging to the x32 ABI.
const x32SyscallBit = 0x40000000

// sysMmap is the call that maps memory, with its arguments in registers.
const sysMmap = unix.SYS_MMAP

// abiOf returns the ABI a syscall that entered through arch, with the number nr, belongs to, and whether the supervisor has a table for it: the native one, and i386's, which any 64-bit process can enter by too (`int $0x80`); not x32.
func abiOf(arch uint32, nr uintptr) (abi, bool) {
	switch {
	case arch == unix.AUDIT_ARCH_X86_64 && nr&x32SyscallBit == 0:
		return abiNative, true
	case arch == unix.AUDIT_ARCH_I386:
		return abiNarrow, true
	}
	return abiNative, false
}

// narrowPadsWideArgs is whether a 32-bit task's 64-bit syscall argument starts at an even register, leaving the one before it unused (the ARM EABI does, i386 does not).
const narrowPadsWideArgs = false

// ptraceSiginfoABI is the ABI whose siginfo_t layout PTRACE_GETSIGINFO and PTRACE_SETSIGINFO use in this build: a 64-bit tracer sees every task's siginfo in the 64-bit layout, a 32-bit task's too.
const ptraceSiginfoABI = abiNative

// archAbsentFromNarrow are the calls served that i386 has no number for.
var archAbsentFromNarrow = map[uintptr]string{
	sysAccept:           "i386's is a form of socketcall, which is served as accept4",
	unix.SYS_ARCH_PRCTL: "x86-64's own, with codes for the segment registers that i386 sets with set_thread_area",
}
