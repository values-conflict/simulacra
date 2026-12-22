//go:build linux && arm64

package ptrace

import (
	"debug/elf"

	"golang.org/x/sys/unix"
)

// nativeMachine is the ELF machine of the programs this build supervises natively.
const nativeMachine = elf.EM_AARCH64

// isNarrowMachine reports whether a program of machine m that has 32-bit program headers is of the 32-bit ABI this build supervises too: AArch32 (EABI; the kernel does not run the old one).
func isNarrowMachine(m elf.Machine) bool { return m == elf.EM_ARM }

// isRefusedNarrowMachine reports whether a program of machine m that has 32-bit program headers is of a 32-bit ABI this build has no table for: ILP32, which has the machine of the 64-bit ABI and not its header size.
func isRefusedNarrowMachine(m elf.Machine) bool { return m == elf.EM_AARCH64 }

// sysNewfstatat is the call that stats a path relative to a directory.
const sysNewfstatat = unix.SYS_NEWFSTATAT

// isRefusedWideMachine reports whether a program of machine m that has 64-bit program headers is one this build cannot supervise: none.
func isRefusedWideMachine(m elf.Machine) bool { return false }

// sysMmap is the call that maps memory, with its arguments in registers.
const sysMmap = unix.SYS_MMAP

// abiOf returns the ABI a syscall that entered through arch belongs to, and whether the supervisor has a table for it: the native one, and AArch32's, which a CPU that runs it reports through another arch; not a big-endian AArch32 task's.
func abiOf(arch uint32, nr uintptr) (abi, bool) {
	switch arch {
	case unix.AUDIT_ARCH_AARCH64:
		return abiNative, true
	case unix.AUDIT_ARCH_ARM:
		return abiNarrow, true
	}
	return abiNative, false
}

// narrowPadsWideArgs is whether a 32-bit task's 64-bit syscall argument starts at an even register, leaving the one before it unused (the ARM EABI does, i386 does not).
const narrowPadsWideArgs = true

// ptraceSiginfoABI is the ABI whose siginfo_t layout PTRACE_GETSIGINFO and PTRACE_SETSIGINFO use in this build: a 64-bit tracer sees every task's siginfo in the 64-bit layout, a 32-bit task's too.
const ptraceSiginfoABI = abiNative

// archAbsentFromNarrow are the calls served that arm32 has no number for.
var archAbsentFromNarrow = map[uintptr]string{
	sysUtime: "arm32 has only utimes",
}
