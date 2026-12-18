//go:build linux && arm64

package ptrace

import (
	"debug/elf"

	"golang.org/x/sys/unix"
)

// nativeMachine is the ELF machine of the programs this build supervises natively.
const nativeMachine = elf.EM_AARCH64

// isNarrowMachine reports whether a program of machine m that has 32-bit program headers is of the 32-bit ABI this build supervises too: none yet.
func isNarrowMachine(m elf.Machine) bool { return false }

// isRefusedNarrowMachine reports whether a program of machine m that has 32-bit program headers is of a 32-bit ABI this build has no table for: AArch32, or ILP32, which has the machine of the 64-bit ABI and not its header size.
func isRefusedNarrowMachine(m elf.Machine) bool { return m == elf.EM_ARM || m == elf.EM_AARCH64 }

// abiOf returns the ABI a syscall that entered through arch belongs to, and whether the supervisor has a table for it: the native one, not an AArch32 task's, which a CPU that runs one reports through another arch.
func abiOf(arch uint32, nr uintptr) (abi, bool) {
	return abiNative, arch == unix.AUDIT_ARCH_AARCH64
}
