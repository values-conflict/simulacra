//go:build linux && arm64

package ptrace

import (
	"debug/elf"

	"golang.org/x/sys/unix"
)

// nativeMachine is the ELF machine of the programs this build supervises.
const nativeMachine = elf.EM_AARCH64

// isNarrowMachine reports whether a program of machine m that has 32-bit program headers is of a 32-bit ABI this build refuses: AArch32, or ILP32, which has the machine of the 64-bit ABI and not its header size.
func isNarrowMachine(m elf.Machine) bool { return m == elf.EM_ARM || m == elf.EM_AARCH64 }

// isSupervisedABI reports whether a syscall entered through arch with number nr is one of the native table's, not an AArch32 task's, which a CPU that runs one reports through another arch.
func isSupervisedABI(arch uint32, nr uintptr) bool {
	return arch == unix.AUDIT_ARCH_AARCH64
}
