//go:build linux && amd64

package ptrace

import (
	"debug/elf"

	"golang.org/x/sys/unix"
)

// nativeMachine is the ELF machine of the programs this build supervises.
const nativeMachine = elf.EM_X86_64

// isNarrowMachine reports whether a program of machine m that has 32-bit program headers is of a 32-bit ABI this build refuses: i386, or x32, which has the machine of the 64-bit ABI and not its header size.
func isNarrowMachine(m elf.Machine) bool { return m == elf.EM_386 || m == elf.EM_X86_64 }

// x32SyscallBit marks a syscall number as belonging to the x32 ABI.
const x32SyscallBit = 0x40000000

// isSupervisedABI reports whether a syscall entered through arch with number nr is one of the native table's: not the 32-bit entry points, nor x32.
func isSupervisedABI(arch uint32, nr uintptr) bool {
	return arch == unix.AUDIT_ARCH_X86_64 && nr&x32SyscallBit == 0
}
