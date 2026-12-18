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

// x32SyscallBit marks a syscall number as belonging to the x32 ABI.
const x32SyscallBit = 0x40000000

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

// the calls only the i386 ABI has, which have no native call to stand for: they get numbers of their own, no syscall's
const (
	callSetThreadArea = 0x7ffe0000 + iota
	callGetThreadArea
	callSocketcall
)

// archNarrowRows are the calls the i386 ABI has that others do not.
var archNarrowRows = []narrowRow{
	{"set_thread_area", callSetThreadArea},
	{"get_thread_area", callGetThreadArea},
	{"socketcall", callSocketcall},
	{"utime", sysUtime}, // arm32 has only utimes
	{"alarm", unix.SYS_ALARM},
	{"time", unix.SYS_TIME},
}

// archNumberedRows are calls with a number and no name in the tables.
var archNumberedRows []numberedRow

// archNarrowPassthrough reports whether call, one of archNarrowRows, passes through: a task loads its own thread-local storage descriptor, which reaches nothing outside it.
func archNarrowPassthrough(call uintptr) bool {
	return call == callSetThreadArea || call == callGetThreadArea
}

// stat32 is i386's struct stat64 (96 bytes).
var stat32 = stat32Layout{total: 96, size: 44, blksize: 52, blocks: 56, times: 64, ino: 88}
