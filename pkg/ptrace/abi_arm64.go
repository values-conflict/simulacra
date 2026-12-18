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

// the calls only the arm32 ABI has, which have no native call to stand for: they get numbers of their own, no syscall's
const (
	callCacheflush = 0x7ffe0000 + iota
	callSetTLS
)

// the numbers ARM reserves for calls the kernel answers itself (__ARM_NR_*)
const (
	armNRCacheflush = 0x0f0002
	armNRSetTLS     = 0x0f0005
)

// archNarrowRows are the calls the arm32 ABI has that others do not, by name.
var archNarrowRows []narrowRow

// archNumberedRows are calls with a number and no name in the tables.
var archNumberedRows = []numberedRow{
	{armNRCacheflush, callCacheflush},
	{armNRSetTLS, callSetTLS},
}

// archNarrowPassthrough reports whether call, one of archNumberedRows, passes through: a task flushes caches for its own memory, or sets its own thread pointer, which reach nothing outside it.
func archNarrowPassthrough(call uintptr) bool {
	return call == callCacheflush || call == callSetTLS
}

// stat32 is arm32's struct stat64 (104 bytes).
var stat32 = stat32Layout{total: 104, size: 48, blksize: 56, blocks: 64, times: 72, ino: 96}
