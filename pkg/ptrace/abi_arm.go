//go:build linux && arm

package ptrace

import (
	"debug/elf"

	"golang.org/x/sys/unix"
)

// isNarrowMachine reports whether a program of machine m that has 32-bit program headers is of the ABI this build supervises: AArch32 (EABI).  It is the build's only one.
func isNarrowMachine(m elf.Machine) bool { return m == elf.EM_ARM }

// isRefusedNarrowMachine reports whether a program of machine m that has 32-bit program headers is of an ABI this build cannot supervise: ILP32, which has the machine of the 64-bit ABI and not its header size.
func isRefusedNarrowMachine(m elf.Machine) bool { return m == elf.EM_AARCH64 }

// isRefusedWideMachine reports whether a program of machine m that has 64-bit program headers is one this build cannot supervise, as a 32-bit tracer cannot trace a 64-bit task: it is refused at the exec path, not run unsupervised.
func isRefusedWideMachine(m elf.Machine) bool { return m == elf.EM_AARCH64 }

// nativeMachine is the ELF machine of the programs with 64-bit program headers that this build supervises: none.
const nativeMachine = elf.EM_NONE

// sysNewfstatat is the call that stats a path relative to a directory: fstatat64 here.
const sysNewfstatat = unix.SYS_FSTATAT64

// sysMmap is the call that maps memory, with its arguments in registers and its offset in pages: mmap2, since the plain mmap of the other ABIs does not exist here.
const sysMmap = unix.SYS_MMAP2

// abiOf returns the ABI a syscall that entered through arch belongs to, and whether the supervisor has a table for it: arm32's, which is the only one a task of this build can enter by.
func abiOf(arch uint32, nr uintptr) (abi, bool) {
	return abiNarrow, arch == unix.AUDIT_ARCH_ARM
}

// narrowPadsWideArgs is whether a 32-bit task's 64-bit syscall argument starts at an even register, leaving the one before it unused (the ARM EABI does, i386 does not).
const narrowPadsWideArgs = true

// ptraceSiginfoABI is the ABI whose siginfo_t layout PTRACE_GETSIGINFO and PTRACE_SETSIGINFO use in this build: a 32-bit tracer sees a task's siginfo in the 32-bit layout.
const ptraceSiginfoABI = abiNarrow

// archAbsentFromNarrow are the calls served that arm32 has no number for.
var archAbsentFromNarrow = map[uintptr]string{
	sysUtime: "arm32 has only utimes",
}
