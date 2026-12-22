//go:build linux && 386

package ptrace

import (
	"debug/elf"

	"golang.org/x/sys/unix"
)

// isNarrowMachine reports whether a program of machine m that has 32-bit program headers is of the ABI this build supervises: i386, under the machine the kernel accepts for it as well as its own.  It is the build's only one.
func isNarrowMachine(m elf.Machine) bool { return m == elf.EM_386 || m == elf.EM_486 }

// isRefusedNarrowMachine reports whether a program of machine m that has 32-bit program headers is of an ABI this build cannot supervise: x32, which has the machine of the 64-bit ABI and not its header size.
func isRefusedNarrowMachine(m elf.Machine) bool { return m == elf.EM_X86_64 }

// isRefusedWideMachine reports whether a program of machine m that has 64-bit program headers is one this build cannot supervise, as a 32-bit tracer cannot trace a 64-bit task: it is refused at the exec path, not run unsupervised.
func isRefusedWideMachine(m elf.Machine) bool { return m == elf.EM_X86_64 }

// nativeMachine is the ELF machine of the programs with 64-bit program headers that this build supervises: none.
const nativeMachine = elf.EM_NONE

// sysNewfstatat is the call that stats a path relative to a directory: fstatat64 here, where the call the 64-bit builds have (newfstatat) writes a struct stat this build's programs do not use.
const sysNewfstatat = unix.SYS_FSTATAT64

// sysMmap is the call that maps memory, with its arguments in registers.
const sysMmap = unix.SYS_MMAP

// abiOf returns the ABI a syscall that entered through arch belongs to, and whether the supervisor has a table for it: i386's, which is the only one a task of this build can enter by.
func abiOf(arch uint32, nr uintptr) (abi, bool) {
	return abiNarrow, arch == unix.AUDIT_ARCH_I386
}

// narrowPadsWideArgs is whether a 32-bit task's 64-bit syscall argument starts at an even register, leaving the one before it unused (the ARM EABI does, i386 does not).
const narrowPadsWideArgs = false

// ptraceSiginfoABI is the ABI whose siginfo_t layout PTRACE_GETSIGINFO and PTRACE_SETSIGINFO use in this build: a 32-bit tracer sees a task's siginfo in the 32-bit layout.
const ptraceSiginfoABI = abiNarrow

// archAbsentFromNarrow are the calls served that i386 has no number for.
var archAbsentFromNarrow = map[uintptr]string{
	sysAccept: "i386's is a form of socketcall, which is served as accept4",
}
