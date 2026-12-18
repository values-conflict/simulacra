//go:build linux && 386

package ptrace

import (
	"debug/elf"
	"syscall"

	"golang.org/x/sys/unix"
)

var abiRows = []abiRow{
	{"i386 entry", unix.AUDIT_ARCH_I386, 5, 5, true, abiNarrow},
	{"high bits are not part of the number", unix.AUDIT_ARCH_I386, 1<<32 | 5, 5, true, abiNarrow},
	{"an x86-64 task has no table: this build cannot trace one", unix.AUDIT_ARCH_X86_64, 2, 2, false, abiNative},
}

// foreignMachine is a machine that is not this build's, whose programs binfmt_misc gives to an emulator.
const foreignMachine = elf.EM_AARCH64

// nativeImageRows are the programs with 64-bit program headers: this build cannot trace one, so one is refused where the kernel would run it, never run unsupervised.
var nativeImageRows = []imageRow{
	{"an x86-64 program", elfWithLoader(elf.EM_X86_64, phdr64Size, "/lib64/ld-linux-x86-64.so.2\x00"), image{}, syscall.ENOEXEC},
}
