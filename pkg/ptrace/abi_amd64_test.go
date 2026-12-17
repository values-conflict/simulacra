//go:build linux && amd64

package ptrace

import (
	"debug/elf"
	"syscall"

	"golang.org/x/sys/unix"
)

var abiRows = []abiRow{
	{"native", unix.AUDIT_ARCH_X86_64, sysOpen, sysOpen, true},
	{"high bits are not part of the number", unix.AUDIT_ARCH_X86_64, 1<<32 | sysOpen, sysOpen, true},
	{"i386 entry", unix.AUDIT_ARCH_I386, 5, 5, false},
	{"x32", unix.AUDIT_ARCH_X86_64, x32SyscallBit | 2, x32SyscallBit | 2, false},
}

// foreignMachine is a machine that is not this build's, whose programs binfmt_misc gives to an emulator.
const foreignMachine = elf.EM_AARCH64

// narrowImageRows are the 32-bit programs of the ABIs this build refuses.
var narrowImageRows = []imageRow{
	{"i386", elfWithLoader(elf.EM_386, phdr32Size, ""), image{}, syscall.ENOEXEC},
	{"x32", elfWithLoader(elf.EM_X86_64, phdr32Size, ""), image{}, syscall.ENOEXEC},
}
