//go:build linux && amd64

package ptrace

import (
	"debug/elf"
	"syscall"

	"golang.org/x/sys/unix"
)

var abiRows = []abiRow{
	{"native", unix.AUDIT_ARCH_X86_64, sysOpen, sysOpen, true, abiNative},
	{"high bits are not part of the number", unix.AUDIT_ARCH_X86_64, 1<<32 | sysOpen, sysOpen, true, abiNative},
	{"i386 entry", unix.AUDIT_ARCH_I386, 5, 5, true, abiNarrow},
	{"x32", unix.AUDIT_ARCH_X86_64, x32SyscallBit | 2, x32SyscallBit | 2, false, abiNative},
}

// foreignMachine is a machine that is not this build's, whose programs binfmt_misc gives to an emulator.
const foreignMachine = elf.EM_AARCH64

// narrowImageRows are the 32-bit programs: those of the ABIs this build supervises have a loader to read, and the others are refused.
var narrowImageRows = []imageRow{
	{"i386 loader", elfWithLoader(elf.EM_386, phdr32Size, "/lib/ld-linux.so.2\x00"), image{native: true, interp: "/lib/ld-linux.so.2"}, 0},
	{"i386 under its other machine", elfWithLoader(elf.EM_486, phdr32Size, "/lib/ld.so\x00"), image{native: true, interp: "/lib/ld.so"}, 0},
	{"unterminated i386 loader name", elfWithLoader(elf.EM_386, phdr32Size, "/lib/ld.so"), image{}, syscall.ENOEXEC},
	{"x32", elfWithLoader(elf.EM_X86_64, phdr32Size, ""), image{}, syscall.ENOEXEC},
}
