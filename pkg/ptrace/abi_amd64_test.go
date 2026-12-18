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

// nativeImageRows are the programs of this build's own ABI.
var nativeImageRows = []imageRow{
	{"loader", elfWithLoader(nativeMachine, phdr64Size, "/lib/ld.so\x00"), image{native: true, interp: "/lib/ld.so"}, 0},
	{"loader name ends at its first NUL", elfWithLoader(nativeMachine, phdr64Size, "/a\x00/b\x00"), image{native: true, interp: "/a"}, 0},
	{"unterminated loader name", elfWithLoader(nativeMachine, phdr64Size, "/lib/ld.so"), image{}, syscall.ENOEXEC},
}
