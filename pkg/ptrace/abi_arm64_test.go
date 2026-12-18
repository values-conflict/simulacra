//go:build linux && arm64

package ptrace

import (
	"debug/elf"
	"syscall"

	"golang.org/x/sys/unix"
)

var abiRows = []abiRow{
	{"native", unix.AUDIT_ARCH_AARCH64, unix.SYS_OPENAT, unix.SYS_OPENAT, true, abiNative},
	{"high bits are not part of the number", unix.AUDIT_ARCH_AARCH64, 1<<32 | unix.SYS_OPENAT, unix.SYS_OPENAT, true, abiNative},
	{"AArch32 entry", unix.AUDIT_ARCH_ARM, 5, 5, true, abiNarrow},
	{"big-endian AArch32 has no table", unix.AUDIT_ARCH_ARMEB, 5, 5, false, abiNative},
	{"an x86 arch is not ours", unix.AUDIT_ARCH_X86_64, unix.SYS_OPENAT, unix.SYS_OPENAT, false, abiNative},
}

// foreignMachine is a machine that is not this build's, whose programs binfmt_misc gives to an emulator.
const foreignMachine = elf.EM_X86_64

// nativeImageRows are the programs of this build's own ABI.
var nativeImageRows = []imageRow{
	{"loader", elfWithLoader(nativeMachine, phdr64Size, "/lib/ld.so\x00"), image{native: true, interp: "/lib/ld.so"}, 0},
	{"loader name ends at its first NUL", elfWithLoader(nativeMachine, phdr64Size, "/a\x00/b\x00"), image{native: true, interp: "/a"}, 0},
	{"unterminated loader name", elfWithLoader(nativeMachine, phdr64Size, "/lib/ld.so"), image{}, syscall.ENOEXEC},
}
