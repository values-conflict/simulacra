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

// narrowImageRows are the 32-bit programs: those of the ABIs this build supervises have a loader to read, and the others are refused.
var narrowImageRows = []imageRow{
	{"AArch32 loader", elfWithLoader(elf.EM_ARM, phdr32Size, "/lib/ld-linux-armhf.so.3\x00"), image{native: true, interp: "/lib/ld-linux-armhf.so.3"}, 0},
	{"unterminated AArch32 loader name", elfWithLoader(elf.EM_ARM, phdr32Size, "/lib/ld.so"), image{}, syscall.ENOEXEC},
	{"ILP32", elfWithLoader(elf.EM_AARCH64, phdr32Size, ""), image{}, syscall.ENOEXEC},
}
