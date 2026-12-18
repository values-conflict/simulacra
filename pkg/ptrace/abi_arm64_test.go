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
	{"AArch32 entry", unix.AUDIT_ARCH_ARM, 5, 5, false, abiNative},
	{"an x86 arch is not ours", unix.AUDIT_ARCH_X86_64, unix.SYS_OPENAT, unix.SYS_OPENAT, false, abiNative},
}

// foreignMachine is a machine that is not this build's, whose programs binfmt_misc gives to an emulator.
const foreignMachine = elf.EM_X86_64

// narrowImageRows are the 32-bit programs of the ABIs this build refuses.
var narrowImageRows = []imageRow{
	{"AArch32", elfWithLoader(elf.EM_ARM, phdr32Size, ""), image{}, syscall.ENOEXEC},
	{"ILP32", elfWithLoader(elf.EM_AARCH64, phdr32Size, ""), image{}, syscall.ENOEXEC},
}
