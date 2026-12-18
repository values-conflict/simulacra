//go:build linux && (arm64 || arm)

package ptrace

import (
	"debug/elf"
	"syscall"
)

// narrowImageRows are the 32-bit programs: those of the ABIs this build supervises have a loader to read, and the others are refused.
var narrowImageRows = []imageRow{
	{"AArch32 loader", elfWithLoader(elf.EM_ARM, phdr32Size, "/lib/ld-linux-armhf.so.3\x00"), image{native: true, interp: "/lib/ld-linux-armhf.so.3"}, 0},
	{"unterminated AArch32 loader name", elfWithLoader(elf.EM_ARM, phdr32Size, "/lib/ld.so"), image{}, syscall.ENOEXEC},
	{"ILP32", elfWithLoader(elf.EM_AARCH64, phdr32Size, ""), image{}, syscall.ENOEXEC},
}
