//go:build linux && (amd64 || 386)

package ptrace

import (
	"debug/elf"
	"syscall"
)

// narrowImageRows are the 32-bit programs: those of the ABIs this build supervises have a loader to read, and the others are refused.
var narrowImageRows = []imageRow{
	{"i386 loader", elfWithLoader(elf.EM_386, phdr32Size, "/lib/ld-linux.so.2\x00"), image{native: true, interp: "/lib/ld-linux.so.2"}, 0},
	{"i386 under its other machine", elfWithLoader(elf.EM_486, phdr32Size, "/lib/ld.so\x00"), image{native: true, interp: "/lib/ld.so"}, 0},
	{"unterminated i386 loader name", elfWithLoader(elf.EM_386, phdr32Size, "/lib/ld.so"), image{}, syscall.ENOEXEC},
	{"x32", elfWithLoader(elf.EM_X86_64, phdr32Size, ""), image{}, syscall.ENOEXEC},
}
