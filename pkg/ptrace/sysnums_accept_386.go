//go:build linux && 386

package ptrace

// sysAccept is a number that no syscall has, where the architecture has no accept(2) of its own: i386's is a form of socketcall, which is served as accept4.
const sysAccept = 0x7ffe4000 // clear of the numbers that the calls of i386 alone have (`i386_linux.go`)
