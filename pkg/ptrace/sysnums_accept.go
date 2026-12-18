//go:build linux && !386

package ptrace

import "golang.org/x/sys/unix"

// sysAccept is accept(2), which every architecture but i386 has as a call of its own (i386's is a form of socketcall, which is served as accept4).
const sysAccept = unix.SYS_ACCEPT
