//go:build linux && !386

package ptrace

import "golang.org/x/sys/unix"

// sysSemop and sysSemtimedop are the System V semaphore calls that every architecture but i386 has as calls of their own (i386's are forms of ipc, and its own semtimedop is the one with 64-bit times).
const (
	sysSemop      = unix.SYS_SEMOP
	sysSemtimedop = unix.SYS_SEMTIMEDOP
)
