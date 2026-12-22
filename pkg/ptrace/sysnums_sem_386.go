//go:build linux && 386

package ptrace

import "golang.org/x/sys/unix"

// sysSemtimedop is the call of the semaphores with a timeout, which i386 has only with a 64-bit time; its other calls of them are forms of ipc.
const sysSemtimedop = unix.SYS_SEMTIMEDOP_TIME64
