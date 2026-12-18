//go:build linux && !posix_trap && !386 && !arm

package process_test

import "syscall"

// the call that gives a limit as two unsigned longs (8 bytes each here); a 32-bit build's is ugetrlimit, since the old getrlimit there clamps the limits to what a signed 32-bit word holds
const (
	sysGetrlimitWords = syscall.SYS_GETRLIMIT
	sysSetrlimitWords = syscall.SYS_SETRLIMIT
)
