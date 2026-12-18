//go:build linux && !posix_trap && (386 || arm)

package process_test

import "syscall"

// the call that gives a limit as two unsigned longs (4 bytes each here), with infinity as all ones: ugetrlimit, since the old getrlimit clamps the limits to what a signed 32-bit word holds (that one is checked where it matters, in pkg/ptrace)
const (
	sysGetrlimitWords = syscall.SYS_UGETRLIMIT
	sysSetrlimitWords = syscall.SYS_SETRLIMIT
)
