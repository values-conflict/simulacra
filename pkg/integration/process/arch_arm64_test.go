//go:build linux && arm64

package process_test

import "syscall"

// rawFork is what fork is on an architecture without the syscall: a clone that signals the parent with SIGCHLD when the child exits and shares nothing.
func rawFork() (uintptr, uintptr, syscall.Errno) {
	return syscall.RawSyscall(syscall.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0)
}

// rawDup2 is dup2 on an architecture without the syscall: dup3 with no flags.
func rawDup2(oldFD, newFD int) (uintptr, uintptr, syscall.Errno) {
	return syscall.RawSyscall(syscall.SYS_DUP3, uintptr(oldFD), uintptr(newFD), 0)
}
