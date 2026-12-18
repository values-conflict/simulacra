//go:build linux && (amd64 || 386 || arm)

package process_test

import "syscall"

// rawFork is the fork(2) syscall itself: x86-64 has one, and the supervisor has a path of its own for it.
func rawFork() (uintptr, uintptr, syscall.Errno) {
	return syscall.RawSyscall(syscall.SYS_FORK, 0, 0, 0)
}

// rawDup2 is the dup2(2) syscall itself.
func rawDup2(oldFD, newFD int) (uintptr, uintptr, syscall.Errno) {
	return syscall.RawSyscall(syscall.SYS_DUP2, uintptr(oldFD), uintptr(newFD), 0)
}
