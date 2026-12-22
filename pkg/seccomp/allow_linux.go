//go:build linux

package seccomp

import (
	"slices"

	"golang.org/x/sys/unix"
)

// futex command bits and the priority-inheritance commands, whose futex words hold thread IDs
const (
	futexCmdMask       = 0x7f
	futexLockPI        = 6
	futexUnlockPI      = 7
	futexTrylockPI     = 8
	futexWaitRequeuePI = 11
	futexCmpRequeuePI  = 12
	futexLockPI2       = 13
)

// allow lists the syscalls explicitly classified as passthrough: they carry no path, file descriptor, PID, credential, clock reading, or other state the simulation virtualizes.  A nil condition allows every call; otherwise only calls whose arguments satisfy it.  This is the start of the Phase 5 syscall census, so every entry is a classification decision.
var allow = map[uintptr]func(args [6]uintptr) bool{
	// memory management on the caller's own address space
	unix.SYS_BRK:           nil,
	unix.SYS_MADVISE:       isPlainMadvise, // MADV_HWPOISON and MADV_SOFT_OFFLINE reach host pages
	unix.SYS_MINCORE:       nil,
	unix.SYS_MLOCK:         nil,
	unix.SYS_MLOCK2:        nil,
	unix.SYS_MLOCKALL:      nil,
	MmapNR:                 isAnonymousMmap, // file-backed mappings are in the interception set
	unix.SYS_MPROTECT:      nil,
	unix.SYS_MREMAP:        nil,
	unix.SYS_MSYNC:         nil,
	unix.SYS_MUNLOCK:       nil,
	unix.SYS_MUNLOCKALL:    nil,
	unix.SYS_MUNMAP:        nil,
	unix.SYS_PKEY_ALLOC:    nil,
	unix.SYS_PKEY_FREE:     nil,
	unix.SYS_PKEY_MPROTECT: nil,

	// thread runtime plumbing
	unix.SYS_FUTEX:           isPlainFutex,
	unix.SYS_MEMBARRIER:      nil,
	unix.SYS_RSEQ:            nil,
	unix.SYS_SCHED_YIELD:     nil,
	unix.SYS_SET_ROBUST_LIST: nil,

	// sleeping, signal-frame handling, and exit
	unix.SYS_CLOCK_GETRES:    nil,
	unix.SYS_EXIT:            nil,
	unix.SYS_EXIT_GROUP:      nil,
	unix.SYS_NANOSLEEP:       nil,
	unix.SYS_RESTART_SYSCALL: nil,
	unix.SYS_RT_SIGRETURN:    nil,
	unix.SYS_SIGALTSTACK:     nil,
}

// Calls lists the syscalls that the allow list names, whatever condition each has, by the number they have in the build's own ABI.
func Calls() []uintptr {
	calls := make([]uintptr, 0, len(allow))
	for nr := range allow {
		calls = append(calls, nr)
	}
	slices.Sort(calls)
	return calls
}

func isAnonymousMmap(args [6]uintptr) bool { return args[3]&unix.MAP_ANONYMOUS != 0 }

func isPlainFutex(args [6]uintptr) bool { return !IsPriorityInheritanceFutex(args) }

// IsPriorityInheritanceFutex reports whether a futex(2) call with args is a priority-inheritance operation, in which the kernel reads thread IDs out of the futex word.
func IsPriorityInheritanceFutex(args [6]uintptr) bool {
	switch args[1] & futexCmdMask {
	case futexLockPI, futexUnlockPI, futexTrylockPI, futexWaitRequeuePI, futexCmpRequeuePI, futexLockPI2:
		return true
	}
	return false
}

// Allowed reports whether the syscall nr, called with args, is explicitly classified as passthrough.  Allowed syscalls are not "unknown": the unknown-syscall policy neither logs nor rejects them.
func Allowed(nr uintptr, args [6]uintptr) bool {
	cond, ok := allow[nr]
	return ok && (cond == nil || cond(args))
}

// madvise advice values that inject memory errors into the page they name (not in x/sys/unix)
const (
	madvHWPoison    = 100
	madvSoftOffline = 101
)

// isPlainMadvise reports whether an madvise call is advice about the caller's own memory, not an injected memory error, which works on a host page and needs only the supervisor's privilege.
func isPlainMadvise(args [6]uintptr) bool {
	advice := int32(args[2])
	return advice != madvHWPoison && advice != madvSoftOffline
}
