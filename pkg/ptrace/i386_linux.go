//go:build linux && (amd64 || 386)

// What belongs to i386 in particular, wherever it is served: by an x86-64 build as its 32-bit ABI, and by a 386 build as its own.

package ptrace

import "golang.org/x/sys/unix"

// the calls only the i386 ABI has, which have no native call to stand for: they get numbers of their own, no syscall's
const (
	callSetThreadArea = 0x7ffe0000 + iota
	callGetThreadArea
	callSocketcall
	callOldGetrlimit
	callIpc
)

// archNarrowRows are the calls the i386 ABI has that others do not.
var archNarrowRows = []narrowRow{
	{"set_thread_area", callSetThreadArea},
	{"get_thread_area", callGetThreadArea},
	{"socketcall", callSocketcall},
	{"getrlimit", callOldGetrlimit}, // whose limits are signed: arm32 has only ugetrlimit
	{"utime", sysUtime},             // arm32 has only utimes
	// the System V calls, which this ABI had no calls of their own for until Linux 5.1: nothing of the supervisor looks at them, so they are not unpacked as socketcall is, and the unknown-syscall policy has them as it has the calls of their own
	{"ipc", callIpc},
	{"alarm", unix.SYS_ALARM},
	{"time", unix.SYS_TIME},
	{"fadvise64", sysFadvise64},
	{"fadvise64_64", sysFadvise64},
	{"sync_file_range", sysSyncFileRange},
	{"memfd_secret", unix.SYS_MEMFD_SECRET},
}

// archNumberedRows are calls with a number and no name in the tables.
var archNumberedRows []numberedRow

// archNarrowPassthrough reports whether call, one of archNarrowRows, passes through: a task loads its own thread-local storage descriptor, which reaches nothing outside it.
func archNarrowPassthrough(call uintptr) bool {
	return call == callSetThreadArea || call == callGetThreadArea
}

// stat32 is i386's struct stat64 (96 bytes).
var stat32 = stat32Layout{total: 96, size: 44, blksize: 52, blocks: 56, times: 64, ino: 88}
