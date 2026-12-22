//go:build linux && arm64

// The syscalls only some architectures have.  arm64 has none of the original, path-taking forms (only their `*at` versions), so each is a distinct number that no syscall has: a handler that names one never matches it, and no two of them collide in a `case` or a table.  See sysnums_amd64.go.

package ptrace

import "golang.org/x/sys/unix"

// sysGetrlimit is the call that reads a resource limit.
const sysGetrlimit = unix.SYS_GETRLIMIT

// absent is where the numbers that name a call this architecture lacks begin, far above any real syscall number and clear of the x32 bit.
const absent = 0x7fff0000

const (
	sysAccess = absent + iota
	sysChmod
	sysChown
	sysCreat
	sysDup2
	sysEpollWait
	sysFork
	sysFutimesat
	sysGetdents
	sysGetpgrp
	sysLchown
	sysLink
	sysLstat
	sysMkdir
	sysMknod
	sysOpen
	sysPause
	sysPoll
	sysReadlink
	sysRename
	sysRmdir
	sysSelect
	sysStat
	sysSymlink
	sysUnlink
	sysUselib
	sysUtime
	sysUtimes
	sysVfork
	sysPipe
)
