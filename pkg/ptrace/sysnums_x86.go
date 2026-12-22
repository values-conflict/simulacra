//go:build linux && (amd64 || 386)

// The syscalls only some architectures have: x86-64 keeps the original, path-taking forms that later architectures dropped for their `*at` versions.  Handlers name them here, never as `unix.SYS_*`, so that a handler written for both compiles on both: on an architecture without one it is a number no syscall has, which no `case` or table lookup ever matches.

package ptrace

import "golang.org/x/sys/unix"

const (
	sysAccess    = unix.SYS_ACCESS
	sysChmod     = unix.SYS_CHMOD
	sysChown     = unix.SYS_CHOWN
	sysCreat     = unix.SYS_CREAT
	sysDup2      = unix.SYS_DUP2
	sysEpollWait = unix.SYS_EPOLL_WAIT
	sysFork      = unix.SYS_FORK
	sysGetrlimit = unix.SYS_GETRLIMIT // the old call on i386, which the call that has no limit of 32 bits (ugetrlimit) is not
	sysFutimesat = unix.SYS_FUTIMESAT
	sysGetdents  = unix.SYS_GETDENTS
	sysGetpgrp   = unix.SYS_GETPGRP
	sysLchown    = unix.SYS_LCHOWN
	sysLink      = unix.SYS_LINK
	sysLstat     = unix.SYS_LSTAT
	sysMkdir     = unix.SYS_MKDIR
	sysMknod     = unix.SYS_MKNOD
	sysOpen      = unix.SYS_OPEN
	sysPause     = unix.SYS_PAUSE
	sysPipe      = unix.SYS_PIPE
	sysPoll      = unix.SYS_POLL
	sysReadlink  = unix.SYS_READLINK
	sysRename    = unix.SYS_RENAME
	sysRmdir     = unix.SYS_RMDIR
	sysSelect    = unix.SYS_SELECT
	sysStat      = unix.SYS_STAT
	sysSymlink   = unix.SYS_SYMLINK
	sysUnlink    = unix.SYS_UNLINK
	sysUselib    = unix.SYS_USELIB
	sysUtime     = unix.SYS_UTIME
	sysUtimes    = unix.SYS_UTIMES
	sysVfork     = unix.SYS_VFORK
)
