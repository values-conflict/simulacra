//go:build linux && arm

// The syscalls only some architectures have: arm keeps the original, path-taking forms that later architectures dropped for their `*at` versions.  Handlers name them here, never as `unix.SYS_*`, so that a handler written for both compiles on both: on an architecture without one it is a number no syscall has, which no `case` or table lookup ever matches.

package ptrace

import "golang.org/x/sys/unix"

// absent is where the numbers that name a call this architecture lacks begin, far above any real syscall number.
const absent = 0x7fff0000

const (
	sysAccess    = unix.SYS_ACCESS
	sysChmod     = unix.SYS_CHMOD
	sysChown     = unix.SYS_CHOWN
	sysCreat     = unix.SYS_CREAT
	sysDup2      = unix.SYS_DUP2
	sysEpollWait = unix.SYS_EPOLL_WAIT
	sysFork      = unix.SYS_FORK
	sysGetrlimit = unix.SYS_UGETRLIMIT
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
	sysSelect    = unix.SYS__NEWSELECT
	sysStat      = unix.SYS_STAT
	sysSymlink   = unix.SYS_SYMLINK
	sysUnlink    = unix.SYS_UNLINK
	sysUselib    = unix.SYS_USELIB
	sysUtime     = absent // arm has only utimes
	sysUtimes    = unix.SYS_UTIMES
	sysVfork     = unix.SYS_VFORK
)
