//go:build linux && !arm

package ptrace

import "golang.org/x/sys/unix"

// sysFadvise64 and sysSyncFileRange are the calls that advise on a file and that sync a range of it.
const (
	sysFadvise64     = unix.SYS_FADVISE64
	sysSyncFileRange = unix.SYS_SYNC_FILE_RANGE
)
