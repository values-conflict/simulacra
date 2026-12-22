//go:build linux && arm

package ptrace

import "golang.org/x/sys/unix"

// sysFadvise64 and sysSyncFileRange are the calls that advise on a file and that sync a range of it, which arm has with its arguments in the order that its registers pair 64-bit values by.
const (
	sysFadvise64     = unix.SYS_ARM_FADVISE64_64
	sysSyncFileRange = unix.SYS_ARM_SYNC_FILE_RANGE
)
