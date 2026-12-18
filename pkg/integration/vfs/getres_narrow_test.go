//go:build linux && !posix_trap && (386 || arm)

package vfs_test

import "golang.org/x/sys/unix"

// the call that gives the three user IDs as 32-bit values: the 32-bit forms of the ID calls, since the plain ones there are the 16-bit forms of an older kernel interface, which x/sys's Getresuid still uses and the supervisor leaves unserved (a virtual ID may not fit in them)
const sysGetresuid = unix.SYS_GETRESUID32
