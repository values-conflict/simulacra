//go:build linux && !posix_trap && !386 && !arm

package vfs_test

import "golang.org/x/sys/unix"

// the call that gives the three user IDs as 32-bit values
const sysGetresuid = unix.SYS_GETRESUID
