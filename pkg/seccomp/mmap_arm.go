//go:build linux && arm

package seccomp

import "golang.org/x/sys/unix"

// MmapNR is the call that maps memory, with its arguments in registers: on arm the plain mmap takes a pointer to them, and mmap2 is the one that matches.
const MmapNR = unix.SYS_MMAP2
