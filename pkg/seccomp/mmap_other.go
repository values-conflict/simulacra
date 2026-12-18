//go:build linux && !arm

package seccomp

import "golang.org/x/sys/unix"

// MmapNR is the call that maps memory, with its arguments in registers.
const MmapNR = unix.SYS_MMAP
