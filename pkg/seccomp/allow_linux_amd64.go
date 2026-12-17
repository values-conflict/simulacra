//go:build linux && amd64

package seccomp

import "golang.org/x/sys/unix"

// arch_prctl sets a thread's FS base, its thread-local storage pointer, and carries no state the simulation virtualizes; other architectures set theirs with a register write and have no such call.
func init() { allow[unix.SYS_ARCH_PRCTL] = nil }
