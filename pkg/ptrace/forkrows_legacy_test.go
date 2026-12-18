//go:build linux && (amd64 || 386 || arm)

package ptrace

import "golang.org/x/sys/unix"

// forkFamilyRows are the syscalls that take no flags, which only some architectures have: fork and vfork ignore what their first argument register holds.
var forkFamilyRows = []cloneRow{
	{"fork ignores its first argument", unix.SYS_FORK, unix.CLONE_FILES, 0},
	{"vfork ignores its first argument", unix.SYS_VFORK, unix.CLONE_THREAD, 0},
}
