//go:build linux

package mem

import (
	"os"

	"golang.org/x/sys/unix"
)

// newMemFile makes an anonymous shmem file with no path, which the kernel pages like tmpfs's.
func newMemFile() (File, error) {
	fd, err := unix.MemfdCreate("simulacra", unix.MFD_CLOEXEC)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "memfd:simulacra"), nil
}
