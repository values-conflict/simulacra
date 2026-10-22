//go:build linux

package ptrace

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

// a path may end just short of unmapped memory, as the last argument on the stack of a process with a small environment does
func TestReadPath(t *testing.T) {
	const mapped = 2 * pageSize // guest memory is [pageSize, pageSize+mapped)
	memory := []byte(strings.Repeat("a", mapped))
	read := func(addr uintptr, buf []byte) error {
		if addr < pageSize || addr+uintptr(len(buf)) > pageSize+mapped {
			return errors.New("unmapped")
		}
		copy(buf, memory[addr-pageSize:])
		return nil
	}
	end := uintptr(pageSize + mapped)
	copy(memory[mapped-len("/last\x00"):], "/last\x00")
	copy(memory[pageSize-3:], "/across\x00")

	tests := []struct {
		name  string
		addr  uintptr
		want  string
		errno syscall.Errno
	}{
		{"ends at the last mapped byte", end - 6, "/last", 0},
		{"crosses a page", 2*pageSize - 3, "/across", 0},
		{"null", 0, "", syscall.EFAULT},
		{"unmapped", end, "", syscall.EFAULT},
		{"no terminator within PATH_MAX", pageSize, "", syscall.ENAMETOOLONG}, // the next NUL is further than that
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, errno := readPath(read, tt.addr)
			if got != tt.want || errno != tt.errno {
				t.Errorf("readPath(%#x) = %q, %v; want %q, %v", tt.addr, got, errno, tt.want, tt.errno)
			}
		})
	}
}
