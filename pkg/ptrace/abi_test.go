//go:build linux

package ptrace

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestSupervisedABI(t *testing.T) {
	tests := []struct {
		name string
		arch uint32
		rax  uint64
		nr   uintptr
		want bool
	}{
		{"native", unix.AUDIT_ARCH_X86_64, unix.SYS_OPEN, unix.SYS_OPEN, true},
		{"high bits are not part of the number", unix.AUDIT_ARCH_X86_64, 1<<32 | unix.SYS_OPEN, unix.SYS_OPEN, true},
		{"i386 entry", unix.AUDIT_ARCH_I386, 5, 5, false},
		{"x32", unix.AUDIT_ARCH_X86_64, x32SyscallBit | 2, x32SyscallBit | 2, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if nr := syscallNumber(tt.rax); nr != tt.nr || isSupervisedABI(tt.arch, nr) != tt.want {
				t.Errorf("%#x: number %#x, supervised %v; want %#x, %v", tt.rax, nr, isSupervisedABI(tt.arch, nr), tt.nr, tt.want)
			}
		})
	}
}
