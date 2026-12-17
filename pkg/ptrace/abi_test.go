//go:build linux

package ptrace

import "testing"

// abiRow is one syscall as the kernel would dispatch on it: the number register's value, the number that makes of it, and whether the supervisor has a table for the ABI it entered by.
type abiRow struct {
	name string
	arch uint32
	rax  uint64
	nr   uintptr
	want bool
}

func TestSupervisedABI(t *testing.T) {
	for _, tt := range abiRows {
		t.Run(tt.name, func(t *testing.T) {
			if nr := syscallNumber(tt.rax); nr != tt.nr || isSupervisedABI(tt.arch, nr) != tt.want {
				t.Errorf("%#x: number %#x, supervised %v; want %#x, %v", tt.rax, nr, isSupervisedABI(tt.arch, nr), tt.nr, tt.want)
			}
		})
	}
}
