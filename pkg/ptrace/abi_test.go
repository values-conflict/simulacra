//go:build linux

package ptrace

import "testing"

// abiRow is one syscall as the kernel would dispatch on it: the number register's value, the number that makes of it, whether the supervisor has a table for the ABI it entered by, and which.
type abiRow struct {
	name string
	arch uint32
	rax  uint64
	nr   uintptr
	want bool
	abi  abi
}

func TestSupervisedABI(t *testing.T) {
	for _, tt := range abiRows {
		t.Run(tt.name, func(t *testing.T) {
			nr := syscallNumber(tt.rax)
			got, ok := abiOf(tt.arch, nr)
			if nr != tt.nr || ok != tt.want || (ok && got != tt.abi) {
				t.Errorf("%#x: number %#x, supervised %v, ABI %v; want %#x, %v, %v", tt.rax, nr, ok, got, tt.nr, tt.want, tt.abi)
			}
		})
	}
}
