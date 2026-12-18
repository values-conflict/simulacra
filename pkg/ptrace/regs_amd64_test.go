//go:build linux && amd64

package ptrace

import (
	"testing"

	"golang.org/x/sys/unix"
)

// the i386 ABI has its own argument registers, and a 32-bit task has its values in the low halves of them
func TestNarrowArgumentRegisters(t *testing.T) {
	r := ptraceRegs{abi: abiNarrow}
	r.u.Rbx, r.u.Rcx, r.u.Rdx, r.u.Rsi, r.u.Rdi, r.u.Rbp = 1, 2, 3, 4, 5, 6
	for i := range 6 {
		if got := *r.arg(i); got != uint64(i+1) {
			t.Errorf("i386 argument %d = %d, want %d", i, got, i+1)
		}
	}
	n := ptraceRegs{}
	n.u.Rdi, n.u.Rsi, n.u.Rdx, n.u.R10, n.u.R8, n.u.R9 = 1, 2, 3, 4, 5, 6
	for i := range 6 {
		if got := *n.arg(i); got != uint64(i+1) {
			t.Errorf("native argument %d = %d, want %d", i, got, i+1)
		}
	}
}

func TestNarrowResultRegister(t *testing.T) {
	r := ptraceRegs{abi: abiNarrow}
	r.u.Rax = 0xdead_0000_fffffffe
	if got := int64(r.result()); got != -2 {
		t.Errorf("i386 result = %d, want -2", got)
	}
	n := ptraceRegs{}
	n.u.Rax = 0xfffffffe
	if got := int64(n.result()); got != 0xfffffffe {
		t.Errorf("native result of 0xfffffffe = %d, want it untouched", got)
	}
}

func TestImageABI(t *testing.T) {
	r := ptraceRegs{}
	r.u.Cs = 0x33
	if r.imageABI() != abiNative {
		t.Error("a 64-bit code segment is not a 32-bit image")
	}
	r.u.Cs = user32CS
	if r.imageABI() != abiNarrow {
		t.Error("a 32-bit code segment is a 32-bit image")
	}
}

// both of an i386 call's registers are primed with the number: the kernel dispatches on the first, and the instruction that a rewound task runs again reads the second
func TestNarrowSyscallRegisters(t *testing.T) {
	r := ptraceRegs{abi: abiNarrow}
	r.setSyscall(unix.SYS_GETPID)
	if r.u.Orig_rax != 20 || r.u.Rax != 20 {
		t.Errorf("getpid is set as %d, %d, want 20 in both registers", r.u.Orig_rax, r.u.Rax)
	}
}
