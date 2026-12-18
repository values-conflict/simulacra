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

// only the last 4095 values of the 32-bit result register are errors: an address above 2GB, which a mapping may well be at, is not
func TestNarrowResult(t *testing.T) {
	tests := []struct {
		name string
		rax  uint64
		want int64
	}{
		{"zero", 0, 0},
		{"a count", 3, 3},
		{"ENOENT", 0xfffffffe, -2},
		{"the last error", 0xfffff001, -4095},
		{"the first value that is not one", 0xfffff000, 0xfffff000},
		{"an address above 2GB", 0xf7a00000, 0xf7a00000},
		{"an address below it", 0x08048000, 0x08048000},
		{"the high half is not the result", 0xdead_0000_0000_0003, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := ptraceRegs{abi: abiNarrow}
			r.u.Rax = tt.rax
			if got := int64(r.result()); got != tt.want {
				t.Errorf("result = %d, want %d", got, tt.want)
			}
		})
	}
	n := ptraceRegs{}
	n.u.Rax = 0xfffffffe
	if got := int64(n.result()); got != 0xfffffffe {
		t.Errorf("native result of 0xfffffffe = %d, want it untouched", got)
	}
}

func TestNarrowNumbers(t *testing.T) {
	for _, row := range narrowRows {
		nr := i386Numbers[row.name]
		if call, ok := narrowCall(nr); !ok || call != row.call {
			t.Errorf("%s: number %d is call %d (%v), want %d", row.name, nr, call, ok, row.call)
		}
		if back, ok := narrowNumber(row.call); !ok {
			t.Errorf("%s: call %d has no i386 number", row.name, row.call)
		} else if got, _ := narrowCall(back); got != row.call {
			t.Errorf("%s: call %d runs as %d, which is call %d", row.name, row.call, back, got)
		}
	}

	r := ptraceRegs{abi: abiNarrow}
	r.setSyscall(unix.SYS_GETPID)
	if r.u.Orig_rax != 20 || r.u.Rax != 20 {
		t.Errorf("getpid is set as %d, %d, want 20 in both registers", r.u.Orig_rax, r.u.Rax)
	}
	if call, ok := r.call(); !ok || call != unix.SYS_GETPID {
		t.Errorf("number 20 is call %d (%v), want getpid", call, ok)
	}
	// a call the i386 table has no number for must never run as another's
	r.setSyscall(unix.SYS_OPEN)
	if r.u.Orig_rax != ^uint64(0) {
		t.Errorf("a call with no i386 number is set as %#x, want -1 (which no table has)", r.u.Orig_rax)
	}
	r.setNr(1000)
	if call, ok := r.call(); ok {
		t.Errorf("number 1000 is call %d, want none", call)
	}

	n := ptraceRegs{}
	n.setSyscall(unix.SYS_OPEN)
	if call, ok := n.call(); !ok || call != unix.SYS_OPEN {
		t.Errorf("native open is call %d (%v)", call, ok)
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
