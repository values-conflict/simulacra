//go:build linux

package ptrace

import (
	"log/slog"
	"testing"

	"github.com/values-conflict/simulacra/pkg/seccomp"
	"golang.org/x/sys/unix"
)

// every row names a call its 32-bit ABI has, pairs it with the one number and the one native call, and the call runs by the first number given to it
func TestNarrowRows(t *testing.T) {
	for _, row := range narrowRows {
		nr, ok := narrowNumbers[row.name]
		if !ok {
			t.Errorf("%s: the 32-bit ABI has no such call", row.name)
			continue
		}
		if call, ok := narrowCall(nr); !ok || call != row.call {
			t.Errorf("%s: number %d is call %d (%v), want %d", row.name, nr, call, ok, row.call)
		}
		back, ok := narrowNumber(row.call)
		if !ok {
			t.Errorf("%s: call %d has no 32-bit number", row.name, row.call)
			continue
		}
		if got, _ := narrowCall(back); got != row.call {
			t.Errorf("%s: call %d runs as %d, which is call %d", row.name, row.call, back, got)
		}
	}
}

// the numbers a task of a 32-bit ABI is given, and the calls its numbers are read as
func TestNarrowNumbers(t *testing.T) {
	r := ptraceRegs{abi: abiNarrow}
	r.setSyscall(unix.SYS_GETPID)
	if nr := r.nr(); nr != 20 {
		t.Errorf("getpid is set as %d, want 20, which both 32-bit ABIs number it", nr)
	}
	if call, ok := r.call(); !ok || call != unix.SYS_GETPID {
		t.Errorf("number 20 is call %d (%v), want getpid", call, ok)
	}
	// a call the table has no number for must never run as another's
	r.setSyscall(0x7ffc0000) // a call that nothing names
	if nr := r.nr(); nr != ^uint64(0) {
		t.Errorf("a call with no 32-bit number is set as %#x, want -1 (which no table has)", nr)
	}
	r.setNr(1000)
	if call, ok := r.call(); ok {
		t.Errorf("number 1000 is call %d, want none", call)
	}

	if ^uintptr(0)>>32 == 0 {
		return // a 32-bit build has no other ABI, and serves every call by its rows
	}
	n := ptraceRegs{}
	n.setSyscall(unix.SYS_REBOOT)
	if call, ok := n.call(); !ok || call != unix.SYS_REBOOT {
		t.Errorf("native reboot is call %d (%v)", call, ok)
	}
}

// only the last 4095 values of a 32-bit result register are errors: an address above 2GB, which a mapping may well be at, is not
func TestNarrowResult(t *testing.T) {
	tests := []struct {
		name string
		reg  uint64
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
			if got := int64(narrowResult(tt.reg)); got != tt.want {
				t.Errorf("result = %d, want %d", got, tt.want)
			}
		})
	}
}

// absentFromNarrow are the calls that the supervisor serves, or that the allow list names, for which the 32-bit ABIs have no number, each with why: a call that is not in this list and has no row is a call that a 32-bit program is told ENOSYS for where a 64-bit one is served.  A call that is listed and has a row fails too, so that the list does not outlive what it says.
func absentFromNarrow() map[uintptr]string {
	absent := map[uintptr]string{}
	for call, why := range archAbsentFromNarrow {
		absent[call] = why
	}
	return absent
}

func TestEveryCallThatIsServedHasANumberInTheNarrowABIs(t *testing.T) {
	absent := absentFromNarrow()
	served := map[uintptr]string{}
	for call := range handlers {
		served[call] = "a handler"
	}
	for call := range mutations {
		served[call] = "a mutation"
	}
	for call := range refused {
		served[call] = "a refusal"
	}
	for call := range pidSyscalls {
		served[call] = "a translation of IDs"
	}
	for _, call := range seccomp.Calls() {
		served[call] = "the allow list"
	}
	for call, what := range served {
		_, has := callToNarrow[call]
		why, listed := absent[call]
		switch {
		case !has && !listed:
			t.Errorf("call %d (%s) has no number in the 32-bit ABI, and is not listed as absent from it", call, what)
		case has && listed:
			t.Errorf("call %d (%s) has a number in the 32-bit ABI, and is listed as absent from it: %s", call, what, why)
		}
	}
	for call, why := range absent {
		if _, ok := served[call]; !ok {
			t.Errorf("call %d is listed as absent from the 32-bit ABI, and nothing serves it: %s", call, why)
		}
	}
}

// a call that is no call, which the kernel reports for a task that is being killed at the entry of a syscall, is not worth a warning, and a call that has no row is
func TestNoRowLevel(t *testing.T) {
	for nr, want := range map[uintptr]slog.Level{
		uintptr(^uint32(0)): slog.LevelDebug,
		0:                   slog.LevelWarn,
		1000:                slog.LevelWarn,
		0x7fffffff:          slog.LevelWarn,
	} {
		if got := noRowLevel(nr); got != want {
			t.Errorf("noRowLevel(%#x) = %v, want %v", nr, got, want)
		}
	}
}
