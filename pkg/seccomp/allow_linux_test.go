//go:build linux

package seccomp

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestAllowed(t *testing.T) {
	const futexPrivate = 128
	tests := []struct {
		name string
		nr   uintptr
		args [6]uintptr
		want bool
	}{
		{"unconditional entry", unix.SYS_BRK, [6]uintptr{}, true},
		{"unlisted syscall", unix.SYS_OPENAT, [6]uintptr{}, false},
		{"anonymous mmap", MmapNR, [6]uintptr{3: unix.MAP_PRIVATE | unix.MAP_ANONYMOUS}, true},
		{"file-backed mmap", MmapNR, [6]uintptr{3: unix.MAP_PRIVATE}, false},
		{"private futex wait", unix.SYS_FUTEX, [6]uintptr{1: futexPrivate}, true}, // FUTEX_WAIT is command 0
		{"priority-inheritance futex lock", unix.SYS_FUTEX, [6]uintptr{1: futexPrivate | futexLockPI}, false},
		{"priority-inheritance futex lock 2", unix.SYS_FUTEX, [6]uintptr{1: futexLockPI2}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Allowed(tt.nr, tt.args); got != tt.want {
				t.Errorf("Allowed(%d, %v) = %v, want %v", tt.nr, tt.args, got, tt.want)
			}
		})
	}
}

// madvise is on the passthrough list, but not for the advice that injects memory errors, which work on host pages: leaving it out is what keeps a census built from this table from allowing it.
func TestMadviseThatInjectsMemoryErrorsIsNotAllowed(t *testing.T) {
	for advice, want := range map[uintptr]bool{
		unix.MADV_DONTNEED: true, unix.MADV_WILLNEED: true, unix.MADV_HUGEPAGE: true,
		madvHWPoison: false, madvSoftOffline: false,
	} {
		if got := Allowed(unix.SYS_MADVISE, [6]uintptr{0x1000, 4096, advice}); got != want {
			t.Errorf("Allowed(madvise, advice %d) = %v, want %v", advice, got, want)
		}
	}
}

// Calls lists each call of the allow list once, in order, and every one of them is allowed under some arguments.
func TestCalls(t *testing.T) {
	calls := Calls()
	if len(calls) != len(allow) {
		t.Fatalf("Calls() has %d calls, the allow list %d", len(calls), len(allow))
	}
	for i, nr := range calls {
		if i > 0 && nr <= calls[i-1] {
			t.Errorf("call %d follows call %d", nr, calls[i-1])
		}
		if _, ok := allow[nr]; !ok {
			t.Errorf("call %d is not in the allow list", nr)
		}
	}
}
