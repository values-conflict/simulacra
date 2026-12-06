package simulation

import (
	"testing"

	"golang.org/x/sys/unix"
)

// hosts often refuse unshare(2) outright, as docker's default seccomp profile does, so what a successful one changes is checked here
func TestUnshare(t *testing.T) {
	tests := []struct {
		name   string
		flags  uint64
		shared bool // the fd table, afterwards
	}{
		{"CLONE_FILES", unix.CLONE_FILES, false},
		{"other state", unix.CLONE_SYSVSEM, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sim, parent := newTestParent(t)
			child := childProcess(parent, unix.CLONE_FILES)

			sim.Unshare(child, tt.flags)
			child.fds.entries[7] = fdEntry{hostFD: 7, kind: fdKindReal}

			if _, shared := parent.fds.entries[7]; shared != tt.shared {
				t.Errorf("fd table shared = %t, want %t", shared, tt.shared)
			}
		})
	}
}
