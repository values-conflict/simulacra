package simulation

import (
	"testing"

	"golang.org/x/sys/unix"
)

// hosts often refuse unshare(2) outright, as docker's default seccomp profile does, so what a successful one changes is checked here
func TestUnshare(t *testing.T) {
	tests := []struct {
		name      string
		flags     uint64
		sharedFDs bool // afterwards
		sharedCWD bool
	}{
		{"CLONE_FILES", unix.CLONE_FILES, false, true},
		{"CLONE_FS", unix.CLONE_FS, true, false},
		{"both", unix.CLONE_FILES | unix.CLONE_FS, false, false},
		{"other state", unix.CLONE_SYSVSEM, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sim, parent := newTestParent(t)
			child := childProcess(parent, unix.CLONE_FILES|unix.CLONE_FS)

			sim.Unshare(child, tt.flags)
			child.SetFD(7, FDEntry{})
			child.SetCWD("/moved")

			if _, shared := parent.GetFD(7); shared != tt.sharedFDs {
				t.Errorf("fd table shared = %t, want %t", shared, tt.sharedFDs)
			}
			if shared := parent.CWD() == "/moved"; shared != tt.sharedCWD {
				t.Errorf("working directory shared = %t, want %t", shared, tt.sharedCWD)
			}
		})
	}
}

// sharing a working directory depends on CLONE_FS alone, whether the new task is a thread or a process
func TestCloneSharesDirectoryUnderCloneFS(t *testing.T) {
	const thread = unix.CLONE_THREAD | unix.CLONE_SIGHAND | unix.CLONE_VM
	tests := []struct {
		name     string
		flags    uint64
		newChild func(parent *Process, flags uint64) *Process
		shared   bool
	}{
		{"fork", 0, childProcess, false},
		{"process with CLONE_FS", unix.CLONE_FS, childProcess, true},
		{"pthread", thread | unix.CLONE_FS, childThread, true},
		{"thread without CLONE_FS", thread, childThread, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, parent := newTestParent(t)
			parent.SetCWD("/before")
			child := tt.newChild(parent, tt.flags)
			if got := child.CWD(); got != "/before" {
				t.Errorf("child starts in %q, want the parent's directory", got)
			}
			child.SetCWD("/moved")
			if shared := parent.CWD() == "/moved"; shared != tt.shared {
				t.Errorf("working directory shared = %t, want %t", shared, tt.shared)
			}
		})
	}
}
