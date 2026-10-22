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

func TestSetIDKeeps(t *testing.T) {
	// as left by running a set-user-ID root program as user 1000
	creds := &SharedCreds{VirtualRUID: 1000, VirtualEUID: 0, VirtualSUID: 0, VirtualRGID: 5, VirtualEGID: 5, VirtualSGID: 5, VirtualGroups: []uint32{4, 20}}
	const keep = KeepID
	tests := []struct {
		name string
		got  bool
		kept bool
	}{
		{"setuid to the effective ID would move the real one", creds.SetuidKeeps(0), false},
		{"setuid to the real ID would move the effective one", creds.SetuidKeeps(1000), false},
		{"setgid to the only group ID", creds.SetgidKeeps(5), true},
		{"setgid to another", creds.SetgidKeeps(6), false},
		{"setreuid of nothing", creds.SetreuidKeeps(keep, keep), true},
		{"setreuid of the effective ID alone", creds.SetreuidKeeps(keep, 0), true},
		{"setreuid naming the real ID, saved already effective", creds.SetreuidKeeps(1000, keep), true},
		{"setreuid changing the effective ID", creds.SetreuidKeeps(keep, 1000), false},
		{"setregid as it is", creds.SetregidKeeps(5, 5), true},
		{"setresuid as it is", creds.SetresuidKeeps(1000, 0, 0), true},
		{"setresuid dropping the saved ID", creds.SetresuidKeeps(keep, keep, 1000), false},
		{"setresgid as it is", creds.SetresgidKeeps(5, keep, 5), true},
		{"setgroups reordered", creds.SetgroupsKeeps([]uint32{20, 4}), true},
		{"setgroups dropping one", creds.SetgroupsKeeps([]uint32{4}), false},
		{"setreuid that would move the saved ID", (&SharedCreds{VirtualRUID: 1, VirtualEUID: 1, VirtualSUID: 2}).SetreuidKeeps(1, keep), false},
	}
	for _, tt := range tests {
		if tt.got != tt.kept {
			t.Errorf("%s: kept = %t, want %t", tt.name, tt.got, tt.kept)
		}
	}
}
