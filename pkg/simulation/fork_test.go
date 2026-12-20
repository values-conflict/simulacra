package simulation

import (
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func newTestParent(t *testing.T) (*Simulation, *Process) {
	t.Helper()
	sim, err := NewSimulation(Config{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	rlimits := &SharedRlimits{}
	rlimits.Set(unix.RLIMIT_NOFILE, unix.Rlimit{Cur: 1000, Max: 2000})
	vpid, err := sim.RootPIDNS.AllocPID()
	if err != nil {
		t.Fatal(err)
	}
	p := NewProcess(100, 100, vpid, sim.RootPIDNS, rlimits, &SharedCreds{VirtualEUID: 1000, VirtualGroups: []uint32{1000}})
	sim.AddProcess(100, p)
	return sim, p
}

func TestCloneInheritance(t *testing.T) {
	const thread = unix.CLONE_THREAD | unix.CLONE_SIGHAND | unix.CLONE_VM
	tests := []struct {
		name        string
		flags       uint64
		newChild    func(parent *Process, flags uint64) *Process
		sharedState bool // credentials and rlimits
		sharedFDs   bool
	}{
		{"fork", 0, childProcess, false, false},
		{"clone with CLONE_FILES", unix.CLONE_FILES, childProcess, false, true},
		{"pthread", thread | unix.CLONE_FILES, childThread, true, true},
		{"thread without CLONE_FILES", thread, childThread, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, parent := newTestParent(t)
			child := tt.newChild(parent, tt.flags)

			// a change made through the child is visible to the parent only when the state is shared
			child.creds.VirtualEUID = 0
			child.SetRlimit(unix.RLIMIT_NOFILE, unix.Rlimit{Cur: 1, Max: 2})
			child.creds.VirtualGroups[0] = 0
			child.SetFD(7, NewPassthroughFDEntry(7, "/x", 0))

			if got := parent.creds.VirtualEUID == 0; got != tt.sharedState {
				t.Errorf("credentials shared = %v, want %v", got, tt.sharedState)
			}
			if got := parent.creds.VirtualGroups[0] == 0; got != tt.sharedState {
				t.Errorf("supplementary groups shared = %v, want %v", got, tt.sharedState)
			}
			if got := parent.GetRlimit(unix.RLIMIT_NOFILE).Cur == 1; got != tt.sharedState {
				t.Errorf("rlimits shared = %v, want %v", got, tt.sharedState)
			}
			if _, got := parent.fds.entries[7]; got != tt.sharedFDs {
				t.Errorf("fd table shared = %v, want %v", got, tt.sharedFDs)
			}
			if _, ok := child.fds.entries[2]; !ok {
				t.Errorf("child did not inherit the parent's fd 2")
			}
		})
	}
}

func childProcess(parent *Process, flags uint64) *Process {
	return NewChildProcess(200, parent, 2, flags)
}

func childThread(parent *Process, flags uint64) *Process {
	return NewThreadEntry(200, parent, 2, flags)
}

// a listing cursor lives until every descriptor referring to it is closed, in whichever process
func TestForkRetainsDirCursors(t *testing.T) {
	tests := []struct {
		name       string
		flags      uint64
		references int // descriptors naming the cursor after the fork
	}{
		{"copied table", 0, 2},
		{"shared table", unix.CLONE_FILES, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sim, parent := newTestParent(t)
			key := sim.AllocateDirCursor(nil)
			parent.SetFD(7, NewPassthroughFDEntry(7, "/x", key))
			sim.RetainFDs(childProcess(parent, tt.flags), parent)

			for range tt.references {
				if sim.DirCursorFor(key) == nil {
					t.Fatal("cursor reclaimed while a descriptor still refers to it")
				}
				sim.ReleaseDirCursor(key)
			}
			if sim.DirCursorFor(key) != nil {
				t.Error("cursor outlived its last descriptor")
			}
		})
	}
}

// a zombie leaves the process table before its parent reaps it, and must stay translatable until then
func TestWaitableChildOutlivesProcess(t *testing.T) {
	sim, parent := newTestParent(t)
	child := NewChildProcess(200, parent, 2, 0)
	sim.AddProcess(200, child)
	sim.RemoveProcess(200, child, syscall.Rusage{})

	ns := sim.RootPIDNS
	if hostPID, ok := ns.WaitableHostPID(2); !ok || hostPID != 200 {
		t.Fatalf("WaitableHostPID(2) = %d, %v; want 200, true", hostPID, ok)
	}
	if vpid, ok := ns.WaitableVirtualPID(200); !ok || vpid != 2 {
		t.Fatalf("WaitableVirtualPID(200) = %d, %v; want 2, true", vpid, ok)
	}
	ns.Reaped(200)
	if _, ok := ns.WaitableHostPID(2); ok {
		t.Error("reaped child is still translatable by virtual PID")
	}
	if _, ok := ns.WaitableVirtualPID(200); ok {
		t.Error("reaped child is still translatable by host PID")
	}
}

func TestWaitableChildDroppedWithParent(t *testing.T) {
	sim, parent := newTestParent(t)
	sim.AddProcess(200, NewChildProcess(200, parent, 2, 0))
	sim.RemoveProcess(100, parent, syscall.Rusage{})
	if _, ok := sim.RootPIDNS.WaitableHostPID(2); ok {
		t.Error("child of an exited parent is still waitable")
	}
}

func TestWaitableHostPIDReuse(t *testing.T) {
	sim, parent := newTestParent(t)
	NewChildProcess(200, parent, 2, 0)
	NewChildProcess(200, parent, 3, 0) // the host recycled the PID
	if _, ok := sim.RootPIDNS.WaitableHostPID(2); ok {
		t.Error("stale virtual PID still maps to a reused host PID")
	}
	if vpid, _ := sim.RootPIDNS.WaitableVirtualPID(200); vpid != 3 {
		t.Errorf("WaitableVirtualPID(200) = %d, want 3", vpid)
	}
}
