//go:build linux

package simulation

import (
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// a hold on a file of an in-memory tree: the tree, a file in it, and the hold a descriptor of it has
func newHeld(t *testing.T) (*mem.Backend, *MemHold) {
	t.Helper()
	tree, err := mem.New(mem.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tree.Close() })
	h, _, err := tree.Create("/f", 0o600, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	return tree, NewMemHold(h, tree, nil, 0)
}

// held reports whether the hold still has its file open
func held(h *MemHold) bool {
	_, err := h.Handle().Info()
	return err == nil
}

func holdEntry(fd VirtualFD, h *MemHold) FDEntry {
	e := NewPassthroughFDEntry(fd, "/f", 0)
	e.Hold = h
	return e
}

// the file of a hold is let go of when the last descriptor that has it is closed, however the descriptors came to be: dup, fork, a shared table, a table of its own made by exec, a descriptor replaced by an open, and the exit of the last process
func TestMemHoldLivesWhileADescriptorHasIt(t *testing.T) {
	t.Run("dup", func(t *testing.T) {
		sim, p := newTestParent(t)
		_, hold := newHeld(t)
		p.SetFD(7, holdEntry(7, hold))
		sim.CopyFD(p, 7, 8)
		sim.CloseFD(p, 7)
		if !held(hold) {
			t.Fatal("the file was let go of while a copy of the descriptor is open")
		}
		sim.CloseFD(p, 8)
		if held(hold) {
			t.Error("the file outlived its last descriptor")
		}
	})
	t.Run("dup over a copy of the same file", func(t *testing.T) {
		sim, p := newTestParent(t)
		_, hold := newHeld(t)
		p.SetFD(7, holdEntry(7, hold))
		sim.CopyFD(p, 7, 8)
		sim.CopyFD(p, 7, 8) // dup2(7, 8) with 8 the same file already
		sim.CloseFD(p, 7)
		if !held(hold) {
			t.Fatal("the file was let go of while descriptor 8 is open")
		}
		sim.CloseFD(p, 8)
		if held(hold) {
			t.Error("the file outlived its last descriptor")
		}
	})
	t.Run("fork", func(t *testing.T) {
		sim, parent := newTestParent(t)
		_, hold := newHeld(t)
		parent.SetFD(7, holdEntry(7, hold))
		child := childProcess(parent, 0)
		sim.RetainFDs(child, parent)
		sim.CloseFD(parent, 7)
		if !held(hold) {
			t.Fatal("the file was let go of while the child's copy is open")
		}
		sim.ReleaseFDs(child)
		if held(hold) {
			t.Error("the file outlived the last process that had it")
		}
	})
	t.Run("a shared table is one reference", func(t *testing.T) {
		sim, parent := newTestParent(t)
		_, hold := newHeld(t)
		parent.SetFD(7, holdEntry(7, hold))
		thread := childThread(parent, unix.CLONE_FILES)
		sim.RetainFDs(thread, parent)
		sim.ReleaseFDs(thread) // one user of the table is gone, and the other has it
		if !held(hold) {
			t.Fatal("the file was let go of while the table is still in use")
		}
		sim.ReleaseFDs(parent)
		if held(hold) {
			t.Error("the file outlived the last user of its table")
		}
	})
	t.Run("exec gives a table of its own", func(t *testing.T) {
		sim, parent := newTestParent(t)
		_, hold := newHeld(t)
		parent.SetFD(7, holdEntry(7, hold))
		thread := childThread(parent, unix.CLONE_FILES)
		sim.UnshareFDs(thread) // what exec does of a table that is shared
		sim.ReleaseFDs(parent)
		if !held(hold) {
			t.Fatal("the file was let go of while the other table has it")
		}
		sim.ReleaseFDs(thread)
		if held(hold) {
			t.Error("the file outlived its last table")
		}
	})
	t.Run("replaced", func(t *testing.T) {
		sim, p := newTestParent(t)
		_, hold := newHeld(t)
		old := holdEntry(7, hold)
		p.SetFD(7, old)
		sim.ReleaseEntry(old) // an open that gave the number again, since the guest closed it unseen
		if held(hold) {
			t.Error("the file outlived the descriptor that was replaced")
		}
	})
}

// a hold that was never given to a descriptor is let go of by the open that failed
func TestPendingOpenHoldIsLetGo(t *testing.T) {
	_, hold := newHeld(t)
	th := &TracedThread{PendingOpenHold: hold}
	th.ClearPendingOpenState()
	if held(hold) {
		t.Error("the file of an open that failed is still held")
	}
	if th.PendingOpenHold != nil {
		t.Error("the open still has its hold")
	}
	if _, err := hold.Handle().Info(); err != syscall.EBADF {
		t.Errorf("Info of the handle of a hold that was let go of = %v, want EBADF", err)
	}
}
