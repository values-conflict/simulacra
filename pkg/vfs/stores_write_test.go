//go:build linux

package vfs

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/vfs/inode"
	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"github.com/values-conflict/simulacra/pkg/vfs/upper"
)

// storesStore is a Store that fails the parts of a copy-up that its fields say.  It has no other part: a call that the test did not mean to reach is a nil dereference.
type storesStore struct {
	Store
	adopt error
}

func (s storesStore) CopyFile(string, *Resolved) error { return nil }

func (s storesStore) Adopt(string, *inode.ResidualRecord) error { return s.adopt }

// storesCopyUpStore is a Store that has its own way to make an entry the layer's, and fails it.
type storesCopyUpStore struct {
	Store
	err error
}

func (s storesCopyUpStore) CopyUp(string, *Resolved) error { return s.err }

// A store that cannot make an entry its own, or cannot carry over what the entry said besides its owner and mode, says so, and the entry is not taken for the layer's.
func TestStoresCopyUpOfAnEntryThatTheStoreCannotCopy(t *testing.T) {
	v := New()
	regular := &Resolved{Mode: syscall.S_IFREG | 0o644}
	for name, store := range map[string]Store{
		"its own copy": storesCopyUpStore{err: syscall.EIO},
		"what it says": storesStore{adopt: syscall.EIO},
	} {
		e := &WriteEntry{Store: store, Rel: "/f", Entry: regular}
		if err := v.CopyUpEntry(e, false); err != syscall.EIO {
			t.Errorf("CopyUpEntry where %s fails = %v, want EIO", name, err)
		}
		if e.InTree {
			t.Errorf("an entry that could not be copied (%s) is taken for the layer's", name)
		}
	}
}

// What is below the layer is hidden by a deleted name in the tree of an in-memory layer, which has to have a directory to be in: if the directory that the entry was found in is gone from below, there is nowhere to make one, and the removal says why.
func TestStoresRemoveEntryWhoseDirectoryIsGone(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	tv := buildTestVFS(t, lower, "", nil, nil)
	base := tv.V.MountForPath("/")
	tree, err := mem.New(mem.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close() //nolint:errcheck
	base.Layers = append([]Layer{{Mem: tree, Writable: true}}, base.Layers...)

	e, err := tv.V.FindEntry("/dir/inner", ResolveOpts{})
	if err != nil || !e.Below || e.Mem == nil {
		t.Fatalf("FindEntry(/dir/inner) = %+v, %v; want a file of the host's, below the tree", e, err)
	}
	must(t, os.RemoveAll(filepath.Join(lower, "dir")))
	if err := tv.V.RemoveEntry(e); err != syscall.ENOENT {
		t.Errorf("RemoveEntry of a file whose directory is gone from below = %v, want ENOENT", err)
	}
}

// A path through one of the links that /proc has for a task's own files (a descriptor, the working directory) is the kernel's to follow, and is no entry of the layer that a change can be made to: it is read-only, whatever the mount that it is of is.
func TestStoresFindEntryThroughAMagicLink(t *testing.T) {
	host, err := upper.New("/proc")
	if err != nil {
		t.Skipf("no /proc to mount: %v", err)
	}
	v := New()
	v.AddMount(&Mount{FSType: FSTypeProc, Target: "/proc", Layers: []Layer{{Backend: host, Writable: true}}, SupervisorOwned: true})
	opts := ResolveOpts{Follow: true, Self: &Self{TGID: os.Getpid(), TID: os.Getpid()}}
	via := fmt.Sprintf("/proc/%d/cwd", os.Getpid())
	if r, err := v.Resolve(via, opts); err != nil || !r.Magic {
		t.Fatalf("Resolve(%s) = %+v, %v; want a magic link's", via, r, err)
	}
	if e, err := v.FindEntry(via, opts); err != syscall.EROFS {
		t.Errorf("FindEntry(%s) = %+v, %v, want EROFS", via, e, err)
	}
}
