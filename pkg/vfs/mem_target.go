//go:build linux

// Where a new entry goes when the layer it is made in is an in-memory tree.

package vfs

import (
	"path"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// MemTarget is where an entry that is not there yet is to be made: in the in-memory tree of the mount's topmost writable layer, below a directory that is there for it.
type MemTarget struct {
	Mem    *mem.Backend
	Rel    string    // the path of the entry in the tree
	Mount  *Mount    // the mount whose layer it is
	Parent *Resolved // the directory it is made in, as the guest sees it: its owner and mode say who may make it
}

// CreateTarget finds where the entry at vpath would be made: the mount that holds it must have an in-memory layer as its topmost writable one (EROFS if not: a host directory's writes are not served yet), and the directory it goes in must be there (ENOENT) and be one (ENOTDIR).  A directory that only a lower layer has is made in the tree first, as the lower one is, its owner and mode copied, as an overlay copies a directory up.
func (v *VirtualFS) CreateTarget(vpath string, opts ResolveOpts) (*MemTarget, error) {
	opts.Follow = true
	parent, err := v.Resolve(path.Dir(vpath), opts)
	if err != nil {
		return nil, err
	}
	if parent.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, syscall.ENOTDIR
	}
	m := parent.Mount
	if m == nil || parent.Synthetic {
		return nil, syscall.EROFS
	}
	w := m.WritableIndex()
	if w < 0 || !m.Layers[w].IsMem() || w > parent.Layer {
		return nil, syscall.EROFS
	}
	tree := m.Layers[w].Mem
	rel := pathWithin(m.Target, vpath)
	if err := v.copyUpDirs(m, tree, w, path.Dir(rel)); err != nil {
		return nil, err
	}
	return &MemTarget{Mem: tree, Rel: rel, Mount: m, Parent: parent}, nil
}

// copyUpDirs makes the directories of rel in the tree of layer w where the layers below have them and the tree does not.
func (v *VirtualFS) copyUpDirs(m *Mount, tree *mem.Backend, w int, rel string) error {
	if rel == "/" {
		return nil
	}
	if info, err := tree.Lstat(rel); err == nil {
		if !info.IsDir() {
			return syscall.ENOTDIR
		}
		return nil
	}
	if err := v.copyUpDirs(m, tree, w, path.Dir(rel)); err != nil {
		return err
	}
	hit, err := v.lookupComponent(m, rel)
	if err != nil {
		return err
	}
	if !hit.Info.IsDir() {
		return syscall.ENOTDIR
	}
	return tree.Mkdir(rel, hit.Mode&0o7777, hit.UID, hit.GID)
}
