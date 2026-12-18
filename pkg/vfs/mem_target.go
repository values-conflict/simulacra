//go:build linux

// Where a new entry goes when the layer it is made in is an in-memory tree.

package vfs

import (
	"errors"
	"io"
	"os"
	"path"
	"syscall"
	"time"

	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// MemTarget is where an entry that is not there yet is to be made: in the in-memory tree of the mount's topmost writable layer, below a directory that is there for it.
type MemTarget struct {
	Mem    *mem.Backend
	Rel    string    // the path of the entry in the tree
	Mount  *Mount    // the mount whose layer it is
	Parent *Resolved // the directory it is made in, as the guest sees it: its owner and mode say who may make it
	Layer  int       // the index of the tree's layer in the mount
	// Slash is whether the name ended in a slash, which the kernel takes of a directory that is made, and refuses (ENOENT) for anything else that is, and for a file that is opened with O_CREAT (EISDIR).
	Slash bool
}

// CreateTarget finds where the entry at vpath would be made: the mount that holds it must have an in-memory layer as its topmost writable one (EROFS if not: a host directory's writes are not served yet), and the directory it goes in must be there (ENOENT) and be one (ENOTDIR).  A directory that only a lower layer has is made in the tree first, as the lower one is, its owner and mode copied, as an overlay copies a directory up.
func (v *VirtualFS) CreateTarget(vpath string, opts ResolveOpts) (*MemTarget, error) {
	opts.Follow = true
	slash := false
	for len(vpath) > 1 && vpath[len(vpath)-1] == '/' { // the name is what is before the slashes, and the directory it goes in is not it
		vpath, slash = vpath[:len(vpath)-1], true
	}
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
	return &MemTarget{Mem: tree, Rel: rel, Mount: m, Layer: w, Parent: parent, Slash: slash}, nil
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

// MemEntry is an entry that is there, and what a change to it needs to know.  The tree is the one of the mount's topmost writable layer, if that is an in-memory layer; the entry may be the tree's own, or a layer's below it, which changing needs a copy of in the tree first (CopyUpToTree), and removing a whiteout in the tree for.
type MemEntry struct {
	Mem    *mem.Backend
	Rel    string    // the path of the entry in the tree, and in every layer of the mount
	Mount  *Mount    // the mount, whose layer the tree is
	Layer  int       // the index of the tree's layer
	Entry  *Resolved // the entry, as the guest sees it (a symbolic link is not followed unless the resolution was told to)
	Parent *Resolved // the directory it is in, whose owner and mode say who may remove or rename it; nil for the root of a mount
	// InTree is whether the entry is the tree's own.
	InTree bool
	// Below is whether a layer below the tree has an entry of the name too, which removing the tree's alone would uncover.
	Below bool
}

// FindMemEntry finds the entry at vpath (a final symbolic link followed if opts say so), if the mount it is in has an in-memory layer that is the topmost writable one and at or above the layer the entry is of: EROFS if not, and the error of the resolution if it is not there.
func (v *VirtualFS) FindMemEntry(vpath string, opts ResolveOpts) (*MemEntry, error) {
	entry, err := v.Resolve(vpath, opts)
	if err != nil {
		return nil, err
	}
	m := entry.Mount
	if entry.Synthetic || entry.Magic || m == nil {
		return nil, syscall.EROFS
	}
	w := m.WritableIndex()
	if w < 0 || !m.Layers[w].IsMem() || w > entry.Layer {
		return nil, syscall.EROFS
	}
	e := &MemEntry{Mem: m.Layers[w].Mem, Rel: entry.Rel, Mount: m, Layer: w, Entry: entry, InTree: entry.Layer == w}
	e.Below = !e.InTree || m.layerBelowHas(w, entry.Rel)
	// the root of a mount has no directory of the mount to be in
	if entry.Rel != "/" {
		opts.Follow = true
		if e.Parent, err = v.Resolve(path.Dir(vpath), opts); err != nil {
			return nil, err
		}
	}
	return e, nil
}

// layerBelowHas reports whether a layer below the one at index w has an entry at rel that is not a deleted name.
func (m *Mount) layerBelowHas(w int, rel string) bool {
	for _, below := range m.Layers[w+1:] {
		if info, err := below.lstat(rel); err == nil && !isWhiteoutInfo(info) {
			return true
		}
	}
	return false
}

// copyBuffer is the size the data of a file is copied up in.
const copyBuffer = 1 << 20

// CopyUpToTree makes the entry the tree's own, if it is a layer's below it: a directory (with nothing of what is in it, which still shows through), a symbolic link or special file, or a regular file with its data, each with the owner, mode and times the guest sees it with.  The directories it is in are made first.
func (v *VirtualFS) CopyUpToTree(e *MemEntry) error {
	if e.InTree {
		return nil
	}
	r := e.Entry
	if err := v.copyUpDirs(e.Mount, e.Mem, e.Layer, path.Dir(e.Rel)); err != nil {
		return err
	}
	perm := r.Mode & 0o7777
	var err error
	switch r.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		err = e.Mem.Mkdir(e.Rel, perm, r.UID, r.GID)
	case unix.S_IFLNK:
		err = e.Mem.Symlink(r.SymlinkTarget, e.Rel, r.UID, r.GID)
	case unix.S_IFREG:
		err = copyFileUp(e.Mem, e.Rel, r)
	default:
		err = e.Mem.Mknod(e.Rel, r.Mode&(unix.S_IFMT|0o7777), unix.Mkdev(r.RdevMajor(), r.RdevMinor()), r.UID, r.GID)
	}
	if err != nil {
		return err
	}
	if st, serr := r.StatT(); serr == nil {
		atime, mtime := time.Unix(int64(st.Atim.Sec), int64(st.Atim.Nsec)), time.Unix(int64(st.Mtim.Sec), int64(st.Mtim.Nsec))
		e.Mem.Utimens(e.Rel, &atime, &mtime) //nolint:errcheck // the entry was made a moment ago
	}
	e.InTree = true
	return nil
}

// copyFileUp makes the regular file rel in the tree with the data and metadata of r, a file of a layer below.  A file that cannot be copied whole is not left.
func copyFileUp(tree *mem.Backend, rel string, r *Resolved) (err error) {
	// ISOLATION: read of the host file a lower layer holds, to copy it into the tree.
	// Checked against: the supervisor file access rule -- the path is what the VFS resolved.
	// Safe because: it is opened read-only, and only a regular file is copied.
	src, err := os.Open(r.HostPath)
	if err != nil {
		// a file that is empty has nothing to read, which is all that its mode can keep from the supervisor (a lock file that root made, `/etc/.pwd.lock`, is one); one that has data the supervisor may not read is not copied, as the guest could not have read it either
		if !(r.Info.Size() == 0 && (errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM))) {
			return errnoOf(err)
		}
		src = nil
	}
	if src != nil {
		defer src.Close() //nolint:errcheck // read only
	}
	h, _, err := tree.Create(rel, r.Mode&0o7777, r.UID, r.GID, true)
	if err != nil {
		return err
	}
	defer func() {
		h.Close() //nolint:errcheck // nothing can be done about it
		if err != nil {
			tree.Unlink(rel) //nolint:errcheck // the part of it that was copied
		}
	}()
	if src == nil {
		return nil // empty, and made empty
	}
	buf := make([]byte, copyBuffer)
	for off := int64(0); ; {
		n, rerr := src.ReadAt(buf, off)
		if n > 0 {
			if _, werr := h.WriteAt(buf[:n], off); werr != nil {
				return werr
			}
			off += int64(n)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return errnoOf(rerr)
		}
	}
}

// RemoveMemEntry removes the entry from the tree as unlink or rmdir does, and where a layer below has an entry of the name, hides that one with a whiteout (which also stands in for a name that only a layer below has).  A directory has to be empty as the guest sees it, which only the caller can say, since what is in it is the merged listing.
func (v *VirtualFS) RemoveMemEntry(e *MemEntry) error {
	if e.Below {
		if err := v.copyUpDirs(e.Mount, e.Mem, e.Layer, path.Dir(e.Rel)); err != nil {
			return err
		}
		return e.Mem.Whiteout(e.Rel, 0, 0)
	}
	if e.Entry.Mode&unix.S_IFMT == unix.S_IFDIR {
		return e.Mem.Rmdir(e.Rel)
	}
	return e.Mem.Unlink(e.Rel)
}

// MakeOpaqueIfBelow hides what the layers below have of the directory rel, which was just made in the tree where a deleted name of theirs was: its entries are not to show through the new directory.
func (v *VirtualFS) MakeOpaqueIfBelow(m *Mount, tree *mem.Backend, w int, rel string) error {
	if !m.layerBelowHas(w, rel) {
		return nil
	}
	return tree.SetOpaque(rel, true)
}
