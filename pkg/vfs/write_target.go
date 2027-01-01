//go:build linux

// Where a new entry goes, and what an entry that is changed needs, when the layer they are in is the topmost writable one of a mount: an in-memory tree, or a directory of the host.

package vfs

import (
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// WriteTarget is where an entry that is not there yet is to be made: in the mount's topmost writable layer, below a directory that is there for it.
type WriteTarget struct {
	Store  Store
	Mem    *mem.Backend // the layer's tree, if it is an in-memory layer; nil for a directory of the host
	Rel    string       // the path of the entry in the layer
	Mount  *Mount       // the mount whose layer it is
	Parent *Resolved    // the directory it is made in, as the guest sees it: its owner and mode say who may make it
	Layer  int          // the index of the layer in the mount
	// Slash is whether the name ended in a slash, which the kernel takes of a directory that is made, and refuses (ENOENT) for anything else that is, and for a file that is opened with O_CREAT (EISDIR).
	Slash bool
}

// AfterOpen is what is to be done once the first open of the regular file just made at t has had its way, if there is anything: of a file that a layer with no Residual made with the owner's access (so that the open that made it could use it, as the kernel's own of a file it has just made for the open does), it gives it the mode that the guest asked for (perm), which the host's file is the only one to say.  It is nil where the mode is already what was asked, or a Residual says it.
func (t *WriteTarget) AfterOpen(perm uint32) func() {
	ds, ok := t.Store.(*dirStore)
	if !ok || ds.l.Residual != nil || perm&0o600 == 0o600 || perm&0o7000 != 0 {
		return nil
	}
	return func() { ds.Chmod(t.Rel, perm&0o777) } //nolint:errcheck // the file is the guest's own, made a moment ago: if the host will not, it keeps the owner's access that it was made with
}

// writableLayer is the index of the layer that guest changes to the mount go to, or EROFS: there is none, or the entry or directory they are about is in a layer above it (which is not changed), or it is not a layer that can be changed.
func writableLayer(m *Mount, layer int) (int, error) {
	w := m.WritableIndex()
	if w < 0 || w > layer || m.ReadOnly {
		return 0, syscall.EROFS
	}
	return w, nil
}

// CreateTarget finds where the entry at vpath would be made: the mount that holds it must have a writable layer (EROFS if not), and the directory it goes in must be there (ENOENT) and be one (ENOTDIR).  A directory that only a lower layer has is made in the writable layer first, as the lower one is, its owner and mode copied, as an overlay copies a directory up.
func (v *VirtualFS) CreateTarget(vpath string, opts ResolveOpts) (*WriteTarget, error) {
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
	// the name is made in the directory that was found, which is not where its path says when a link led to it (a layer's tree has no links in the paths it is given)
	vpath = path.Join(parent.VPath, path.Base(vpath))
	m := parent.Mount
	if m != nil && m.DevFS != nil && parent.Synthetic && !parent.Magic { // the synthetic /dev, whose table takes what is made in it
		return &WriteTarget{Store: devStore{m.DevFS}, Rel: pathWithin(m.Target, vpath), Mount: m, Layer: -1, Parent: parent, Slash: slash}, nil
	}
	if m == nil || parent.Synthetic { // coverage exception: an entry that is found has its mount, and a synthetic one is of the devtmpfs, which the case above takes; this keeps an entry of another kind, if one is ever made, from being changed by default
		return nil, syscall.EROFS
	}
	w, err := writableLayer(m, parent.Layer)
	if err != nil {
		return nil, err
	}
	store := v.storeOf(m, w)
	rel := pathWithin(m.Target, vpath)
	if err := v.copyUpDirs(m, store, w, path.Dir(rel)); err != nil {
		return nil, err
	}
	return &WriteTarget{Store: store, Mem: m.Layers[w].Mem, Rel: rel, Mount: m, Layer: w, Parent: parent, Slash: slash}, nil
}

// copyUpDirs makes the directories of rel in layer w where the layers below have them and the layer does not.
func (v *VirtualFS) copyUpDirs(m *Mount, store Store, w int, rel string) error {
	if rel == "/" {
		return nil
	}
	if mode, err := store.Kind(rel); err == nil {
		if !isDirMode(mode) {
			return syscall.ENOTDIR
		}
		return nil
	}
	if err := v.copyUpDirs(m, store, w, path.Dir(rel)); err != nil {
		return err
	}
	hit, err := v.lookupComponent(m, rel)
	if err != nil {
		return err
	}
	if !hit.Info.IsDir() {
		return syscall.ENOTDIR
	}
	if err := store.Mkdir(rel, hit.Mode&0o7777, hit.UID, hit.GID); err != nil {
		if mode, kerr := store.Kind(rel); errors.Is(err, syscall.EEXIST) && kerr == nil && isDirMode(mode) {
			return nil // another task made it first, which is as good
		}
		return err
	}
	return store.Adopt(rel, hit.Rec)
}

// WriteEntry is an entry that is there, and what a change to it needs to know.  The layer is the mount's topmost writable one; the entry may be the layer's own, or one of a layer below it, which changing needs a copy of in the layer first (CopyUpEntry), and removing a whiteout in the layer for.
type WriteEntry struct {
	Store  Store
	Mem    *mem.Backend // the layer's tree, if it is an in-memory layer; nil for a directory of the host
	Rel    string       // the path of the entry in the layer, and in every layer of the mount
	Mount  *Mount       // the mount, whose layer it is
	Layer  int          // the index of the layer
	Entry  *Resolved    // the entry, as the guest sees it (a symbolic link is not followed unless the resolution was told to)
	Parent *Resolved    // the directory it is in, whose owner and mode say who may remove or rename it; nil for the root of a mount
	// InTree is whether the entry is the layer's own.
	InTree bool
	// Below is whether a layer below the writable one has an entry of the name too, which removing the layer's alone would uncover.
	Below bool
}

// FindEntry finds the entry at vpath (a final symbolic link followed if opts say so), if the mount it is in has a writable layer at or above the one the entry is of: EROFS if not, and the error of the resolution if it is not there.
func (v *VirtualFS) FindEntry(vpath string, opts ResolveOpts) (*WriteEntry, error) {
	entry, err := v.Resolve(vpath, opts)
	if err != nil {
		return nil, err
	}
	m := entry.Mount
	if entry.Synthetic && m != nil && m.DevFS != nil && !entry.Magic {
		return v.findDevEntry(entry, vpath, opts)
	}
	if entry.Synthetic || entry.Magic || m == nil { // a /proc link that the kernel follows is no entry of a layer, and nor is a synthetic one of another kind than /dev's, or one with no mount, which are not made
		return nil, syscall.EROFS
	}
	w, err := writableLayer(m, entry.Layer)
	if err != nil {
		return nil, err
	}
	e := &WriteEntry{Store: v.storeOf(m, w), Mem: m.Layers[w].Mem, Rel: entry.Rel, Mount: m, Layer: w, Entry: entry, InTree: entry.Layer == w}
	e.Below = !e.InTree || m.layerBelowHas(w, entry.Rel)
	// the root of a mount has no directory of the mount to be in
	if entry.Rel != "/" {
		opts.Follow = true
		if e.Parent, err = v.Resolve(path.Dir(vpath), opts); err != nil { // coverage exception: the entry in it was found a moment ago
			return nil, err
		}
	}
	return e, nil
}

// findDevEntry is FindEntry of an entry of the synthetic /dev: one that the table has is its own, and one that a default has is below it.
func (v *VirtualFS) findDevEntry(entry *Resolved, vpath string, opts ResolveOpts) (*WriteEntry, error) {
	m := entry.Mount
	rel := pathWithin(m.Target, entry.VPath)
	name := devName(rel)
	_, isDefault := devDefaults[name]
	e := &WriteEntry{Store: devStore{m.DevFS}, Rel: rel, Mount: m, Layer: -1, Entry: entry, InTree: m.DevFS.hasEntry(name), Below: isDefault}
	if rel != "/" {
		opts.Follow = true
		var err error
		if e.Parent, err = v.Resolve(path.Dir(vpath), opts); err != nil { // coverage exception: the entry in it was found a moment ago
			return nil, err
		}
	}
	return e, nil
}

// layerBelowHas reports whether a layer below the one at index w has an entry at rel that is not a deleted name.
func (m *Mount) layerBelowHas(w int, rel string) bool {
	for _, below := range m.Layers[w+1:] {
		if whitedOut(below, rel) {
			return false // what this layer hides is not there for the ones under it
		}
		if info, err := below.lstat(rel); err == nil && !isWhiteoutInfo(info) {
			return true
		}
	}
	return false
}

// copyBuffer is the size the data of a file is copied up in.
const copyBuffer = 1 << 20

// CopyUpEntry makes the entry the layer's own, if it is a layer's below it: a directory (with nothing of what is in it, which still shows through), a symbolic link or special file, or a regular file with its data, each with the owner, mode and times the guest sees it with.  The directories it is in are made first.  A change that only the Residual of a directory layer keeps (a mode, an owner, an attribute) is made with metadataOnly, which leaves the data of a file where it is.
func (v *VirtualFS) CopyUpEntry(e *WriteEntry, metadataOnly bool) error {
	if e.InTree || metadataOnly && e.Mem == nil {
		return nil
	}
	r := e.Entry
	if err := v.copyUpDirs(e.Mount, e.Store, e.Layer, path.Dir(e.Rel)); err != nil {
		return err
	}
	if cu, ok := e.Store.(interface {
		CopyUp(rel string, r *Resolved) error
	}); ok { // a store that has its own way to make an entry its own
		if err := cu.CopyUp(e.Rel, r); err != nil {
			return err
		}
		e.InTree = true
		return nil
	}
	perm := r.Mode & 0o7777
	var err error
	switch r.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		err = e.Store.Mkdir(e.Rel, perm, r.UID, r.GID)
	case unix.S_IFLNK:
		err = e.Store.Symlink(r.SymlinkTarget, e.Rel, r.UID, r.GID)
	case unix.S_IFREG:
		err = e.Store.CopyFile(e.Rel, r)
	default:
		err = e.Store.Mknod(e.Rel, r.Mode&(unix.S_IFMT|0o7777), unix.Mkdev(r.RdevMajor(), r.RdevMinor()), r.UID, r.GID)
	}
	if err != nil {
		return err
	}
	if err := e.Store.Adopt(e.Rel, r.Record); err != nil {
		return err
	}
	if st, serr := r.StatT(); serr == nil {
		atime, mtime := time.Unix(int64(st.Atim.Sec), int64(st.Atim.Nsec)), time.Unix(int64(st.Mtim.Sec), int64(st.Mtim.Nsec))
		e.Store.Utimens(e.Rel, &atime, &mtime) //nolint:errcheck // the entry was made a moment ago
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

// RemoveEntry removes the entry from the layer as unlink or rmdir does, and where a layer below has an entry of the name, hides that one with a whiteout (which also stands in for a name that only a layer below has).  A directory has to be empty as the guest sees it, which only the caller can say, since what is in it is the merged listing.
func (v *VirtualFS) RemoveEntry(e *WriteEntry) error {
	if e.Below {
		if e.Mem != nil { // a tree's whiteout is a node of its own, which has to have a directory to be in
			if err := v.copyUpDirs(e.Mount, e.Store, e.Layer, path.Dir(e.Rel)); err != nil {
				return err
			}
		}
		return e.Store.Whiteout(e.Rel, 0, 0)
	}
	if e.Entry.Mode&unix.S_IFMT == unix.S_IFDIR {
		return e.Store.Rmdir(e.Rel)
	}
	return e.Store.Unlink(e.Rel)
}

// MakeOpaqueIfBelow hides what the layers below have of the directory rel, which was just made in the layer where a deleted name of theirs was: its entries are not to show through the new directory.
func (v *VirtualFS) MakeOpaqueIfBelow(m *Mount, store Store, w int, rel string) error {
	if !m.layerBelowHas(w, rel) {
		return nil
	}
	return store.SetOpaque(rel, true)
}

// CreationPath is where a file that an open with O_CREAT makes at vpath is: vpath itself, unless its last name is a symbolic link, which the open follows (to a name that is not there, since the open found nothing), and so on along the links it leads to (ELOOP after as many as the resolver follows).  The path is an absolute one of the guest's view, which CreateTarget takes.
func (v *VirtualFS) CreationPath(vpath string, opts ResolveOpts) (string, error) {
	opts.Follow = false
	for hops := maxSymlinkHops; hops >= 0; hops-- {
		r, err := v.Resolve(vpath, opts)
		if err != nil || !r.IsSymlink {
			return vpath, nil // not there, or not a link: the name is the file's
		}
		if vpath, err = opts.Limits.link(joinSymlinkTarget(r, r.SymlinkTarget), r.SymlinkTarget, ""); err != nil {
			return "", err
		}
	}
	return "", syscall.ELOOP
}

// DirLayerOf says which directory layer of the host a path that the host's kernel gives for a file (a descriptor's link in /proc) is in, if it is in one that guests change: the mount, and the path of the file in the layer.  A path that is no file of one (the host's own, or a file of a layer that is below) is not found.  A file that is gone says so by the " (deleted)" the kernel puts after its last path, which is taken off.
func (v *VirtualFS) DirLayerOf(hostPath string) (m *Mount, rel string, deleted, ok bool) {
	deleted = strings.HasSuffix(hostPath, " (deleted)")
	hostPath = strings.TrimSuffix(hostPath, " (deleted)")
	for _, m := range v.Mounts() {
		w := m.WritableIndex()
		if w < 0 || m.Layers[w].Backend == nil {
			continue
		}
		dir := strings.TrimSuffix(m.Layers[w].Backend.Dir(), "/")
		if hostPath == dir || strings.HasPrefix(hostPath, dir+"/") {
			rel = strings.TrimPrefix(hostPath, dir)
			if rel == "" {
				rel = "/"
			}
			return m, rel, deleted, true
		}
	}
	return nil, "", false, false
}

// VirtualPathOfHost is the path that the guest sees the file of the host's by, if a layer of a mount is a directory that holds it: the one of the layers whose directory is the longest that the path is in, as the file a program has mapped is named to the guest.  A path the kernel says of a file that is gone (" (deleted)" after it) is taken as it is, and the guest's has the same after it.  A file that no layer has is not found.
func (v *VirtualFS) VirtualPathOfHost(hostPath string) (string, bool) {
	deleted := ""
	if p, ok := strings.CutSuffix(hostPath, " (deleted)"); ok {
		hostPath, deleted = p, " (deleted)"
	}
	var best string
	bestLen := -1
	for _, m := range v.Mounts() {
		for _, l := range m.Layers {
			if l.Backend == nil {
				continue // a tree of memory: its files are not the host's
			}
			dir := strings.TrimSuffix(l.Backend.Dir(), "/")
			if hostPath != dir && !strings.HasPrefix(hostPath, dir+"/") || len(dir) <= bestLen {
				continue
			}
			rel := strings.TrimPrefix(hostPath, dir)
			if rel == "" {
				rel = "/"
			}
			best, bestLen = path.Clean(mountVPath(m, rel)), len(dir)
		}
	}
	if bestLen < 0 {
		return "", false
	}
	return best + deleted, true
}

// VPathOfRel is the path of the guest's view for the path rel in a layer of the mount m.
func VPathOfRel(m *Mount, rel string) string { return path.Clean(mountVPath(m, rel)) }
