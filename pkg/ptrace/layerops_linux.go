//go:build linux

// The changes a guest makes to the writable layer of a mount by path, whether it is the tree of an in-memory layer or a directory of the host: making and removing entries, renaming and linking them, and changing their attributes.  What each syscall asks for is read from its arguments in layerops_args_linux.go into a layerOp; this decides what the filesystem does about it, as a function of the virtual filesystem and the caller's credentials alone, so that it is the same for every ABI and can be tested without a guest.  What the layer then does is its Store's (pkg/vfs/store.go).
//
// The rules are the kernel's for a filesystem of its own: who may make or remove an entry (write and search on the directory it is in, and the sticky bit), who may change the attributes of a file (its owner, or root), and the answers for what cannot be done.  An entry of a layer below the writable one is changed by what the Store does for it (a whiteout for removing it, a copy or a record for changing it); a mount with no writable layer is not handled, and its changes are refused as a read-only tree's are.

package ptrace

import (
	"os"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// opKind is which change an op is.
type opKind int

const (
	opMkdir opKind = iota
	opMknod
	opSymlink
	opLink
	opUnlink
	opRmdir
	opRename
	opChmod
	opChown
	opUtimens
	opTruncate
	opSetxattr
	opRemovexattr
	opLinkHeld // a name for a file that a descriptor holds
)

// layerOp is a change to the tree, as the syscall that asks for it says: the paths in the guest's view, and what is to be done.
type layerOp struct {
	kind   opKind
	path   string // what is changed or made, or for a link, rename, the new name's counterpart: the old name
	path2  string // for a link or rename, the new name
	follow bool   // a final symbolic link of path is followed (of path2 never is)

	mode     uint32       // the permissions of what is made, or the new ones of a chmod, or the type and permissions of a mknod
	dev      uint64       // the device number of a mknod
	target   string       // the target of a symbolic link
	uid, gid uint32       // the new owner and group of a chown, ^0 for no change
	flags    uint32       // the flags of a rename or setxattr
	length   int64        // the new size of a truncate
	times    []*time.Time // the new access and modification times of a utimens, nil for now, or for no change where omit says so
	omit     [2]bool
	invalid  bool   // the times of a utimens have a fraction that is no fraction of a second, which the kernel says once it has found the file
	name     string // the extended attribute
	value    []byte

	held     *mem.Handle // the file that a link of opLinkHeld is a name for, and the tree it is in
	heldTree *mem.Backend

	newFIFO func() (string, error) // makes the real FIFO behind the FIFO of a mknod, if there is to be one

	busy func(*vfs.Resolved) bool // whether a task runs the file, which then may not be truncated (nil: none does)
}

const utimeNow, utimeOmit = (1 << 30) - 1, (1 << 30) - 2

// serveLayerOp does op for a guest with credentials creds and file creation mask umask, in the tree of the mount that holds it.  handled is false where the path is not in one, which is left to be refused as a read-only tree is; otherwise errno is how it went.
func serveLayerOp(v *vfs.VirtualFS, opts vfs.ResolveOpts, umask uint32, op layerOp) (handled bool, errno syscall.Errno) {
	creds := opts.Creds
	opts.Follow = op.follow
	if errno := dotName(v, opts, op); errno != 0 {
		return true, errno
	}
	switch op.kind {
	case opMkdir, opMknod, opSymlink:
		return makeEntry(v, opts, umask, op)
	case opLink:
		return linkEntry(v, opts, op)
	case opLinkHeld:
		return linkHeld(v, opts, op)
	case opUnlink, opRmdir:
		return removeEntry(v, opts, op)
	case opRename:
		return renameEntry(v, opts, op)
	}
	// the rest change what is there
	e, err := v.FindEntry(op.path, opts)
	if err != nil {
		return err != syscall.EROFS, errnoOf(err)
	}
	// the entry is the layer's own before it is changed: a copy is made of one that is a layer's below
	own := func(metadataOnly bool) syscall.Errno { return errnoOf(v.CopyUpEntry(e, metadataOnly)) }
	errno, handled = changeAttributes(creds, e.Entry, pathTarget{e.Store, e.Rel}, own, op)
	return handled, errno
}

// setIDBits is the setuid and setgid bits of mode that a write, a truncate or a change of owner takes away from a file: the setuid bit always, and the setgid bit if the group may execute the file (without that it marks a file for locking).
func setIDBits(mode uint32) uint32 {
	kill := mode & unix.S_ISUID
	if mode&(unix.S_ISGID|unix.S_IXGRP) == unix.S_ISGID|unix.S_IXGRP {
		kill |= unix.S_ISGID
	}
	return kill
}

// dropSetID takes the setuid and setgid bits from the regular file r, which a task that may not keep them opens to write: the kernel does it at the write, which the supervisor does not see (the guest's own kernel does the writes, on a descriptor it holds), so it is done at the open.  A program that opens a file to write and never does loses the bits it should have kept, which none does that is known.  Nothing is done for a file that is not in a layer that guests change, which the open is refused for.
func dropSetID(v *vfs.VirtualFS, opts vfs.ResolveOpts, r *vfs.Resolved) {
	kill := setIDBits(r.Mode)
	if kill == 0 || r.Mode&unix.S_IFMT != unix.S_IFREG || opts.Creds.Capable(unix.CAP_FSETID) {
		return
	}
	opts.Follow = true
	e, err := v.FindEntry(r.VPath, opts)
	if err != nil || v.CopyUpEntry(e, true) != nil { // coverage exception: the open found the file a moment ago, and the copy is of its record alone, which only a task that removes the file in between, or the disk, can fail
		return
	}
	e.Store.Chmod(e.Rel, r.Mode&0o7777&^kill) //nolint:errcheck // the open goes on, with what is there
}

// dotName is what the kernel says of a name that is made, removed or moved, when its last part is "." or ".." (which name no entry of a directory), once the directory before it is found: the names that are made are there already, a directory with such a name is not removed (EINVAL for ".", ENOTEMPTY for ".."), nothing else is removed under it (EISDIR), and neither is moved (EBUSY).
func dotName(v *vfs.VirtualFS, opts vfs.ResolveOpts, op layerOp) syscall.Errno {
	paths := []string{op.path}
	var errno syscall.Errno
	switch op.kind {
	case opMkdir, opMknod, opSymlink:
		errno = syscall.EEXIST
	case opLink:
		paths, errno = []string{op.path2}, syscall.EEXIST
	case opUnlink:
		errno = syscall.EISDIR
	case opRmdir:
		errno = syscall.EINVAL
	case opRename:
		paths, errno = []string{op.path, op.path2}, syscall.EBUSY
	default:
		return 0
	}
	opts.Follow = true
	for _, p := range paths {
		p = strings.TrimRight(p, "/")
		last := p[strings.LastIndexByte(p, '/')+1:]
		if last != "." && last != ".." {
			continue
		}
		if dir, err := v.Resolve(path.Dir(p), opts); err != nil {
			return errnoOf(err)
		} else if dir.Mode&unix.S_IFMT != unix.S_IFDIR {
			return syscall.ENOTDIR
		}
		if op.kind == opRmdir && last == ".." {
			return syscall.ENOTEMPTY
		}
		return errno
	}
	return 0
}

// attributeTarget is what an attribute of a file of a tree is changed on: an entry found by its name, or a file a handle holds.
type attributeTarget interface {
	Chmod(perm uint32) error
	Chown(uid, gid uint32) error
	Utimens(atime, mtime *time.Time) error
	Truncate(size int64) error
	Setxattr(name string, value []byte, flags int) error
	Removexattr(name string) error
}

// pathTarget is the entry at rel of a writable layer.
type pathTarget struct {
	store vfs.Store
	rel   string
}

func (t pathTarget) Chmod(perm uint32) error     { return t.store.Chmod(t.rel, perm) }
func (t pathTarget) Chown(uid, gid uint32) error { return t.store.Chown(t.rel, uid, gid) }
func (t pathTarget) Utimens(atime, mtime *time.Time) error {
	return t.store.Utimens(t.rel, atime, mtime)
}
func (t pathTarget) Truncate(size int64) error     { return t.store.Truncate(t.rel, size) }
func (t pathTarget) Removexattr(name string) error { return t.store.Removexattr(t.rel, name) }
func (t pathTarget) Setxattr(name string, v []byte, f int) error {
	return t.store.Setxattr(t.rel, name, v, f)
}

// changeAttributes does the op that changes what a file is (its mode, owner, times, size or extended attributes) as the rules say it may be, for a guest with credentials creds: r says what the file is now, t is where the change is made, and own makes the file the layer's own first, if it is one of a layer's below (nothing to do for a file a handle holds), where metadataOnly says that what changes is only what a directory layer keeps in its Residual.  handled is false for an op that is not one of those.
func changeAttributes(creds *vfs.Creds, r *vfs.Resolved, t attributeTarget, own func(metadataOnly bool) syscall.Errno, op layerOp) (errno syscall.Errno, handled bool) {
	owner := creds.Capable(unix.CAP_FOWNER) || creds.EUID == r.UID
	switch op.kind {
	case opChmod:
		if !owner {
			return syscall.EPERM, true
		}
		if r.Mode&unix.S_IFMT == unix.S_IFLNK { // a link has no mode of its own to change
			return syscall.EOPNOTSUPP, true
		}
		mode := op.mode & 0o7777
		if !creds.Capable(unix.CAP_FSETID) && creds.EGID != r.GID && !inGroups(creds, r.GID) {
			mode &^= unix.S_ISGID // a group the caller is not in does not get its bit
		}
		if errno := own(true); errno != 0 {
			return errno, true
		}
		return errnoOf(t.Chmod(mode)), true
	case opChown:
		if errno := mayChown(creds, r, op.uid, op.gid); errno != 0 {
			return errno, true
		}
		if errno := own(true); errno != 0 {
			return errno, true
		}
		if err := t.Chown(op.uid, op.gid); err != nil { // coverage exception: the entry was found a moment ago
			return errnoOf(err), true
		}
		// a change of owner takes the setuid bit away, and the setgid bit if the group may execute it (a setgid file that the group may not is a mark for locking, which is left), and it does so whatever it changes: even a chown that names no one
		if kill := setIDBits(r.Mode); r.Mode&unix.S_IFMT == unix.S_IFREG && kill != 0 {
			return errnoOf(t.Chmod(r.Mode & 0o7777 &^ kill)), true
		}
		return 0, true
	case opUtimens:
		if op.invalid {
			return syscall.EINVAL, true
		}
		explicit := op.times != nil && (op.times[0] != nil || op.times[1] != nil)
		now := !explicit && !(op.omit[0] && op.omit[1]) // a time that is not given is the time now (UTIME_NOW), and none that is changed is nothing to ask for
		switch {
		case explicit && !owner:
			return syscall.EPERM, true
		case now && !owner && !r.HasAccessPerm(creds, 0o222):
			return syscall.EACCES, true
		}
		if errno := own(false); errno != 0 {
			return errno, true
		}
		return errnoOf(utimens(t, op)), true
	case opTruncate:
		switch r.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			return syscall.EISDIR, true
		case unix.S_IFREG:
		default:
			return syscall.EINVAL, true
		}
		if !r.HasAccessPerm(creds, 0o222) {
			return syscall.EACCES, true
		}
		if op.busy != nil && op.busy(r) {
			return syscall.ETXTBSY, true
		}
		if op.length < 0 {
			return syscall.EINVAL, true
		}
		if errno := own(false); errno != 0 {
			return errno, true
		}
		if err := t.Truncate(op.length); err != nil {
			return errnoOf(err), true
		}
		if kill := setIDBits(r.Mode); kill != 0 && !creds.Capable(unix.CAP_FSETID) { // as a write does, a truncate takes the bits from one who may not keep them
			return errnoOf(t.Chmod(r.Mode & 0o7777 &^ kill)), true
		}
		return 0, true
	case opSetxattr, opRemovexattr:
		if errno := mayChangeXattr(creds, r, op.name); errno != 0 {
			return errno, true
		}
		if errno := own(true); errno != 0 {
			return errno, true
		}
		if op.kind == opRemovexattr {
			return errnoOf(t.Removexattr(op.name)), true
		}
		return errnoOf(t.Setxattr(op.name, op.value, int(op.flags))), true
	}
	return 0, false // every kind that is not for a name is handled above
}

// errnoOf is the errno of an error of the tree, or of the virtual filesystem.
func errnoOf(err error) syscall.Errno {
	if err == nil {
		return 0
	}
	return vfs.ErrnoOf(err)
}

// inGroups reports whether gid is one of the supplementary groups of creds.
func inGroups(creds *vfs.Creds, gid uint32) bool {
	for _, g := range creds.Groups {
		if g == gid {
			return true
		}
	}
	return false
}

// mayChangeDirectory is whether creds may add entries to, or remove them from, the directory dir (write and search on it).
func mayChangeDirectory(creds *vfs.Creds, dir *vfs.Resolved) bool {
	return dir.HasAccessPerm(creds, 0o222) && dir.HasAccessPerm(creds, 0o111)
}

// maySticky is whether creds may remove or replace the entry in the directory dir: where dir is sticky, only its owner, the entry's, and root may.
func maySticky(creds *vfs.Creds, dir, entry *vfs.Resolved) bool {
	return dir.Mode&unix.S_ISVTX == 0 || creds.Capable(unix.CAP_FOWNER) || creds.EUID == dir.UID || creds.EUID == entry.UID
}

// mayChown is why creds may not give r the owner uid and the group gid (^0 for no change), if they may not: only root changes the owner, and the owner changes the group to one of its own.
func mayChown(creds *vfs.Creds, r *vfs.Resolved, uid, gid uint32) syscall.Errno {
	if creds.Capable(unix.CAP_CHOWN) {
		return 0
	}
	switch {
	case creds.EUID != r.UID:
		return syscall.EPERM
	case uid != ^uint32(0) && uid != r.UID:
		return syscall.EPERM
	case gid != ^uint32(0) && gid != r.GID && gid != creds.EGID && !inGroups(creds, gid):
		return syscall.EPERM
	}
	return 0
}

// mayChangeXattr is why creds may not change the extended attribute name of r, if they may not: the user namespace of a regular file or directory by whoever may write it, and every other namespace by root alone.
func mayChangeXattr(creds *vfs.Creds, r *vfs.Resolved, name string) syscall.Errno {
	switch {
	case strings.HasPrefix(name, "user."):
		switch r.Mode & unix.S_IFMT {
		case unix.S_IFREG, unix.S_IFDIR:
		default:
			return syscall.EPERM
		}
		if !r.HasAccessPerm(creds, 0o222) {
			return syscall.EACCES
		}
		return 0
	case name == "security.capability": // the file capabilities, which CAP_SETFCAP gives
		if !creds.Capable(unix.CAP_SETFCAP) {
			return syscall.EPERM
		}
		return 0
	case strings.HasPrefix(name, "security."), strings.HasPrefix(name, "trusted."):
		if !creds.Capable(unix.CAP_SYS_ADMIN) {
			return syscall.EPERM
		}
		return 0
	}
	return syscall.EOPNOTSUPP
}

// utimens sets the times of t as op says: now, the times given, or what is not to be changed.
func utimens(t attributeTarget, op layerOp) error {
	var set [2]*time.Time
	if op.times != nil {
		set = [2]*time.Time{op.times[0], op.times[1]}
	}
	now := time.Now()
	for i := range set {
		switch {
		case op.omit[i]:
			set[i] = nil
		case set[i] == nil: // a time that is not given is the time now
			set[i] = &now
		}
	}
	return t.Utimens(set[0], set[1])
}

// makeEntry makes a directory, a special file or a symbolic link at op.path, in the directory it names.
func makeEntry(v *vfs.VirtualFS, opts vfs.ResolveOpts, umask uint32, op layerOp) (bool, syscall.Errno) {
	creds := opts.Creds
	opts.Follow = false
	if _, err := v.Resolve(op.path, opts); err == nil {
		return true, syscall.EEXIST
	}
	target, err := v.CreateTarget(op.path, opts)
	switch {
	case err == syscall.EROFS:
		return false, 0
	case err != nil:
		return true, errnoOf(err)
	case target.Slash && op.kind != opMkdir:
		return true, syscall.ENOENT // only a directory is made with a slash after its name
	case v.Reserved(op.path, opts):
		return true, syscall.EACCES
	case !mayChangeDirectory(creds, target.Parent):
		return true, syscall.EACCES
	}
	gid, setgid := creds.EGID, uint32(0)
	if target.Parent.Mode&unix.S_ISGID != 0 {
		gid = target.Parent.GID
		setgid = unix.S_ISGID
	}
	switch op.kind {
	case opMkdir:
		if err := target.Store.Mkdir(target.Rel, (op.mode&0o777&^umask)|op.mode&unix.S_ISVTX|setgid, creds.EUID, gid); err != nil {
			return true, errnoOf(err)
		}
		// a directory made where a deleted one was does not have what the deleted one had
		return true, errnoOf(v.MakeOpaqueIfBelow(target.Mount, target.Store, target.Layer, target.Rel))
	case opSymlink:
		return true, errnoOf(target.Store.Symlink(op.target, target.Rel, creds.EUID, gid))
	}
	// mknod: a regular file or any other that is not a device is for anyone; a device only for root, as the kernel's is for CAP_MKNOD
	switch op.mode & unix.S_IFMT {
	case 0, unix.S_IFREG:
		if target.Mem == nil {
			return true, errnoOf(target.Store.Mknod(target.Rel, unix.S_IFREG|op.mode&0o7777&^umask, 0, creds.EUID, gid))
		}
		h, _, err := target.Mem.Create(target.Rel, op.mode&0o7777&^umask, creds.EUID, gid, true)
		if err == nil {
			h.Close() //nolint:errcheck // only to make it
		}
		return true, errnoOf(err)
	case unix.S_IFCHR, unix.S_IFBLK:
		if !creds.Capable(unix.CAP_MKNOD) {
			return true, syscall.EPERM
		}
	case unix.S_IFIFO, unix.S_IFSOCK:
	case unix.S_IFDIR:
		return true, syscall.EPERM // a directory is made by mkdir, which the kernel says to any who ask
	default:
		return true, syscall.EINVAL
	}
	var host string // the real FIFO that is behind a guest's, for its kernel to open (a tree's: a directory of the host makes its own)
	if target.Mem != nil && op.mode&unix.S_IFMT == unix.S_IFIFO && op.newFIFO != nil {
		if host, err = op.newFIFO(); err != nil { // coverage exception: the store made its own name a moment ago, which only the disk can fail (as for the FIFO that it makes, backingStore.fifo)
			return true, syscall.EIO
		}
	}
	err = target.Store.Mknod(target.Rel, op.mode&(unix.S_IFMT|0o7777)&^umask, op.dev, creds.EUID, gid)
	if err == nil && host != "" {
		err = target.Mem.SetBacking(target.Rel, host)
	}
	if err != nil && host != "" {
		os.Remove(host) //nolint:errcheck // it was made a moment ago
	}
	return true, errnoOf(err)
}

// linkEntry makes op.path2 another name of the file op.path, which has to be in the same tree (an entry of a layer below is copied into it).
func linkEntry(v *vfs.VirtualFS, opts vfs.ResolveOpts, op layerOp) (bool, syscall.Errno) {
	creds := opts.Creds
	old, err := v.FindEntry(op.path, opts)
	if err != nil {
		if err == syscall.EROFS { // a file of another filesystem
			if _, rerr := v.Resolve(op.path, opts); rerr == nil {
				if _, terr := v.CreateTarget(op.path2, opts); terr == nil {
					return true, syscall.EXDEV
				}
			}
		}
		return err != syscall.EROFS, errnoOf(err)
	}
	opts.Follow = false
	if _, err := v.Resolve(op.path2, opts); err == nil {
		return true, syscall.EEXIST
	}
	target, err := v.CreateTarget(op.path2, opts)
	switch {
	case err == syscall.EROFS:
		return false, 0
	case err != nil:
		return true, errnoOf(err)
	case target.Slash:
		return true, syscall.ENOENT
	case target.Mount != old.Mount || target.Layer != old.Layer:
		return true, syscall.EXDEV
	case old.Entry.Mode&unix.S_IFMT == unix.S_IFDIR:
		return true, syscall.EPERM
	case !mayChangeDirectory(creds, target.Parent):
		return true, syscall.EACCES
	}
	if err := v.CopyUpEntry(old, false); err != nil {
		return true, errnoOf(err)
	}
	return true, errnoOf(old.Store.Link(old.Rel, target.Rel))
}

// linkHeld makes op.path2 a name of the file op.held, which has to be in the tree that the name would be in.  It is what linkat of a descriptor asks for: a file that was made with no name (O_TMPFILE) is given one, and any other has another.
func linkHeld(v *vfs.VirtualFS, opts vfs.ResolveOpts, op layerOp) (bool, syscall.Errno) {
	creds := opts.Creds
	opts.Follow = false
	if _, err := v.Resolve(op.path2, opts); err == nil {
		return true, syscall.EEXIST
	}
	target, err := v.CreateTarget(op.path2, opts)
	switch {
	case err == syscall.EROFS:
		return false, 0
	case err != nil:
		return true, errnoOf(err)
	case target.Slash:
		return true, syscall.ENOENT
	case target.Mem == nil || target.Mem != op.heldTree:
		return true, syscall.EXDEV
	case !mayChangeDirectory(creds, target.Parent):
		return true, syscall.EACCES
	}
	return true, errnoOf(target.Mem.LinkHandle(op.held, target.Rel))
}

// removeEntry removes the entry at op.path: a directory by rmdir, anything else by unlink.  One that a layer below has too is not uncovered: it is hidden by a whiteout.
func removeEntry(v *vfs.VirtualFS, opts vfs.ResolveOpts, op layerOp) (bool, syscall.Errno) {
	creds := opts.Creds
	opts.Follow = false
	e, err := v.FindEntry(op.path, opts)
	switch {
	case err != nil:
		return err != syscall.EROFS, errnoOf(err)
	case e.Parent == nil: // the root of a mount
		if op.kind == opRmdir {
			return true, syscall.EBUSY
		}
		return true, syscall.EISDIR
	}
	isDir := e.Entry.Mode&unix.S_IFMT == unix.S_IFDIR
	switch {
	case op.kind == opUnlink && isDir:
		return true, syscall.EISDIR
	case op.kind == opRmdir && !isDir:
		return true, syscall.ENOTDIR
	case !mayChangeDirectory(creds, e.Parent):
		return true, syscall.EACCES
	case !maySticky(creds, e.Parent, e.Entry):
		return true, syscall.EPERM
	}
	if isDir && e.Below { // what is in it is the merged listing, of the tree and the layers below
		if entries, err := v.ReadDirMerged(e.Entry.VPath, nil); err != nil {
			return true, errnoOf(err)
		} else if len(entries) > 0 {
			return true, syscall.ENOTEMPTY
		}
	}
	return true, errnoOf(v.RemoveEntry(e))
}

// renameEntry moves op.path to op.path2, both in the same tree.  A file of a layer below is copied into the tree first, and its old name is hidden by a whiteout; a directory that a layer below has any of is not moved (EXDEV: only a rename that left the layers below pointing at its new name could be).
func renameEntry(v *vfs.VirtualFS, opts vfs.ResolveOpts, op layerOp) (bool, syscall.Errno) {
	creds := opts.Creds
	opts.Follow = false
	from, err := v.FindEntry(op.path, opts)
	if err != nil {
		if err == syscall.EROFS { // an entry of a host directory with no tree over it, or of nothing
			if _, rerr := v.Resolve(op.path, opts); rerr == nil {
				if _, terr := v.CreateTarget(op.path2, opts); terr == nil {
					return true, syscall.EXDEV
				}
			}
		}
		return err != syscall.EROFS, errnoOf(err)
	}
	if from.Parent == nil { // the root of a mount
		return true, syscall.EBUSY
	}
	fromDir := from.Entry.Mode&unix.S_IFMT == unix.S_IFDIR
	// where it is to go: an entry that is there, or a directory it can be made in
	var to *vfs.WriteEntry
	var toMount *vfs.Mount
	var toLayer int
	var toRel string
	var toParent *vfs.Resolved
	var toSlash bool // the new name ends in a slash, which only a directory may be moved to
	if existing, err := v.FindEntry(op.path2, opts); err == nil {
		if existing.Parent == nil {
			return true, syscall.EBUSY
		}
		to, toMount, toLayer, toRel, toParent = existing, existing.Mount, existing.Layer, existing.Rel, existing.Parent
	} else if err == syscall.EROFS {
		return false, 0
	} else {
		target, cerr := v.CreateTarget(op.path2, opts)
		if cerr != nil {
			return cerr != syscall.EROFS, errnoOf(cerr)
		}
		toMount, toLayer, toRel, toParent, toSlash = target.Mount, target.Layer, target.Rel, target.Parent, target.Slash
	}
	switch {
	case toMount != from.Mount || toLayer != from.Layer:
		return true, syscall.EXDEV
	case toSlash && !fromDir:
		return true, syscall.ENOTDIR
	case to != nil && op.flags&mem.RenameNoReplace != 0:
		return true, syscall.EEXIST
	case !mayChangeDirectory(creds, from.Parent) || !mayChangeDirectory(creds, toParent):
		return true, syscall.EACCES
	case !maySticky(creds, from.Parent, from.Entry):
		return true, syscall.EPERM
	case to != nil && !maySticky(creds, toParent, to.Entry):
		return true, syscall.EPERM
	case fromDir && from.Below:
		return true, syscall.EXDEV
	}
	if to != nil && to.Below { // what is replaced is, in part, of a layer below, which the tree\'s name will hide
		toDir := to.Entry.Mode&unix.S_IFMT == unix.S_IFDIR
		switch {
		case op.flags&mem.RenameExchange != 0:
			return true, syscall.EXDEV
		case toDir && !fromDir:
			return true, syscall.EISDIR
		case !toDir && fromDir:
			return true, syscall.ENOTDIR
		case toDir:
			return true, syscall.EXDEV
		}
	}
	if op.flags&mem.RenameExchange != 0 && (!from.InTree || from.Below || to != nil && (!to.InTree || to.Below)) {
		return true, syscall.EXDEV // each name would show the other's layer below through the node swapped onto it
	}
	if err := v.CopyUpEntry(from, false); err != nil {
		return true, errnoOf(err)
	}
	if err := from.Store.Rename(from.Rel, toRel, op.flags); err != nil {
		return true, errnoOf(err)
	}
	if from.Below { // the name it had is hidden, so that a layer below does not show its own
		return true, errnoOf(from.Store.Whiteout(from.Rel, 0, 0))
	}
	return true, 0
}

// memXattr answers a read of the extended attributes of an entry of an in-memory layer, which has no file of the host to ask: the user attributes of what the caller may read, and the rest for root alone.  r says what the file is, and list and get ask the tree for its attributes.
func (s *supervisor) memXattr(ctx *simulation.SyscallCtx, regs *ptraceRegs, r *vfs.Resolved, c xattrCall, list func() ([]string, error), get func(name string) ([]byte, error)) {
	creds := toVFSCreds(ctx.Process.Creds())
	fail := func(errno syscall.Errno) { s.intercept(ctx.Thread, regs, negErrno(errno)) }
	visible := func(name string) bool {
		return strings.HasPrefix(name, "user.") && r.HasAccessPerm(creds, 0o444) || creds.Capable(unix.CAP_SYS_ADMIN)
	}
	if c.list {
		names, err := list()
		if err != nil { // coverage exception: the tree answered for this entry a moment ago, and its attributes are listed with nothing that can fail but its removal in between
			fail(errnoOf(err))
			return
		}
		var out []byte
		for _, name := range names {
			if visible(name) {
				out = append(append(out, name...), 0)
			}
		}
		s.answerXattr(ctx, regs, c, out)
		return
	}
	name, errno := xattrName(ctx.ReadMem, c.nameAddr)
	switch {
	case errno != 0:
		fail(errno)
		return
	case strings.HasPrefix(name, "user.") && !r.HasAccessPerm(creds, 0o444):
		fail(syscall.EACCES)
		return
	case !visible(name):
		fail(syscall.ENODATA)
		return
	}
	value, err := get(name)
	if err != nil {
		fail(errnoOf(err))
		return
	}
	s.answerXattr(ctx, regs, c, value)
}
