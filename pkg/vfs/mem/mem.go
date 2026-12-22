// Package mem is the in-memory filesystem backend (MemBackend): a tree of directories, regular files, symbolic links and special files whose metadata lives in the inode table and whose file data lives in anonymous kernel-backed files (a MemFile; on Linux a memfd), never in Go byte slices, so that mmap and ftruncate work on it, and so that a descriptor can one day be handed to a guest (the I/O bypass).  It is what `type=tmpfs` and `--in-memory` mount where the host has no tmpfs to give (the `builtin` backend), and so the one that is always there.
//
// The backend takes the paths of its own tree, absolute and cleaned, with no symbolic link to follow in them: following one is the virtual filesystem's, which walks a path a component at a time and asks the backend about each, as it does of a directory on the host.  It enforces no permission either, only the shape of the tree (the errors a POSIX filesystem gives for a name that is missing, taken, not a directory, not empty, and the like); who may do what is the caller's, by the owner and mode it reads back.  What a creator's identity was is given with the creation and recorded.
//
// A tree can sit over layers below it, as `--in-memory` does over the host's tree, so it can record what hides them: a whiteout, which is a name that has nothing behind it though a layer below has an entry of it, and an opaque directory, whose entries are all of the layer below that it hides.  Both are the tree's own nodes, so that creating, renaming and removing treat them as the nothing they stand for, and the layer that reads the tree (pkg/vfs) is the one that acts on them.
//
// The size limit (`size=`) is exact, counted by the apparent size of every regular file: a write or truncation that would take the total over it fails ENOSPC, a write that fits in part is a short one.
package mem

import (
	"errors"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	nameMax      = 255     // the longest name of an entry (NAME_MAX)
	pathMax      = 4096    // the longest symbolic link target (PATH_MAX)
	xattrNameMax = 255     // the longest extended attribute name
	xattrSizeMax = 1 << 16 // the largest extended attribute value
	direntSize   = 20      // what each entry adds to the size of its directory, as tmpfs reports it (BOGO_DIRENT_SIZE)
	pageSize     = 4096    // the unit a file's space is counted in for its block count
)

// File is an anonymous kernel-backed file: the MemFile of the design.  Its pages are the kernel's, so it can be mapped, truncated, and given to another process.
type File interface {
	io.ReaderAt
	io.WriterAt
	// Fd is the host descriptor, for mmap and for handing the file to a guest.
	Fd() uintptr
	Truncate(size int64) error
	// Stat is what the kernel says of the file: its size and its modification time, which a descriptor handed to a guest changes without the backend's knowing.
	Stat() (os.FileInfo, error)
	Close() error
}

// Options are how a backend is made.
type Options struct {
	// Limit is the most bytes the regular files may hold together (`size=`); zero is no limit.
	Limit int64
	// Mode, UID and GID are the root directory's: permissions only, with the sticky bit as a tmpfs has it, `01777` where zero.
	Mode     uint32
	UID, GID uint32
	// NewFile makes the anonymous file behind a regular file; the platform's own where nil.
	NewFile func() (File, error)
	// Now is the clock the times are taken from; time.Now where nil.
	Now func() time.Time
	// MaxInodes is the most files the tree may have (`nr_inodes=`), the root directory among them; zero is no limit.
	MaxInodes int64
	// Dev is the device number the files of the tree say they are on (st_dev), so that this filesystem is not another's; zero is none.
	Dev uint64
	// RemoveBacking is told the host path of the real FIFO or socket that stood behind a node when the node is gone (SetBacking); os.Remove where nil.
	RemoveBacking func(host string)
}

// Info is what a node says of itself: a struct stat, less the device.
type Info struct {
	Ino                 uint64
	Mode                uint32 // the whole st_mode, the type in S_IFMT
	Nlink               uint32
	UID, GID            uint32
	Rdev                uint64 // the device number of a character or block special file, as the creator gave it
	Whiteout, Opaque    bool   // the node is a deleted name, or a directory that hides what is below it
	Backing             string // the host path of the real FIFO or socket that stands behind the node, if one does
	Dev                 uint64 // the device the file is on: the tree's, which is the same for all of it
	Size                int64
	Blocks              int64 // 512-byte units, as st_blocks
	Atime, Mtime, Ctime time.Time
}

// IsDir reports whether the node is a directory.
func (i Info) IsDir() bool { return i.Mode&unix.S_IFMT == unix.S_IFDIR }

// Entry is one name of a directory, with what its node says of itself.
type Entry struct {
	Name string
	Info Info
}

// node is an inode.  Everything in it is guarded by the backend's lock.
type node struct {
	ino      uint64
	mode     uint32
	nlink    uint32
	uid, gid uint32
	rdev     uint64
	atime    time.Time
	mtime    time.Time
	ctime    time.Time

	whiteout  bool             // this name is deleted: nothing is here, and no layer below is to show through
	opaque    bool             // a directory's: what a layer below has of it is hidden
	children  map[string]*node // a directory's entries, whiteouts among them
	live      int              // how many of the children are not whiteouts, kept by setChild and delChild, since a directory's size, and the answer to whether it is empty, ask for it at every lookup of the directory
	parent    *node            // a directory's parent, itself for the root
	target    string           // a symbolic link's target
	size      int64            // a regular file's size
	file      File             // a regular file's data, made when first wanted
	fileMtime time.Time        // the modification time the anonymous file had when it was last asked, so that a change of it, and no other, is a change by a guest
	opens     int              // handles open on it, so that an unlinked file lives on while one is
	backing   string           // a FIFO's or socket's real one, of the host, which the guest's kernel is to open or bind
	linkable  bool             // a file with no name, made so (O_TMPFILE), may be given one
	freed     bool             // release has let go of it, and its file has been counted out
	xattrs    map[string][]byte
}

func (n *node) isDir() bool  { return n.mode&unix.S_IFMT == unix.S_IFDIR }
func (n *node) isReg() bool  { return n.mode&unix.S_IFMT == unix.S_IFREG }
func (n *node) isLink() bool { return n.mode&unix.S_IFMT == unix.S_IFLNK }

// Backend is one in-memory filesystem.
type Backend struct {
	mu            sync.Mutex
	root          *node
	nextIno       uint64
	used          int64
	limit         int64
	newFile       func() (File, error)
	now           func() time.Time
	closed        bool
	removeBacking func(host string)
	dev           uint64
	inodes        int64 // the files there are: the root's, and every node that is not a whiteout, until it is freed
	maxInodes     int64
}

// New makes an empty filesystem, whose root directory is as opts say.
func New(opts Options) (*Backend, error) {
	if opts.Limit < 0 || opts.MaxInodes < 0 {
		return nil, syscall.EINVAL
	}
	b := &Backend{limit: opts.Limit, newFile: opts.NewFile, now: opts.Now, removeBacking: opts.RemoveBacking, dev: opts.Dev, maxInodes: opts.MaxInodes}
	if b.removeBacking == nil {
		b.removeBacking = func(host string) { os.Remove(host) } //nolint:errcheck // it may be gone already
	}
	if b.newFile == nil {
		b.newFile = newMemFile
	}
	if b.now == nil {
		b.now = time.Now
	}
	mode := opts.Mode
	if mode == 0 {
		mode = 0o1777
	}
	b.root = b.newNode(unix.S_IFDIR|mode&0o7777, opts.UID, opts.GID)
	b.inodes = 1
	b.root.parent = b.root
	b.root.nlink = 2
	return b, nil
}

func (b *Backend) newNode(mode, uid, gid uint32) *node {
	b.nextIno++
	t := b.now()
	n := &node{ino: b.nextIno, mode: mode, nlink: 1, uid: uid, gid: gid, atime: t, mtime: t, ctime: t}
	if n.isDir() {
		n.children = map[string]*node{}
	}
	return n
}

// Close frees every file; the handles answer EBADF after it.
func (b *Backend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	var first error
	var walk func(n *node)
	walk = func(n *node) {
		if n.file != nil {
			if err := n.file.Close(); err != nil && first == nil {
				first = err
			}
			n.file = nil
		}
		if n.backing != "" {
			b.removeBacking(n.backing)
			n.backing = ""
		}
		for _, c := range n.children {
			walk(c)
		}
	}
	walk(b.root)
	b.used = 0
	return first
}

// split cleans p into the names it is made of; p must be absolute.
func split(p string) ([]string, error) {
	if !strings.HasPrefix(p, "/") {
		return nil, syscall.EINVAL
	}
	p = path.Clean(p)
	if p == "/" {
		return nil, nil
	}
	names := strings.Split(p[1:], "/")
	for _, name := range names {
		if len(name) > nameMax {
			return nil, syscall.ENAMETOOLONG
		}
	}
	return names, nil
}

// entries is how many names a directory has that are not deleted ones.  It is kept and not counted: the size of a directory is asked for each time a path goes through it, and a directory of 12,000 names, counted each time, made the renaming of them take ten times as long as it did for a quarter of them.
func (n *node) entries() int { return n.live }

// setChild makes child the entry of dir called name, in place of what was there, and keeps the count of the entries that are not whiteouts.  No other code writes dir.children.
func setChild(dir *node, name string, child *node) {
	if old, ok := dir.children[name]; ok && !old.whiteout {
		dir.live--
	}
	if !child.whiteout {
		dir.live++
	}
	dir.children[name] = child
}

// delChild takes the entry called name out of dir.
func delChild(dir *node, name string) {
	if old, ok := dir.children[name]; ok && !old.whiteout {
		dir.live--
	}
	delete(dir.children, name)
}

// visible is the entry of dir called name, if there is one: a whiteout is the nothing it stands for.
func visible(dir *node, name string) (*node, bool) {
	c, ok := dir.children[name]
	if !ok || c.whiteout {
		return nil, false
	}
	return c, true
}

// lookup finds the node at p that is there: a deleted name is not.
func (b *Backend) lookup(p string) (*node, error) {
	n, err := b.lookupRaw(p)
	if err == nil && n.whiteout {
		return nil, syscall.ENOENT
	}
	return n, err
}

// lookupRaw finds the node at p, a whiteout too if that is what is at the end of the path.  A name below something that is not a directory is ENOTDIR, which includes a symbolic link: following one is the caller's.
func (b *Backend) lookupRaw(p string) (*node, error) {
	names, err := split(p)
	if err != nil {
		return nil, err
	}
	n := b.root
	for i, name := range names {
		if !n.isDir() {
			return nil, syscall.ENOTDIR
		}
		c, ok := n.children[name]
		if !ok || c.whiteout && i < len(names)-1 { // a deleted name has nothing below it
			return nil, syscall.ENOENT
		}
		n = c
	}
	return n, nil
}

// lookupParent finds the directory that holds the name p would have, and the name; the root has none (EEXIST: it is there already, which is what most callers would say of it).
func (b *Backend) lookupParent(p string) (*node, string, error) {
	names, err := split(p)
	if err != nil {
		return nil, "", err
	}
	if len(names) == 0 {
		return nil, "", syscall.EEXIST
	}
	dir, err := b.lookup(path.Dir(path.Clean(p)))
	if err != nil {
		return nil, "", err
	}
	if !dir.isDir() {
		return nil, "", syscall.ENOTDIR
	}
	return dir, names[len(names)-1], nil
}

// touch records a change to n's data (mtime and ctime), or to its attributes (ctime alone).
func (b *Backend) touch(n *node, data bool) {
	t := b.now()
	n.ctime = t
	if data {
		n.mtime = t
	}
}

// addEntry puts child in dir under name, as a new link to it.
func (b *Backend) addEntry(dir *node, name string, child *node) {
	setChild(dir, name, child)
	if child.isDir() {
		child.parent = dir
		dir.nlink++
	}
	b.touch(dir, true)
}

// removeEntry takes name out of dir, and frees the node it led to if that was its last link and nothing holds it open.
func (b *Backend) removeEntry(dir *node, name string) {
	child := dir.children[name]
	delChild(dir, name)
	if child.isDir() {
		dir.nlink--
		child.nlink = 0
	} else {
		child.nlink--
		b.touch(child, false)
	}
	b.touch(dir, true)
	b.release(child)
}

// release frees what a node holds if nothing can reach it any longer.
func (b *Backend) release(n *node) {
	if n.nlink > 0 || n.opens > 0 || n.freed {
		return
	}
	n.freed = true
	if !n.whiteout {
		b.inodes--
	}
	if n.backing != "" {
		b.removeBacking(n.backing)
		n.backing = ""
	}
	if n.file != nil {
		n.file.Close() //nolint:errcheck // nothing to do about it
		n.file = nil
	}
	b.used -= n.size
	n.size = 0
}

// sync takes from the anonymous file what a descriptor of it, which a guest writes through, has changed behind the backend's back: the size, which counts against the limit, and the modification time.  A file that cannot be asked keeps what the backend had.
func (b *Backend) sync(n *node) {
	if n.file == nil {
		return
	}
	fi, err := n.file.Stat()
	if err != nil {
		return
	}
	if size := fi.Size(); size != n.size {
		b.used += size - n.size
		n.size = size
	}
	if mt := fi.ModTime(); !mt.Equal(n.fileMtime) { // written through a descriptor since it was last asked
		n.fileMtime = mt
		if mt.After(n.mtime) {
			n.mtime = mt
		}
	}
}

func (b *Backend) info(n *node) Info {
	b.sync(n)
	i := Info{Ino: n.ino, Mode: n.mode, Nlink: n.nlink, UID: n.uid, GID: n.gid, Rdev: n.rdev, Atime: n.atime, Mtime: n.mtime, Ctime: n.ctime, Whiteout: n.whiteout, Opaque: n.opaque, Backing: n.backing, Dev: b.dev}
	switch {
	case n.isDir():
		i.Size = int64(direntSize * (n.entries() + 2))
	case n.isLink():
		i.Size = int64(len(n.target))
	default:
		i.Size = n.size
		i.Blocks = (n.size + pageSize - 1) / pageSize * (pageSize / 512)
	}
	return i
}

// Lstat is what the node at p says of itself; a symbolic link is not followed.  A deleted name answers as a whiteout, not as missing, since what the layer above is to do about it is the layer's to say.
func (b *Backend) Lstat(p string) (Info, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.lookupRaw(p)
	if err != nil {
		return Info{}, err
	}
	return b.info(n), nil
}

// ReadDir lists the directory at p, in name order, without "." and "..", and with the whiteouts it holds, which say which names of a layer below are deleted.
func (b *Backend) ReadDir(p string) ([]Entry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.lookup(p)
	if err != nil {
		return nil, err
	}
	if !n.isDir() {
		return nil, syscall.ENOTDIR
	}
	b.touchAtime(n)
	out := make([]Entry, 0, len(n.children))
	for name, c := range n.children {
		out = append(out, Entry{Name: name, Info: b.info(c)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (b *Backend) touchAtime(n *node) { n.atime = b.now() }

// Readlink is the target of the symbolic link at p.
func (b *Backend) Readlink(p string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.lookup(p)
	if err != nil {
		return "", err
	}
	if !n.isLink() {
		return "", syscall.EINVAL
	}
	b.touchAtime(n)
	return n.target, nil
}

// create makes the node new at p, which must not be there.
func (b *Backend) create(p string, mode, uid, gid uint32) (*node, error) {
	dir, name, err := b.lookupParent(p)
	if err != nil {
		return nil, err
	}
	if _, taken := visible(dir, name); taken {
		return nil, syscall.EEXIST
	}
	if err := b.allocInode(); err != nil {
		return nil, err
	}
	n := b.newNode(mode, uid, gid)
	b.addEntry(dir, name, n)
	if n.isDir() {
		n.nlink = 2
	}
	return n, nil
}

// Mkdir makes a directory at p, owned as given, with the permissions in perm.
func (b *Backend) Mkdir(p string, perm, uid, gid uint32) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, err := b.create(p, unix.S_IFDIR|perm&0o7777, uid, gid)
	return err
}

// Symlink makes a symbolic link at p to target.
func (b *Backend) Symlink(target, p string, uid, gid uint32) error {
	if target == "" {
		return syscall.ENOENT
	}
	if len(target) >= pathMax {
		return syscall.ENAMETOOLONG
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.create(p, unix.S_IFLNK|0o777, uid, gid)
	if err != nil {
		return err
	}
	n.target = target
	return nil
}

// SetBacking says that the real FIFO or socket at the host path stands behind the node at p, which has to be one, and that it is to be removed with the node.
func (b *Backend) SetBacking(p, host string) error {
	return b.onPath(p, func(n *node) error {
		if t := n.mode & unix.S_IFMT; t != unix.S_IFIFO && t != unix.S_IFSOCK {
			return syscall.EINVAL
		}
		n.backing = host
		return nil
	})
}

// Mknod makes a special file at p: a FIFO, a socket, or a device (which has no behavior here, only a name and a number).  A regular file is made by Create and a directory by Mkdir.
func (b *Backend) Mknod(p string, mode uint32, rdev uint64, uid, gid uint32) error {
	switch mode & unix.S_IFMT {
	case unix.S_IFIFO, unix.S_IFSOCK, unix.S_IFCHR, unix.S_IFBLK:
	default:
		return syscall.EINVAL
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.create(p, mode&(unix.S_IFMT|0o7777), uid, gid)
	if err != nil {
		return err
	}
	n.rdev = rdev
	return nil
}

// Link makes newpath another name of the file at oldpath, which may be anything but a directory.
func (b *Backend) Link(oldpath, newpath string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.lookup(oldpath)
	if err != nil {
		return err
	}
	dir, name, err := b.lookupParent(newpath)
	if err != nil {
		return err
	}
	if _, taken := visible(dir, name); taken {
		return syscall.EEXIST
	}
	if n.isDir() {
		return syscall.EPERM
	}
	n.nlink++
	b.addEntry(dir, name, n)
	b.touch(n, false)
	return nil
}

// LinkHandle makes newpath a name of the file the handle holds, which may be one with no name if it was made to be given one (CreateTemp), and is otherwise ENOENT for a file that has none left, as the kernel's link of a file by its descriptor is.
func (b *Backend) LinkHandle(h *Handle, newpath string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := h.live(); err != nil {
		return err
	}
	n := h.n
	if n.nlink == 0 && !n.linkable {
		return syscall.ENOENT
	}
	dir, name, err := b.lookupParent(newpath)
	if err != nil {
		return err
	}
	if _, taken := visible(dir, name); taken {
		return syscall.EEXIST
	}
	n.nlink++
	n.linkable = false
	b.addEntry(dir, name, n)
	b.touch(n, false)
	return nil
}

// Unlink removes the name at p of anything but a directory.
func (b *Backend) Unlink(p string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	dir, name, err := b.lookupParent(p)
	if err != nil {
		if errors.Is(err, syscall.EEXIST) { // the root
			return syscall.EISDIR
		}
		return err
	}
	child, ok := visible(dir, name)
	if !ok {
		return syscall.ENOENT
	}
	if child.isDir() {
		return syscall.EISDIR
	}
	b.removeEntry(dir, name)
	return nil
}

// Rmdir removes the empty directory at p.
func (b *Backend) Rmdir(p string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	dir, name, err := b.lookupParent(p)
	if err != nil {
		if errors.Is(err, syscall.EEXIST) { // the root
			return syscall.EBUSY
		}
		return err
	}
	child, ok := visible(dir, name)
	if !ok {
		return syscall.ENOENT
	}
	if !child.isDir() {
		return syscall.ENOTDIR
	}
	if child.entries() > 0 { // a directory of nothing but deleted names is empty
		return syscall.ENOTEMPTY
	}
	b.removeEntry(dir, name)
	return nil
}

// Rename flags, as renameat2 has them.
const (
	RenameNoReplace = 1 << 0
	RenameExchange  = 1 << 1
)

// Rename moves the node at oldpath to newpath, replacing what is there as rename(2) does; flags are RenameNoReplace and RenameExchange (alone).
func (b *Backend) Rename(oldpath, newpath string, flags uint32) error {
	if flags&^(RenameNoReplace|RenameExchange) != 0 || flags == RenameNoReplace|RenameExchange {
		return syscall.EINVAL
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	oldDir, oldName, err := b.lookupParent(oldpath)
	if err != nil {
		if errors.Is(err, syscall.EEXIST) {
			return syscall.EBUSY
		}
		return err
	}
	moved, ok := visible(oldDir, oldName)
	if !ok {
		return syscall.ENOENT
	}
	newDir, newName, err := b.lookupParent(newpath)
	if err != nil {
		if errors.Is(err, syscall.EEXIST) {
			return syscall.EBUSY
		}
		return err
	}
	// a directory cannot be moved into itself
	if moved.isDir() {
		for d := newDir; ; d = d.parent {
			if d == moved {
				return syscall.EINVAL
			}
			if d == b.root {
				break
			}
		}
	}
	target, exists := visible(newDir, newName)
	// a directory that holds what is moved (or is the directory it is moved from) is not one to move it over, whatever it is: Linux says ENOTEMPTY of it before it looks at what either is, as the kernel's `trap` of rename does (an exchange says EINVAL, below)
	if exists && flags&RenameExchange == 0 && target.isDir() {
		for d := oldDir; ; d = d.parent {
			if d == target {
				return syscall.ENOTEMPTY
			}
			if d == b.root {
				break
			}
		}
	}
	switch {
	case flags&RenameExchange != 0:
		if !exists {
			return syscall.ENOENT
		}
		if target == moved {
			return nil
		}
		if target.isDir() {
			for d := oldDir; ; d = d.parent {
				if d == target {
					return syscall.EINVAL
				}
				if d == b.root {
					break
				}
			}
		}
		setChild(oldDir, oldName, target)
		setChild(newDir, newName, moved)
		b.reparent(oldDir, newDir, moved, target)
		b.touch(moved, false)
		b.touch(target, false)
		b.touch(oldDir, true)
		b.touch(newDir, true)
		return nil
	case exists && flags&RenameNoReplace != 0:
		return syscall.EEXIST
	case exists && target == moved: // the same file under two names, or the same name
		return nil
	case exists && moved.isDir() && !target.isDir():
		return syscall.ENOTDIR
	case exists && !moved.isDir() && target.isDir():
		return syscall.EISDIR
	case exists && target.isDir() && target.entries() > 0:
		return syscall.ENOTEMPTY
	}
	if exists {
		b.removeEntry(newDir, newName)
	}
	delChild(oldDir, oldName)
	setChild(newDir, newName, moved)
	b.reparent(oldDir, newDir, moved, nil)
	b.touch(moved, false)
	b.touch(oldDir, true)
	b.touch(newDir, true)
	return nil
}

// reparent keeps the parent links and link counts of directories right after a rename moved a (and, for an exchange, b) between oldDir and newDir.
func (b *Backend) reparent(oldDir, newDir, a, c *node) {
	if oldDir == newDir {
		return
	}
	if a.isDir() {
		a.parent = newDir
		oldDir.nlink--
		newDir.nlink++
	}
	if c != nil && c.isDir() {
		c.parent = oldDir
		newDir.nlink--
		oldDir.nlink++
	}
}

// onPath runs f on the node at p, under the backend's lock.
func (b *Backend) onPath(p string, f func(n *node) error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.lookup(p)
	if err != nil {
		return err
	}
	return f(n)
}

// on runs f on the node the handle holds, under the backend's lock: whatever name it has now, or none.
func (h *Handle) on(f func(n *node) error) error {
	h.b.mu.Lock()
	defer h.b.mu.Unlock()
	if err := h.live(); err != nil {
		return err
	}
	return f(h.n)
}

func (b *Backend) chmod(n *node, perm uint32) error {
	n.mode = n.mode&unix.S_IFMT | perm&0o7777
	b.touch(n, false)
	return nil
}

func (b *Backend) chown(n *node, uid, gid uint32) error {
	if uid != ^uint32(0) {
		n.uid = uid
	}
	if gid != ^uint32(0) {
		n.gid = gid
	}
	b.touch(n, false)
	return nil
}

func (b *Backend) utimens(n *node, atime, mtime *time.Time) error {
	b.sync(n) // what the file has had done to it so far is before this
	if atime != nil {
		n.atime = *atime
	}
	if mtime != nil {
		n.mtime = *mtime
	}
	b.touch(n, false)
	return nil
}

func (b *Backend) setxattr(n *node, name string, value []byte, flags int) error {
	if name == "" || len(name) > xattrNameMax {
		return syscall.ERANGE
	}
	if len(value) > xattrSizeMax {
		return syscall.E2BIG
	}
	_, had := n.xattrs[name]
	switch {
	case flags&XattrCreate != 0 && had:
		return syscall.EEXIST
	case flags&XattrReplace != 0 && !had:
		return syscall.ENODATA
	}
	if n.xattrs == nil {
		n.xattrs = map[string][]byte{}
	}
	n.xattrs[name] = append([]byte(nil), value...)
	b.touch(n, false)
	return nil
}

func (b *Backend) removexattr(n *node, name string) error {
	if _, ok := n.xattrs[name]; !ok {
		return syscall.ENODATA
	}
	delete(n.xattrs, name)
	b.touch(n, false)
	return nil
}

func getxattr(n *node, name string) ([]byte, error) {
	v, ok := n.xattrs[name]
	if !ok {
		return nil, syscall.ENODATA
	}
	return append([]byte(nil), v...), nil
}

func listxattr(n *node) []string {
	names := make([]string, 0, len(n.xattrs))
	for name := range n.xattrs {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Setxattr flags, as setxattr(2) has them.
const (
	XattrCreate  = 1
	XattrReplace = 2
)

// Chmod sets the permission bits (and the setuid, setgid and sticky bits) of the node at p.
func (b *Backend) Chmod(p string, perm uint32) error {
	return b.onPath(p, func(n *node) error { return b.chmod(n, perm) })
}

// Chown sets the owner and group of the node at p; ^uint32(0) leaves the one it is given for as it was.
func (b *Backend) Chown(p string, uid, gid uint32) error {
	return b.onPath(p, func(n *node) error { return b.chown(n, uid, gid) })
}

// Utimens sets the access and modification times of the node at p; a nil time is left as it was.
func (b *Backend) Utimens(p string, atime, mtime *time.Time) error {
	return b.onPath(p, func(n *node) error { return b.utimens(n, atime, mtime) })
}

// Setxattr sets the extended attribute name of the node at p.
func (b *Backend) Setxattr(p, name string, value []byte, flags int) error {
	return b.onPath(p, func(n *node) error { return b.setxattr(n, name, value, flags) })
}

// Getxattr is the value of the extended attribute name of the node at p.
func (b *Backend) Getxattr(p, name string) (v []byte, err error) {
	err = b.onPath(p, func(n *node) (err error) { v, err = getxattr(n, name); return })
	return v, err
}

// Listxattr is the names of the extended attributes of the node at p, in order.
func (b *Backend) Listxattr(p string) (names []string, err error) {
	err = b.onPath(p, func(n *node) error { names = listxattr(n); return nil })
	return names, err
}

// Removexattr removes the extended attribute name from the node at p.
func (b *Backend) Removexattr(p, name string) error {
	return b.onPath(p, func(n *node) error { return b.removexattr(n, name) })
}

// Chmod is Backend.Chmod of the file the handle holds, whatever name it has now, or none.
func (h *Handle) Chmod(perm uint32) error {
	return h.on(func(n *node) error { return h.b.chmod(n, perm) })
}

// Chown is Backend.Chown of the file the handle holds.
func (h *Handle) Chown(uid, gid uint32) error {
	return h.on(func(n *node) error { return h.b.chown(n, uid, gid) })
}

// Utimens is Backend.Utimens of the file the handle holds.
func (h *Handle) Utimens(atime, mtime *time.Time) error {
	return h.on(func(n *node) error { return h.b.utimens(n, atime, mtime) })
}

// Setxattr is Backend.Setxattr of the file the handle holds.
func (h *Handle) Setxattr(name string, value []byte, flags int) error {
	return h.on(func(n *node) error { return h.b.setxattr(n, name, value, flags) })
}

// Getxattr is Backend.Getxattr of the file the handle holds.
func (h *Handle) Getxattr(name string) (v []byte, err error) {
	err = h.on(func(n *node) (err error) { v, err = getxattr(n, name); return })
	return v, err
}

// Listxattr is Backend.Listxattr of the file the handle holds.
func (h *Handle) Listxattr() (names []string, err error) {
	err = h.on(func(n *node) error { names = listxattr(n); return nil })
	return names, err
}

// Removexattr is Backend.Removexattr of the file the handle holds.
func (h *Handle) Removexattr(name string) error {
	return h.on(func(n *node) error { return h.b.removexattr(n, name) })
}

// Usage is the bytes the regular files hold, and the limit they may (zero for none).  A file a guest has open and writes through is asked what size it is now.
func (b *Backend) Usage() (used, limit int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var walk func(n *node)
	walk = func(n *node) {
		b.sync(n)
		for _, c := range n.children {
			walk(c)
		}
	}
	walk(b.root)
	return b.used, b.limit
}

// Handle is an open regular file.  It keeps the file alive after the last name of it is gone, as a descriptor does.
type Handle struct {
	b *Backend
	n *node
}

// Create makes the regular file at p, owned as given, with the permissions in perm, and opens it.  If it is there, excl makes that EEXIST, and otherwise it is opened as it is (created reports which); a directory is EISDIR, and anything that is not a regular file is not served here (ENXIO, for what a FIFO, socket, or device would want of its owner).
func (b *Backend) Create(p string, perm, uid, gid uint32, excl bool) (h *Handle, created bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	dir, name, err := b.lookupParent(p)
	if err != nil {
		if errors.Is(err, syscall.EEXIST) {
			return nil, false, syscall.EISDIR
		}
		return nil, false, err
	}
	if n, ok := visible(dir, name); ok {
		if excl {
			return nil, false, syscall.EEXIST
		}
		h, err := b.open(n)
		return h, false, err
	}
	if err := b.allocInode(); err != nil {
		return nil, false, err
	}
	n := b.newNode(unix.S_IFREG|perm&0o7777, uid, gid)
	b.addEntry(dir, name, n)
	h, err = b.open(n)
	return h, true, err
}

// CreateTemp makes a regular file that has no name, owned as given, with the permissions in perm, and opens it: what O_TMPFILE asks for.  It lives until its handle (and any other) is closed, and counts against the size limit as long; with linkable it may be given a name by LinkHandle.
func (b *Backend) CreateTemp(perm, uid, gid uint32, linkable bool) (*Handle, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.allocInode(); err != nil {
		return nil, err
	}
	n := b.newNode(unix.S_IFREG|perm&0o7777, uid, gid)
	n.nlink = 0
	n.linkable = linkable
	return b.open(n)
}

// Open opens the regular file at p.
func (b *Backend) Open(p string) (*Handle, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.lookup(p)
	if err != nil {
		return nil, err
	}
	return b.open(n)
}

func (b *Backend) open(n *node) (*Handle, error) {
	switch {
	case n.isDir():
		return nil, syscall.EISDIR
	case !n.isReg():
		return nil, syscall.ENXIO
	}
	n.opens++
	return &Handle{b: b, n: n}, nil
}

// Truncate sets the size of the regular file at p.
func (b *Backend) Truncate(p string, size int64) error {
	h, err := b.Open(p)
	if err != nil {
		return err
	}
	defer h.Close() //nolint:errcheck // cannot fail
	return h.Truncate(size)
}

// Close lets go of the file.  The data of one with no name left goes with its last handle.
func (h *Handle) Close() error {
	h.b.mu.Lock()
	defer h.b.mu.Unlock()
	if h.n == nil {
		return syscall.EBADF
	}
	h.n.opens--
	h.b.release(h.n)
	h.n = nil
	return nil
}

// Info is what the file says of itself.
func (h *Handle) Info() (Info, error) {
	h.b.mu.Lock()
	defer h.b.mu.Unlock()
	if err := h.live(); err != nil {
		return Info{}, err
	}
	return h.b.info(h.n), nil
}

// live is why the handle cannot be used, if it cannot: it was closed, or the filesystem was.
func (h *Handle) live() error {
	if h.n == nil || h.b.closed {
		return syscall.EBADF
	}
	return nil
}

// ensureFile makes the anonymous file behind a regular file, which it does not have until it holds something.
func (b *Backend) ensureFile(n *node) error {
	if n.file != nil {
		return nil
	}
	f, err := b.newFile()
	if err != nil {
		return err
	}
	n.file = f
	return nil
}

// ReadAt reads from the file at off, as pread(2): fewer than len(p) bytes at the end of it, none past it (io.EOF).
func (h *Handle) ReadAt(p []byte, off int64) (int, error) {
	h.b.mu.Lock()
	defer h.b.mu.Unlock()
	if err := h.live(); err != nil {
		return 0, err
	}
	if off < 0 {
		return 0, syscall.EINVAL
	}
	n := h.n
	if len(p) == 0 {
		return 0, nil
	}
	if off >= n.size {
		return 0, io.EOF
	}
	want := p
	if int64(len(want)) > n.size-off {
		want = want[:n.size-off]
	}
	got, err := n.file.ReadAt(want, off) // a file of any size has its anonymous file, made when it was first written or truncated up
	h.b.touchAtime(n)
	if err == nil && got < len(p) {
		err = io.EOF
	}
	return got, err
}

// WriteAt writes to the file at off, as pwrite(2), growing it if it must.  What does not fit under the limit is not written: a write that fits in part is a short one, with ENOSPC, and one that fits not at all writes nothing.
func (h *Handle) WriteAt(p []byte, off int64) (int, error) {
	h.b.mu.Lock()
	defer h.b.mu.Unlock()
	if err := h.live(); err != nil {
		return 0, err
	}
	if off < 0 {
		return 0, syscall.EINVAL
	}
	if len(p) == 0 {
		return 0, nil
	}
	n := h.n
	var short error
	if h.b.limit > 0 && off+int64(len(p)) > n.size {
		// the file may end no later than where its growth has room for, and what is written is what lands before that
		if maxEnd := n.size + h.b.limit - h.b.used; off+int64(len(p)) > maxEnd {
			if maxEnd <= off {
				return 0, syscall.ENOSPC
			}
			p, short = p[:maxEnd-off], syscall.ENOSPC
		}
	}
	if err := h.b.ensureFile(n); err != nil {
		return 0, err
	}
	written, err := n.file.WriteAt(p, off)
	if end := off + int64(written); end > n.size {
		h.b.used += end - n.size
		n.size = end
	}
	if written > 0 {
		h.b.touch(n, true)
	}
	if err == nil {
		err = short
	}
	return written, err
}

// Truncate sets the size of the file, which fails ENOSPC if growing it would take the total over the limit.
func (h *Handle) Truncate(size int64) error {
	h.b.mu.Lock()
	defer h.b.mu.Unlock()
	if err := h.live(); err != nil {
		return err
	}
	if size < 0 {
		return syscall.EINVAL
	}
	n := h.n
	if size == n.size {
		h.b.touch(n, true)
		return nil
	}
	if grow := size - n.size; grow > 0 && h.b.limit > 0 && h.b.used+grow > h.b.limit {
		return syscall.ENOSPC
	}
	if n.file != nil || size > 0 {
		if err := h.b.ensureFile(n); err != nil {
			return err
		}
		if err := n.file.Truncate(size); err != nil {
			return err
		}
	}
	h.b.used += size - n.size
	n.size = size
	h.b.touch(n, true)
	return nil
}

// Fd is the host descriptor of the file's anonymous file, for mmap and for handing to a guest; the file is made if it has none yet.  It is the backend's to close, never the caller's.
func (h *Handle) Fd() (uintptr, error) {
	h.b.mu.Lock()
	defer h.b.mu.Unlock()
	if err := h.live(); err != nil {
		return 0, err
	}
	if err := h.b.ensureFile(h.n); err != nil {
		return 0, err
	}
	return h.n.file.Fd(), nil
}

// Whiteout makes the name at p a deleted one: what is there is removed (a directory only if it has no entries but deleted names), and a whiteout takes its place, which says that no layer below the tree is to show an entry of that name.  The directory it goes in has to be there.
func (b *Backend) Whiteout(p string, uid, gid uint32) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	dir, name, err := b.lookupParent(p)
	if err != nil {
		if errors.Is(err, syscall.EEXIST) { // the root
			return syscall.EBUSY
		}
		return err
	}
	if existing, ok := dir.children[name]; ok {
		if existing.whiteout {
			return nil
		}
		if existing.isDir() && existing.entries() > 0 {
			return syscall.ENOTEMPTY
		}
		b.removeEntry(dir, name)
	}
	w := b.newNode(unix.S_IFCHR, uid, gid)
	w.whiteout = true
	b.addEntry(dir, name, w)
	return nil
}

// SetOpaque says whether the directory at p hides every entry of that name's directory in the layers below the tree.
func (b *Backend) SetOpaque(p string, opaque bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.lookup(p)
	if err != nil {
		return err
	}
	if !n.isDir() {
		return syscall.ENOTDIR
	}
	n.opaque = opaque
	b.touch(n, false)
	return nil
}

// Inodes is how many files the tree holds, a file of several names once, the root directory among them, and a name that says a file is deleted (a whiteout) not at all, as it is no file.  A file whose last name is gone but that a handle holds open is still one, as a tmpfs's is, until it is closed.
func (b *Backend) Inodes() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.inodes
}

// allocInode counts a file that is about to be made, or says there is no room for it (ENOSPC, as a tmpfs with `nr_inodes=` says).  Whiteouts are no files, and are made without it.
func (b *Backend) allocInode() error {
	if b.maxInodes > 0 && b.inodes >= b.maxInodes {
		return syscall.ENOSPC
	}
	b.inodes++
	return nil
}

// MaxInodes is the most files the tree may have, or zero for no limit.
func (b *Backend) MaxInodes() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.maxInodes
}

// SetLimits changes the most bytes and the most files the tree may hold (zero for none), as a remount of a tmpfs does: EINVAL for a limit that is less than what it holds now.
func (b *Backend) SetLimits(limit, maxInodes int64) error {
	if limit < 0 || maxInodes < 0 {
		return syscall.EINVAL
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var walk func(n *node)
	walk = func(n *node) {
		b.sync(n)
		for _, c := range n.children {
			walk(c)
		}
	}
	walk(b.root)
	if limit > 0 && b.used > limit || maxInodes > 0 && b.inodes > maxInodes {
		return syscall.EINVAL
	}
	b.limit, b.maxInodes = limit, maxInodes
	return nil
}

// Limited reports whether the tree has a size limit.
func (b *Backend) Limited() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limit > 0
}

// Headroom is how many more bytes the regular files may hold: the limit less what they are known to hold, which SyncPath brings up to date for a file a guest writes through its descriptor.  It is meaningless, and zero, for a tree with no limit.
func (b *Backend) Headroom() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit <= 0 {
		return 0
	}
	return max(b.limit-b.used, 0)
}

// SyncPath brings what the tree knows of the file at p up to date with what its anonymous file holds now, and says its size.  It reports false for a name that is not a regular file of the tree.
func (b *Backend) SyncPath(p string) (size int64, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.lookup(p)
	if err != nil || !n.isReg() {
		return 0, false
	}
	b.sync(n)
	return n.size, true
}
