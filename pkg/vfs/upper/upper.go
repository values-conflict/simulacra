// Package upper implements the DirBackend: directory access for one VFS layer, confined to its root via os.Root so path-escape (symlink or ..) cannot cross the layer boundary.  It also owns the COW primitive (temp+rename) that phase 4 write support is built on.
package upper

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/values-conflict/simulacra/internal/scratch"
	"golang.org/x/sys/unix"
)

// DirBackend is one directory VFS layer.  All paths are layer-relative virtual paths ("/" rooted or empty); os.Root confines every operation to the layer directory.
type DirBackend struct {
	root *os.Root
	dir  string // the layer's host directory (for error messages and COW source lookup)

	mu sync.Mutex // serializes the changes made to the layer (see Mutate)
}

// New opens dir as a DirBackend.  dir must exist and be a directory.
func New(dir string) (*DirBackend, error) {
	st, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("open layer %s: %w", dir, err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("open layer %s: not a directory", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open layer %s: %w", dir, err)
	}
	return &DirBackend{root: root, dir: dir}, nil
}

// Dir returns the layer's host directory path.
func (b *DirBackend) Dir() string { return b.dir }

// Mutate runs fn with every other change to the layer held off, so that a change that is a file made and a record of it kept beside it is never seen by another half done.  fn must not call Mutate.
func (b *DirBackend) Mutate(fn func() error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return fn()
}

// normalize maps a virtual path ("/" rooted, possibly empty) to the os.Root-relative form.  Leading slashes are stripped; os.Root's own ..-confinement handles the rest.
func (b *DirBackend) normalize(p string) string {
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return "."
	}
	return p
}

// Lstat stats the entry at p without following a final symlink.  A directory of the supervisor's own (see [scratch.Own]) is not found, wherever the layer meets it: a layer is of the guest's view of the host, and the supervisor's own directories are not in it.  The layer's own root is the guest's, whatever it is.
func (b *DirBackend) Lstat(p string) (fs.FileInfo, error) {
	info, err := b.root.Lstat(b.normalize(p))
	if err == nil && b.normalize(p) != "." && scratch.Own(info) {
		return nil, &fs.PathError{Op: "lstat", Path: p, Err: syscall.ENOENT}
	}
	return info, err
}

// ReadDir lists the entries of directory p (name-sorted, matching os.ReadDir), each already described.  One that cannot be described fails the listing rather than going missing from it.
func (b *DirBackend) ReadDir(p string) ([]fs.FileInfo, error) {
	d, err := b.root.Open(b.normalize(p))
	if err != nil {
		return nil, err
	}
	defer d.Close() //nolint:errcheck
	names, err := d.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	// described here, through the root: before go 1.27 the entries of [os.File.ReadDir] describe themselves later, by a path looked up outside any root
	entries := make([]fs.FileInfo, 0, len(names))
	for _, name := range names {
		info, err := b.root.Lstat(path.Join(b.normalize(p), name))
		switch {
		case errors.Is(err, fs.ErrNotExist): // gone since it was listed; coverage exception: only a concurrent removal gets here
		case err != nil:
			return nil, err
		case scratch.Own(info): // not in the guest's view (see Lstat)
		default:
			entries = append(entries, info)
		}
	}
	sortDirEntries(entries)
	return entries, nil
}

// sortDirEntries sorts by name (os.ReadDir's contract; fs.File.ReadDir does not sort).
func sortDirEntries(entries []fs.FileInfo) {
	for i := 1; i < len(entries); i++ {
		for j := i; j > 0 && entries[j].Name() < entries[j-1].Name(); j-- {
			entries[j], entries[j-1] = entries[j-1], entries[j]
		}
	}
}

// Readlink returns the target of the symlink at p.
func (b *DirBackend) Readlink(p string) (string, error) {
	return b.root.Readlink(b.normalize(p))
}

// Mkdir creates directory p (parents NOT created; use MkdirAll).
func (b *DirBackend) Mkdir(p string, mode os.FileMode) error {
	return b.root.Mkdir(b.normalize(p), mode)
}

// MkdirAll creates p and any missing parents (mode 0755 for parents, mode for p).
func (b *DirBackend) MkdirAll(p string, mode os.FileMode) error {
	return b.root.MkdirAll(b.normalize(p), mode)
}

// Unlink removes the file or symlink at p.
func (b *DirBackend) Unlink(p string) error {
	return b.root.Remove(b.normalize(p))
}

// Rmdir removes the empty directory at p.
func (b *DirBackend) Rmdir(p string) error {
	return b.root.Remove(b.normalize(p))
}

// Rename moves old to new within this layer.  A directory is not moved over one that is there (EEXIST, which is os.Root's rule and not the kernel's); [DirBackend.RenameFlags] is the kernel's.
func (b *DirBackend) Rename(old, new string) error {
	return b.root.Rename(b.normalize(old), b.normalize(new))
}

// RenameFlags is renameat2(2) of old to new within this layer, with its flags (RENAME_NOREPLACE, RENAME_EXCHANGE) and every errno the kernel gives: a directory is moved over an empty one, a file is not moved over a directory (EISDIR), and so on.  The directories that the names are in are opened within the layer, and the names are then single ones, which the kernel does not follow when one is a link.
func (b *DirBackend) RenameFlags(old, new string, flags uint32) error {
	od, oldName, err := b.parent(old)
	if err != nil {
		return err
	}
	defer od.Close() //nolint:errcheck // a directory, read only
	nd, newName, err := b.parent(new)
	if err != nil {
		return err
	}
	defer nd.Close() //nolint:errcheck // a directory, read only
	return unix.Renameat2(int(od.Fd()), oldName, int(nd.Fd()), newName, uint(flags))
}

// parent opens the directory that p is in, within the layer, and returns the last name of p.
func (b *DirBackend) parent(p string) (dir *os.File, name string, err error) {
	d, name := path.Split(b.normalize(p))
	dir, err = b.root.Open(path.Clean(d))
	return dir, name, err
}

// Symlink creates a symlink at p pointing to target.
func (b *DirBackend) Symlink(target, p string) error {
	return b.root.Symlink(target, b.normalize(p))
}

// MknodAsRegular creates a regular file at p (the mknod substitute: the supervisor cannot create real device nodes as non-root, so device nodes are regular files on disk with their device identity recorded in the Residual).
func (b *DirBackend) MknodAsRegular(p string, perm os.FileMode) error {
	f, err := b.root.OpenFile(b.normalize(p), os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	return f.Close()
}

// Link makes new another name of the file old, both in this layer: a symbolic link is linked itself, not what it leads to.
func (b *DirBackend) Link(old, new string) error {
	return b.root.Link(b.normalize(old), b.normalize(new))
}

// Chmod sets the permission bits of the file at p, which is not a symbolic link.  The nine bits of the owner, group and others are the host file's to have, and so are the sticky, setgid and setuid bits of a caller that passes them: a layer with a Residual never does (what the guest sees of those is the Residual's), and one with none passes the bits of a directory, which are no one's gain but its owner's, and the ones that a file has already.
func (b *DirBackend) Chmod(p string, perm os.FileMode) error {
	return b.root.Chmod(b.normalize(p), perm&(0o777|os.ModeSticky|os.ModeSetgid|os.ModeSetuid))
}

// Lchown gives the file at p, a symbolic link itself and not what it leads to, an owner and a group (-1 leaves one as it is).  The host lets only a privileged user give a file to another.
func (b *DirBackend) Lchown(p string, uid, gid int) error {
	return b.root.Lchown(b.normalize(p), uid, gid)
}

// Truncate sets the size of the regular file at p.
func (b *DirBackend) Truncate(p string, size int64) error {
	f, err := b.root.OpenFile(b.normalize(p), os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	if err := f.Truncate(size); err != nil {
		f.Close() //nolint:errcheck // the failure being returned says more
		return err
	}
	return f.Close()
}

// withParent runs fn with a descriptor of the directory that holds p, opened inside the root, and the final name of p, which is for the *at calls the root has no method for.  The name is a single component, so nothing in it can lead out of the root.
func (b *DirBackend) withParent(p string, fn func(dirfd int, name string) error) error {
	dir, name := path.Split(b.normalize(p))
	dir = strings.TrimSuffix(dir, "/")
	if dir == "" {
		dir = "."
	}
	d, err := b.root.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close() //nolint:errcheck // read only
	return fn(int(d.Fd()), name)
}

// Mkfifo makes a FIFO at p.
func (b *DirBackend) Mkfifo(p string, perm os.FileMode) error {
	return b.withParent(p, func(dirfd int, name string) error {
		return unix.Mkfifoat(dirfd, name, uint32(perm&0o777))
	})
}

// MknodSocket makes a socket node at p: the name a program binds, which nothing listens on.
func (b *DirBackend) MknodSocket(p string, perm os.FileMode) error {
	return b.withParent(p, func(dirfd int, name string) error {
		return unix.Mknodat(dirfd, name, unix.S_IFSOCK|uint32(perm&0o777), 0)
	})
}

// Utimens sets the access and modification times of the file at p, a symbolic link itself and not what it leads to; a nil time is left as it is.
func (b *DirBackend) Utimens(p string, atime, mtime *time.Time) error {
	ts := []unix.Timespec{{Nsec: unix.UTIME_OMIT}, {Nsec: unix.UTIME_OMIT}}
	for i, t := range []*time.Time{atime, mtime} {
		if t != nil {
			ts[i] = unix.NsecToTimespec(t.UnixNano())
		}
	}
	return b.withParent(p, func(dirfd int, name string) error {
		return unix.UtimesNanoAt(dirfd, name, ts, unix.AT_SYMLINK_NOFOLLOW)
	})
}

// cowTemp creates the temp file for a COW at p: same directory as the destination (so the final rename is atomic on one filesystem), O_EXCL with a numeric suffix on collision.
func (b *DirBackend) cowTemp(p string, perm os.FileMode) (*os.File, string, error) {
	relDir := b.normalize(path.Dir(p))
	base := path.Base(p)
	for i := 0; i < 100; i++ {
		var rel string
		if i == 0 {
			rel = path.Join(relDir, ".simulacra-cow-"+base)
		} else {
			rel = path.Join(relDir, fmt.Sprintf(".simulacra-cow-%s-%d", base, i))
		}
		f, err := b.root.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
		if err == nil {
			return f, rel, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, "", fmt.Errorf("COW temp create: %w", err)
		}
	}
	return nil, "", fmt.Errorf("COW temp create: too many collisions for %s", p)
}

// CopyFrom COW-copies the file at absSource (an absolute host path in another layer) into this layer at p: data is written to a temp file in the destination directory, then atomically renamed into place.  mtime of the source is preserved so the copy-up is transparent to time-based tools.
func (b *DirBackend) CopyFrom(absSource, p string) (retErr error) {
	src, err := os.Open(absSource)
	if err != nil {
		return fmt.Errorf("COW open source: %w", err)
	}
	defer src.Close()

	st, err := os.Lstat(absSource)
	if err != nil { // coverage exception: only a source removed since it was opened gets here
		return fmt.Errorf("COW stat source: %w", err)
	}
	if !st.Mode().IsRegular() {
		// symlinks, directories, devices: COW applies to regular files only
		return fmt.Errorf("COW: source %s is not a regular file", absSource)
	}

	tmp, tmpRel, err := b.cowTemp(p, st.Mode().Perm())
	if err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			b.root.Remove(tmpRel) //nolint:errcheck // best effort: the failure being returned says more
		}
	}()
	if _, err := io.Copy(tmp, src); err != nil {
		tmp.Close() //nolint:errcheck
		return fmt.Errorf("COW copy: %w", err)
	}
	if err := tmp.Close(); err != nil { // coverage exception: needs the filesystem to fail the close
		return fmt.Errorf("COW close: %w", err)
	}
	if err := b.root.Chtimes(tmpRel, st.ModTime(), st.ModTime()); err != nil { // coverage exception: needs the filesystem to fail on a file just written
		return fmt.Errorf("COW chtimes: %w", err)
	}
	if err := b.root.Rename(tmpRel, b.normalize(p)); err != nil {
		return fmt.Errorf("COW rename: %w", err)
	}
	return nil
}

// Close releases the os.Root.
func (b *DirBackend) Close() error { return b.root.Close() }
