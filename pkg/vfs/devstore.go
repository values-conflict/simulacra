//go:build linux

// The synthetic /dev as the layer that guests change: a name made there is an entry of the devtmpfs's own table (DevFS), over the defaults, and one removed that a default has is a whiteout.  Only what the table can hold is served: directories, symbolic links, and device nodes, which are what udev, MAKEDEV, a bootstrap and a container runtime make; a regular file or a FIFO in /dev, which the table has nowhere to keep the contents of, is EPERM.

package vfs

import (
	"strings"
	"syscall"
	"time"

	"github.com/values-conflict/simulacra/pkg/vfs/inode"
	"golang.org/x/sys/unix"
)

// devStore is the Store of a devtmpfs mount.
type devStore struct{ fs *DevFS }

var _ Store = devStore{}

// devName is the name of the entry at rel, relative to /dev.
func devName(rel string) string { return strings.TrimPrefix(rel, "/") }

func (s devStore) find(rel string) (DevEntry, error) {
	e, ok := s.fs.lookup(devName(rel))
	if !ok || e.Kind == DevWhiteout {
		return DevEntry{}, syscall.ENOENT
	}
	return e, nil
}

func (s devStore) Kind(rel string) (uint32, error) {
	e, err := s.find(rel)
	return e.Mode, err
}

// make adds the entry e at rel, which must be a name that is not taken.
func (s devStore) make(rel string, e DevEntry) error {
	if _, err := s.find(rel); err == nil {
		return syscall.EEXIST
	}
	s.fs.Set(devName(rel), e)
	return nil
}

func (s devStore) Mkdir(rel string, perm, uid, gid uint32) error {
	return s.make(rel, DevEntry{Kind: DevDir, Mode: unix.S_IFDIR | perm&0o7777, UID: uid, GID: gid})
}

func (s devStore) Symlink(target, rel string, uid, gid uint32) error {
	return s.make(rel, DevEntry{Kind: DevSymlink, Mode: unix.S_IFLNK | 0o777, UID: uid, GID: gid, Symlink: target})
}

func (s devStore) Mknod(rel string, mode uint32, rdev uint64, uid, gid uint32) error {
	kind := DevChar
	switch mode & unix.S_IFMT {
	case unix.S_IFCHR:
	case unix.S_IFBLK:
		kind = DevBlock
	default:
		return syscall.EPERM // the table has nowhere to keep the contents of a file, or a FIFO's ends
	}
	return s.make(rel, DevEntry{Kind: kind, Mode: mode&unix.S_IFMT | mode&0o7777, UID: uid, GID: gid, Major: unix.Major(rdev), Minor: unix.Minor(rdev)})
}

func (s devStore) Link(string, string) error { return syscall.EPERM }

// CopyUp makes the entry r, which a default has, the table's own, over it, as it is.
func (s devStore) CopyUp(rel string, r *Resolved) error {
	s.fs.Set(devName(rel), r.Entry)
	return nil
}

// remove takes the entry at rel out of the table, or, if a default has the name, hides it, and the names below it.
func (s devStore) remove(rel string, dir bool) error {
	name := devName(rel)
	e, err := s.find(rel)
	switch {
	case err != nil:
		return err
	case dir && e.Kind != DevDir:
		return syscall.ENOTDIR
	case !dir && e.Kind == DevDir:
		return syscall.EISDIR
	case dir && s.fs.hasBelow(name):
		return syscall.ENOTEMPTY
	}
	s.fs.drop(name)
	if _, isDefault := devDefaults[name]; isDefault {
		s.fs.Set(name, DevEntry{Kind: DevWhiteout})
	}
	return nil
}

func (s devStore) Unlink(rel string) error { return s.remove(rel, false) }
func (s devStore) Rmdir(rel string) error  { return s.remove(rel, true) }

func (s devStore) Whiteout(rel string, _, _ uint32) error {
	name := devName(rel)
	if _, err := s.find(rel); err != nil {
		return err
	}
	s.fs.dropTree(name)
	s.fs.Set(name, DevEntry{Kind: DevWhiteout})
	return nil
}

func (s devStore) SetOpaque(string, bool) error { return nil }

func (s devStore) Rename(oldRel, newRel string, flags uint32) error {
	switch {
	case flags&^unix.RENAME_NOREPLACE != 0:
		return syscall.EINVAL
	case oldRel == newRel:
		return nil
	}
	e, err := s.find(oldRel)
	if err != nil {
		return err
	}
	if existing, err := s.find(newRel); err == nil {
		switch {
		case flags&unix.RENAME_NOREPLACE != 0:
			return syscall.EEXIST
		case existing.Kind == DevDir && e.Kind != DevDir:
			return syscall.EISDIR
		case existing.Kind != DevDir && e.Kind == DevDir:
			return syscall.ENOTDIR
		case existing.Kind == DevDir && s.fs.hasBelow(devName(newRel)):
			return syscall.ENOTEMPTY
		}
	}
	s.fs.rename(devName(oldRel), devName(newRel))
	return nil
}

// change changes the entry at rel, which becomes the table's own if a default has it.
func (s devStore) change(rel string, fn func(*DevEntry)) error {
	e, err := s.find(rel)
	if err != nil {
		return err
	}
	fn(&e)
	s.fs.Set(devName(rel), e)
	return nil
}

func (s devStore) Chmod(rel string, perm uint32) error {
	return s.change(rel, func(e *DevEntry) { e.Mode = e.Mode&unix.S_IFMT | perm&0o7777 })
}

func (s devStore) Chown(rel string, uid, gid uint32) error {
	return s.change(rel, func(e *DevEntry) {
		if uid != ^uint32(0) {
			e.UID = uid
		}
		if gid != ^uint32(0) {
			e.GID = gid
		}
	})
}

// Utimens has no times to set: the table keeps none, and the stat of an entry of /dev has none of its own.
func (s devStore) Utimens(rel string, _, _ *time.Time) error {
	_, err := s.find(rel)
	return err
}

// Truncate of a device is nothing to do; of a directory or a link it is not asked.
func (s devStore) Truncate(rel string, _ int64) error {
	_, err := s.find(rel)
	return err
}

func (s devStore) Setxattr(rel, _ string, _ []byte, _ int) error {
	if _, err := s.find(rel); err != nil {
		return err
	}
	return syscall.EOPNOTSUPP
}

func (s devStore) Removexattr(rel, _ string) error { return s.Setxattr(rel, "", nil, 0) }

func (s devStore) CopyFile(string, *Resolved) error { return syscall.EPERM }

func (s devStore) Adopt(string, *inode.ResidualRecord) error { return nil }
