//go:build linux

// The layer that guests change: the topmost writable layer of a mount, as an in-memory tree or a directory of the host with its Residual.  The rules of who may change what are the callers' (pkg/ptrace); a Store gives the errors of the shape of a tree (a name that is missing, taken, not a directory, not empty) and does what it was asked, in whatever way its layer keeps files.

package vfs

import (
	"syscall"
	"time"

	"github.com/values-conflict/simulacra/pkg/vfs/inode"
	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// Store is a writable layer, by the paths of its own (absolute, cleaned, with no symbolic link to follow in them).
type Store interface {
	// Kind is the type and permission bits the layer has of rel as the guest sees them, ENOENT if the layer has no entry of the name (a name it hides is none).
	Kind(rel string) (uint32, error)

	Mkdir(rel string, perm, uid, gid uint32) error
	Symlink(target, rel string, uid, gid uint32) error
	// Mknod makes a regular file, FIFO, socket, or device node, by the type bits of mode.
	Mknod(rel string, mode uint32, rdev uint64, uid, gid uint32) error
	Link(oldRel, newRel string) error
	Unlink(rel string) error
	Rmdir(rel string) error
	Rename(oldRel, newRel string, flags uint32) error
	// Whiteout makes rel a name that has nothing behind it, though a layer below has an entry of it, and removes what the layer has there.
	Whiteout(rel string, uid, gid uint32) error
	// SetOpaque hides, or stops hiding, what the layers below have of the directory rel.
	SetOpaque(rel string, opaque bool) error

	Chmod(rel string, perm uint32) error
	Chown(rel string, uid, gid uint32) error
	Utimens(rel string, atime, mtime *time.Time) error
	Truncate(rel string, size int64) error
	Setxattr(rel, name string, value []byte, flags int) error
	Removexattr(rel, name string) error

	// CopyFile makes the regular file rel with the data and metadata of r, a file of a layer below.  A file that cannot be copied whole is not left.
	CopyFile(rel string, r *Resolved) error
	// Adopt carries over to the copy at rel what the record of the entry it was copied from says besides its owner and mode: its attributes, and the device it stands for.
	Adopt(rel string, rec *inode.ResidualRecord) error
}

// memStore is the Store of an in-memory layer.
type memStore struct{ *mem.Backend }

var _ Store = memStore{}

func (s memStore) Kind(rel string) (uint32, error) {
	info, err := s.Lstat(rel)
	if err != nil {
		return 0, err
	}
	if info.Whiteout {
		return 0, syscall.ENOENT
	}
	return info.Mode, nil
}

func (s memStore) CopyFile(rel string, r *Resolved) error { return copyFileUp(s.Backend, rel, r) }

func (s memStore) Adopt(string, *inode.ResidualRecord) error { return nil }

// storeOf is the Store of layer w of m.
func (v *VirtualFS) storeOf(m *Mount, w int) Store {
	l := m.Layers[w]
	if l.Mem != nil {
		return memStore{l.Mem}
	}
	return &dirStore{v: v, m: m, w: w, l: l}
}

// isDirMode and the like: the type of a mode word.
func isDirMode(mode uint32) bool { return mode&unix.S_IFMT == unix.S_IFDIR }
