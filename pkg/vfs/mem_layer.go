//go:build linux

// A layer that is an in-memory tree (pkg/vfs/mem) rather than a directory of the host: what it takes for the resolution of a path, the listing of a directory, and the metadata of an entry to read one as they read the other.

package vfs

import (
	"errors"
	"io/fs"
	"path"
	"reflect"
	"syscall"
	"time"

	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// MemHostPath is the host path a guest's kernel is given to open for a directory of an in-memory layer, which has none of its own: the host's root, a directory that exists wherever the supervisor runs.  What the guest reads from the descriptor is the supervisor's (a listing it serves, a stat it answers), never what the kernel would say of this.
const MemHostPath = "/"

// IsMem reports whether the layer is an in-memory tree.
func (l Layer) IsMem() bool { return l.Mem != nil }

// lstat is what the layer says of rel, as a host directory's lstat would.
func (l Layer) lstat(rel string) (fs.FileInfo, error) {
	if l.Mem == nil {
		return l.Backend.Lstat(rel)
	}
	info, err := l.Mem.Lstat(rel)
	if err != nil {
		return nil, err
	}
	return memInfo{name: path.Base(rel), info: info}, nil
}

// readDir is the entries of the directory rel, with what each says of itself.
func (l Layer) readDir(rel string) ([]fs.FileInfo, error) {
	if l.Mem == nil {
		return l.Backend.ReadDir(rel)
	}
	entries, err := l.Mem.ReadDir(rel)
	if err != nil {
		return nil, err
	}
	out := make([]fs.FileInfo, len(entries))
	for i, e := range entries {
		out[i] = memInfo{name: e.Name, info: e.Info}
	}
	return out, nil
}

// readlink is the target of the symbolic link at rel.
func (l Layer) readlink(rel string) (string, error) {
	if l.Mem == nil {
		return l.Backend.Readlink(rel)
	}
	return l.Mem.Readlink(rel)
}

// hostDir is the host directory the layer's files are under, "" for a layer that has none.
func (l Layer) hostDir() string {
	if l.Mem != nil {
		return ""
	}
	return l.Backend.Dir()
}

// close lets go of what the layer holds, after writing the changes that its Residual has been keeping back.
func (l Layer) close() error {
	var kept error
	if l.Residual != nil {
		kept = l.Residual.Close()
	}
	if l.Mem != nil {
		return errors.Join(kept, l.Mem.Close())
	}
	return errors.Join(kept, l.Backend.Close())
}

// hostPath is the host path of rel in the layer, which is what the guest's kernel opens for it (info is what the layer says of it): none for an in-memory layer's regular files (whose data is a descriptor of the supervisor's, handed to the guest), the host's root for its directories, for a FIFO or socket the real one that stands behind it, if one does, and for a character device the host's device of the same kind if the synthetic /dev has it.
func (l Layer) hostPath(rel string, info fs.FileInfo) string {
	switch {
	case l.Mem == nil:
		return joinHostPath(l.Backend.Dir(), rel)
	case info.IsDir():
		return MemHostPath
	default:
		if m, ok := info.(memInfo); ok {
			if m.info.Mode&unix.S_IFMT == unix.S_IFCHR {
				host, _ := DeviceHostPath(unix.Major(m.info.Rdev), unix.Minor(m.info.Rdev))
				return host
			}
			return m.info.Backing
		}
		return ""
	}
}

// memInfo is a node of an in-memory layer as fs.FileInfo, with the stat the host would have given a file of a directory layer in Sys.
type memInfo struct {
	name string
	info mem.Info
}

func (m memInfo) Name() string       { return m.name }
func (m memInfo) Size() int64        { return m.info.Size }
func (m memInfo) ModTime() time.Time { return m.info.Mtime }
func (m memInfo) IsDir() bool        { return m.info.IsDir() }
func (m memInfo) Sys() any           { return memStat(m.info) }

// Mode is the file mode as Go says it: the permission bits, and a bit for the type and for each of setuid, setgid and sticky.
func (m memInfo) Mode() fs.FileMode {
	mode := fs.FileMode(m.info.Mode & 0o777)
	switch m.info.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		mode |= fs.ModeDir
	case unix.S_IFLNK:
		mode |= fs.ModeSymlink
	case unix.S_IFIFO:
		mode |= fs.ModeNamedPipe
	case unix.S_IFSOCK:
		mode |= fs.ModeSocket
	case unix.S_IFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case unix.S_IFBLK:
		mode |= fs.ModeDevice
	}
	if m.info.Mode&unix.S_ISUID != 0 {
		mode |= fs.ModeSetuid
	}
	if m.info.Mode&unix.S_ISGID != 0 {
		mode |= fs.ModeSetgid
	}
	if m.info.Mode&unix.S_ISVTX != 0 {
		mode |= fs.ModeSticky
	}
	return mode
}

// memStat is what a node says of itself as a `struct stat`.  Its device is its tree's own (zero if it was given none), since a number of the host's would be none of the guest's to see.
func memStat(i mem.Info) *syscall.Stat_t {
	st := &syscall.Stat_t{
		Dev:     i.Dev,
		Ino:     i.Ino,
		Mode:    i.Mode,
		Uid:     i.UID,
		Gid:     i.GID,
		Rdev:    i.Rdev,
		Size:    i.Size,
		Blksize: 4096,
		Blocks:  i.Blocks,
		Atim:    syscall.NsecToTimespec(i.Atime.UnixNano()),
		Mtim:    syscall.NsecToTimespec(i.Mtime.UnixNano()),
		Ctim:    syscall.NsecToTimespec(i.Ctime.UnixNano()),
	}
	// the link count is a different width on each architecture
	reflect.ValueOf(st).Elem().FieldByName("Nlink").SetUint(uint64(i.Nlink))
	return st
}

// isWhiteoutInfo reports whether what a layer says of a name is that it is deleted.
func isWhiteoutInfo(info fs.FileInfo) bool {
	m, ok := info.(memInfo)
	return ok && m.info.Whiteout
}

// isOpaque reports whether the directory rel of the layer hides what the layers below it have of it: a Residual says so of a host directory, and the tree itself of its own.
func (l Layer) isOpaque(rel string) bool {
	if l.Mem != nil {
		info, err := l.Mem.Lstat(rel)
		return err == nil && info.Opaque
	}
	if l.Residual == nil {
		return false
	}
	rec := l.Residual.Get(rel)
	return rec != nil && rec.Opaque
}

// HeldResolved is what a file of an in-memory tree says of itself as a resolution of its name would, for what is answered by a descriptor of it, whatever name it has now or if it has none: the metadata and the stat, and nothing of where it is.
func HeldResolved(info mem.Info) *Resolved {
	return &Resolved{Info: memInfo{info: info}, Mode: info.Mode, UID: info.UID, GID: info.GID}
}
