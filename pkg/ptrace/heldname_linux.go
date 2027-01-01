//go:build linux

// A file of a directory layer that a guest holds open is the host's file, which the guest's own kernel reads and writes.  What the supervisor adds to it, the owner and mode the guest sees and the changes by descriptor, it finds by the name the file was opened by, which is no use once the file has been moved (the name is another's, or none), replaced, or has lost its last name.  The kernel keeps up with where a file is, and says where in /proc, so it is asked.

package ptrace

import (
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// How the name that a descriptor was opened by stands to the file it holds now.
type heldName int

const (
	heldSame  heldName = iota // the name is the file's (or the descriptor is not of a file whose name can change)
	heldMoved                 // the file has another name in a layer that guests change: vpath is it
	heldNone                  // the file has no name in a layer that guests change: it is gone, or is a file of the host's that was hidden
)

// heldNameOf says what the file that the task's descriptor fd holds is called now, given the entry the supervisor has for it.  Only a file of a directory layer, or of the host's below one, can have lost its name: a file of an in-memory tree is held by itself, and the rest are not files the guest can change the name of.
func (s *supervisor) heldNameOf(ctx *simulation.SyscallCtx, fd uintptr, e simulation.FDEntry) (vpath string, state heldName) {
	r, err := ctx.Sim.VFS.Resolve(e.VFSPath, resolveOpts(ctx.Process, false))
	if err != nil {
		// a name in a mount that an in-memory tree takes the changes of was a file of the tree, which the descriptor is a stand-in for, and whose metadata the host does not have
		if m := ctx.Sim.VFS.MountForPath(e.VFSPath); m != nil {
			if w := m.WritableIndex(); w >= 0 && m.Layers[w].Mem != nil {
				return e.VFSPath, heldSame
			}
		}
	}
	if err == nil {
		kind := r.Mode & unix.S_IFMT
		if r.Mem != nil || r.Synthetic || r.Magic || r.ProcFile != nil || r.HostPath == "" || kind != unix.S_IFREG && kind != unix.S_IFDIR { // a file that the supervisor writes is held by itself, and /proc has no name that moves
			return e.VFSPath, heldSame
		}
		if sameFile(heldPath(ctx.HostPID, fd), r.HostPath) {
			return e.VFSPath, heldSame
		}
	}
	// ISOLATION: read of where a supervised task's descriptor leads, in the host's /proc.
	// Checked against: the supervisor file access rule -- the path is built from the ID of a stopped tracee and a descriptor number, and what is read is only compared with the directories of the layers.
	// Safe because: nothing is modified, and the answer decides only which path the supervisor looks up the metadata of the guest's file by.
	link, lerr := os.Readlink(heldPath(ctx.HostPID, fd))
	if lerr != nil {
		return e.VFSPath, heldSame // not to be told: it is as it always was
	}
	if m, rel, deleted, ok := ctx.Sim.VFS.DirLayerOf(link); ok && !deleted {
		return vfs.VPathOfRel(m, rel), heldMoved
	}
	return "", heldNone
}

// heldPath is the path in /proc of the file that the task's descriptor fd holds.
func heldPath(hostPID int, fd uintptr) string {
	return fmt.Sprintf("/proc/%d/fd/%d", hostPID, int32(fd))
}

// sameFile reports whether the two paths lead to one file of the host.
func sameFile(a, b string) bool {
	// ISOLATION: stat of what a supervised task's descriptor leads to, and of the host path the VFS resolved a name to.
	// Checked against: the supervisor file access rule -- the first is built from a stopped tracee's ID, the second is what the VFS resolved.
	// Safe because: nothing is read of either but who they are (device and inode number).
	var x, y unix.Stat_t
	return unix.Stat(a, &x) == nil && unix.Stat(b, &y) == nil && x.Dev == y.Dev && x.Ino == y.Ino
}

// inDirLayer reports whether the host path (the answer of the kernel for a descriptor of the supervisor's that pins a file) is a file of a directory layer that guests change.
func (s *supervisor) inDirLayer(pinned string) bool {
	// ISOLATION: read of where a descriptor of the supervisor's own leads.
	// Checked against: the supervisor file access rule -- the path is that of a descriptor the supervisor opened a moment ago.
	// Safe because: nothing is modified, and the answer is compared with the directories of the layers.
	link, err := os.Readlink(pinned)
	if err != nil {
		return false
	}
	_, _, _, ok := s.sim.VFS.DirLayerOf(link)
	return ok
}

// namelessFile is a file of a directory layer that a guest holds open and that has no name: the host's file, which the supervisor changes through a descriptor of its own that pins it.  What the guest sees of its owner and mode was kept by its name, in the Residual, which went with the name: the file has the host's owner, and the mode its host file has, and a change the guest makes to either is made to the host's file as far as the host user may (which is all of a mode, and the owner as it is).
type namelessFile struct {
	pin        int
	proc       string // the pinned file, as the supervisor names it
	privileged bool   // the guest has CAP_CHOWN, which may give the file to anyone: it cannot be told so, since the host's file is its host user's
}

// namelessFileOf pins the file that the task's descriptor fd holds, if it is a file of a directory layer (nil if it is not, or cannot be pinned), and says what it is.
func (s *supervisor) namelessFileOf(ctx *simulation.SyscallCtx, fd uintptr, creds *vfs.Creds) (*namelessFile, *vfs.Resolved) {
	// ISOLATION: O_PATH open of what a guest descriptor leads to.
	// Checked against: the supervisor file access rule -- the path is built from the ID of a stopped tracee and a descriptor number, and the file is used only if it is in a directory layer that guests change.
	// Safe because: O_PATH gives no access to the file, and the supervisor changes it only through the descriptor it pinned, after it has been seen to be the layer's.
	pin, err := unix.Open(heldPath(ctx.HostPID, fd), unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil
	}
	f := &namelessFile{pin: pin, proc: fmt.Sprintf("/proc/self/fd/%d", pin), privileged: creds.Capable(unix.CAP_CHOWN)}
	var st unix.Stat_t
	if unix.Fstat(pin, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || !s.inDirLayer(f.proc) {
		f.close()
		return nil, nil
	}
	r := &vfs.Resolved{Mode: st.Mode, UID: st.Uid, GID: st.Gid}
	if st.Uid == uint32(os.Getuid()) {
		r.UID = creds.EUID // the host's user is the guest's, as far as the guest can tell: it holds the file
	}
	return f, r
}

func (f *namelessFile) close() { unix.Close(f.pin) } //nolint:errcheck // O_PATH

// the changes a guest may make to such a file (see changeAttributes)
func (f *namelessFile) Chmod(perm uint32) error {
	return unix.Fchmodat(unix.AT_FDCWD, f.proc, perm&0o777|0o600, 0) // no special bit is the host's, and the host's user keeps the file
}

func (f *namelessFile) Chown(uid, gid uint32) error {
	err := unix.Fchownat(unix.AT_FDCWD, f.proc, int(uid), int(gid), 0)
	if err == syscall.EPERM && f.privileged {
		return nil
	}
	return err
}

func (f *namelessFile) Utimens(atime, mtime *time.Time) error {
	ts := [2]unix.Timespec{{Nsec: unix.UTIME_OMIT}, {Nsec: unix.UTIME_OMIT}}
	for i, t := range []*time.Time{atime, mtime} {
		if t != nil {
			ts[i] = unix.NsecToTimespec(t.UnixNano())
		}
	}
	return unix.UtimesNanoAt(unix.AT_FDCWD, f.proc, ts[:], 0)
}

func (f *namelessFile) Truncate(size int64) error { return unix.Truncate(f.proc, size) }

// The extended attributes of a file are in the Residual, by its name, which this file has none of.
func (f *namelessFile) Setxattr(string, []byte, int) error { return syscall.EOPNOTSUPP }
func (f *namelessFile) Removexattr(string) error           { return syscall.EOPNOTSUPP }
