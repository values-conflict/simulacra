//go:build linux

// What a guest makes in a directory layer of the host that its changes go to: the file that an open with O_CREAT asks for.  The rest of what changes there is by the same rules as a tree's (memops_linux.go), served by the layer's Store.

package ptrace

import (
	"errors"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// createOnHost makes the file that the guest's open of vpath with O_CREAT asks for, where the directory it is in is one of a directory layer that guests change, and says whether it was made here: the kernel is then only to open it.  It is not made for a directory of any other layer, which is EROFS as a read-only one is.  A file that is there already when it comes to be made, which another task made a moment ago, is opened as it is if the open is not exclusive.
func (s *supervisor) createOnHost(ctx *simulation.SyscallCtx, vpath string, flags int32, mode uint32, opts vfs.ResolveOpts) (made bool, afterOpen func(), errno syscall.Errno) {
	creds := opts.Creds
	target, err := ctx.Sim.VFS.CreateTarget(vpath, opts)
	switch {
	case err != nil:
		return false, nil, vfs.ErrnoOf(err) // EROFS where no layer takes it
	case target.Mem != nil: // coverage exception: a tree has dealt with it before this
		return false, nil, syscall.EROFS
	case target.Slash:
		return false, nil, syscall.EISDIR // a file is not made with a slash after its name
	case !mayChangeDirectory(creds, target.Parent):
		return false, nil, syscall.EACCES
	}
	gid := creds.EGID
	if target.Parent.Mode&unix.S_ISGID != 0 {
		gid = target.Parent.GID
	}
	perm := mode &^ guestUmask(ctx.Process.HostTGID()) & 0o7777
	if err := target.Store.Mknod(target.Rel, unix.S_IFREG|perm, 0, creds.EUID, gid); err != nil {
		if errors.Is(err, syscall.EEXIST) && flags&unix.O_EXCL == 0 {
			return false, nil, 0
		}
		return false, nil, vfs.ErrnoOf(err)
	}
	return true, target.AfterOpen(perm), 0
}
