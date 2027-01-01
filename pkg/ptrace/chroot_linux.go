//go:build linux

// chroot(2): the root directory of a task is the one place a path is taken from, so a task that has had it moved sees the directory it named as "/", cannot name what is above it, and follows an absolute link from it, as the kernel has it.  That is all it is: a task that still holds a descriptor or a working directory outside the new root can walk out of it by them, as on Linux.

package ptrace

import (
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// handleChroot serves chroot(path): the root of the task, and of every task that shares its filesystem context, is the directory the path names.  The path is looked up, and searched, before the capability to change a root (CAP_SYS_CHROOT, which is virtual root's) is asked of the caller, as the kernel orders them.
func (s *supervisor) handleChroot(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	vpath, _, ok := s.virtualPath(ctx, regs, atFDCWD, ctx.Args[0], false)
	if !ok {
		return
	}
	opts := resolveOpts(ctx.Process, true)
	r, err := ctx.Sim.VFS.Resolve(vpath, opts)
	var errno syscall.Errno
	switch {
	case err != nil:
		errno = vfs.ErrnoOf(err)
	case r.Mode&unix.S_IFMT != unix.S_IFDIR:
		errno = syscall.ENOTDIR
	case !r.HasAccessPerm(opts.Creds, 0o111):
		errno = syscall.EACCES
	case !opts.Creds.Capable(unix.CAP_SYS_CHROOT):
		errno = syscall.EPERM
	}
	if errno != 0 {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return
	}
	ctx.Process.SetRoot(r.VPath)
	s.intercept(ctx.Thread, regs, 0)
}

// seenFromRoot is the virtual path p as a task whose root directory is root sees it: from the root, or as unreachable, which is what the kernel says of a directory that is not under it.
func seenFromRoot(root, p string) string {
	switch {
	case root == "/":
		return p
	case p == root:
		return "/"
	case len(p) > len(root) && p[:len(root)] == root && p[len(root)] == '/':
		return p[len(root):]
	}
	return "(unreachable)" + p
}
