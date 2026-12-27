//go:build linux

// The guest's mount(2) and umount2(2), as far as a tmpfs goes: a guest that is allowed to may make a tmpfs on a directory of its view, change the flags and limits of one it made (a remount), and remove it.  What it makes is one of the simulation's mounts, a layer that is a tree (pkg/vfs/mem), in the mount table the resolver reads, with nothing of the host's in it; so nothing is mounted for real, and it needs nothing of the host.  Mounts of any other kind, and a bind, a move, or a change of propagation, are refused (EPERM) as before: they are for the phase that serves them.  A mount the supervisor made from the command line is not the guest's to change.

package ptrace

import (
	"slices"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// mayMount is whether a guest may change the mount table: what CAP_SYS_ADMIN allows, which here is virtual root, the only privilege a guest has.  It is the one place that is decided, as the access checks are.
func mayMount(c *simulation.SharedCreds) bool { return c.Snapshot().Privileged() }

// the flags of mount(2) that make a mount something other than a new one of a tmpfs
const mountOther = unix.MS_BIND | unix.MS_MOVE | unix.MS_SHARED | unix.MS_PRIVATE | unix.MS_SLAVE | unix.MS_UNBINDABLE

// handleMount serves mount(source, target, type, flags, data) of a tmpfs, and the remount of one.  The kernel copies in the type, the source and the data before it looks at the target, and looks at the target before it asks who is calling, so an address that is not the guest's is EFAULT and a target that is not there is ENOENT whether the guest may mount or not; the source, which a tmpfs has no use for, is read all the same.
func (s *supervisor) handleMount(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	fail := func(errno syscall.Errno) { s.intercept(ctx.Thread, regs, negErrno(errno)) }
	flags := simulation.MountFlags(uint64(ctx.Args[3]))
	copyIn := func(addr uintptr) (string, bool) {
		if addr == 0 { // none was given
			return "", true
		}
		str, errno := readPath(ctx.ReadMem, addr)
		if errno != 0 {
			fail(errno)
			return "", false
		}
		return str, true
	}
	typ, ok := copyIn(ctx.Args[2])
	if !ok {
		return
	}
	if _, ok = copyIn(ctx.Args[0]); !ok {
		return
	}
	data, ok := copyIn(ctx.Args[4])
	if !ok {
		return
	}
	vpath, _, ok := s.virtualPath(ctx, regs, atFDCWD, ctx.Args[1], false)
	if !ok {
		return
	}
	r, err := ctx.Sim.VFS.Resolve(vpath, resolveOpts(ctx.Process, true))
	switch {
	case err != nil:
		fail(vfs.ErrnoOf(err))
		return
	case !mayMount(ctx.Process.Creds()):
		fail(syscall.EPERM)
		return
	case flags&(unix.MS_REMOUNT|mountOther) == 0 && ctx.Args[2] == 0: // the type means something only to a new mount, which has to have one
		fail(syscall.EINVAL)
		return
	case flags&mountOther != 0 || flags&unix.MS_REMOUNT == 0 && typ != "tmpfs" && typ != "ramfs":
		fail(syscall.EPERM) // not served yet
		return
	}
	var spec simulation.MountSpec
	simulation.ApplyTmpfsFlags(&spec, flags)
	seen, err := simulation.ApplyTmpfsData(&spec, data, ramPages()*tmpfsPage)
	if err != nil {
		fail(vfs.ErrnoOf(err))
		return
	}
	if flags&unix.MS_REMOUNT != 0 {
		s.remountTmpfs(ctx, regs, r, spec, seen)
		return
	}
	if r.Mode&unix.S_IFMT != unix.S_IFDIR {
		fail(syscall.ENOTDIR)
		return
	}
	// the root of a tmpfs is the mounter's, unless it is said to be another's
	creds := ctx.Process.Creds().Snapshot()
	if spec.UID == nil {
		uid := creds.FsUID
		spec.UID = &uid
	}
	if spec.GID == nil {
		gid := creds.FsGID
		spec.GID = &gid
	}
	m, err := simulation.NewTmpfsMount(r.VPath, spec)
	if err != nil { // coverage exception: the limits come from a parser that makes none negative
		fail(vfs.ErrnoOf(err))
		return
	}
	ctx.Sim.VFS.AddMount(m)
	s.intercept(ctx.Thread, regs, 0)
}

// remountTmpfs changes the flags of the mount that the directory r is the root of, to those of spec (the flags of a remount are the whole set), and the limits that the data had (seen), for a tmpfs the guest made.  A limit below what the tree holds is EINVAL.
func (s *supervisor) remountTmpfs(ctx *simulation.SyscallCtx, regs *ptraceRegs, r *vfs.Resolved, spec simulation.MountSpec, seen simulation.TmpfsSeen) {
	fail := func(errno syscall.Errno) { s.intercept(ctx.Thread, regs, negErrno(errno)) }
	m := r.Mount
	switch {
	case m == nil || r.Rel != "/" || r.Synthetic:
		fail(syscall.EINVAL) // not the root of a mount
		return
	case m.SupervisorOwned:
		fail(syscall.EPERM)
		return
	case m.FSType != vfs.FSTypeTmpfs || len(m.Layers) != 1 || m.Layers[0].Mem == nil:
		fail(syscall.EPERM) // not served yet
		return
	}
	tree := m.Layers[0].Mem
	_, limit := tree.Usage()
	maxInodes := tree.MaxInodes()
	if seen&simulation.SeenSize != 0 {
		limit = spec.Size
	}
	if seen&simulation.SeenInodes != 0 {
		maxInodes = spec.Inodes
	}
	if err := tree.SetLimits(limit, maxInodes); err != nil {
		fail(vfs.ErrnoOf(err))
		return
	}
	next := *m
	next.Layers = slices.Clone(m.Layers)
	next.Layers[0].Writable = spec.ReadOnly == nil || !*spec.ReadOnly
	next.NoSUID, next.NoExec, next.NoDev = spec.NoSUID, spec.NoExec, spec.NoDev
	if !ctx.Sim.VFS.ReplaceMount(m, &next) { // gone since it was found
		fail(syscall.EINVAL)
		return
	}
	s.intercept(ctx.Thread, regs, 0)
}

// handleUmount2 serves umount2(target, flags) of a mount that the guest made: the one at target, with the one it covered showing again.  It is EBUSY while a process has a working directory or a file open in it, or a mount is on it, unless MNT_DETACH, which takes it from the table at once and lets what has it open go on with it.  The kernel checks the flags, then looks up the target, and only then asks who is calling, so an address that is not the guest's is EFAULT and a target that is not there is ENOENT whether the guest may unmount or not.
func (s *supervisor) handleUmount2(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	fail := func(errno syscall.Errno) { s.intercept(ctx.Thread, regs, negErrno(errno)) }
	flags := ctx.Args[1]
	if flags&^(unix.MNT_FORCE|unix.MNT_DETACH|unix.MNT_EXPIRE|unix.UMOUNT_NOFOLLOW) != 0 || flags&unix.MNT_EXPIRE != 0 {
		fail(syscall.EINVAL) // an expiry is not served
		return
	}
	vpath, _, ok := s.virtualPath(ctx, regs, atFDCWD, ctx.Args[0], false)
	if !ok {
		return
	}
	r, err := ctx.Sim.VFS.Resolve(vpath, resolveOpts(ctx.Process, flags&unix.UMOUNT_NOFOLLOW == 0))
	if err != nil {
		fail(vfs.ErrnoOf(err))
		return
	}
	if !mayMount(ctx.Process.Creds()) {
		fail(syscall.EPERM)
		return
	}
	m := r.Mount
	switch {
	case m == nil || r.Rel != "/" || r.Synthetic:
		fail(syscall.EINVAL) // not a mount point
		return
	case m.SupervisorOwned:
		fail(syscall.EPERM)
		return
	}
	detach := flags&unix.MNT_DETACH != 0
	if !detach && s.mountBusy(ctx, m) {
		fail(syscall.EBUSY)
		return
	}
	ctx.Sim.VFS.RemoveMount(m)
	if !detach { // nothing has it: what it held goes
		for _, l := range m.Layers {
			if l.Mem != nil {
				l.Mem.Close() //nolint:errcheck // there is nothing to do about it
			}
		}
	}
	s.intercept(ctx.Thread, regs, 0)
}

// mountBusy reports whether the mount m is in use: a mount is on it, or some process has its working directory in it, or has a file open in it.
func (s *supervisor) mountBusy(ctx *simulation.SyscallCtx, m *vfs.Mount) bool {
	for _, other := range ctx.Sim.VFS.Mounts() {
		if other.ID > m.ID && other.Target != m.Target && len(other.Target) > len(m.Target) && other.Target[:len(m.Target)] == m.Target && (m.Target == "/" || other.Target[len(m.Target)] == '/') {
			return true
		}
	}
	trees := map[*mem.Backend]bool{}
	for _, l := range m.Layers {
		if l.Mem != nil {
			trees[l.Mem] = true
		}
	}
	in := func(vpath string) bool {
		r, err := ctx.Sim.VFS.Resolve(vpath, vfs.ResolveOpts{})
		return err == nil && r.Mount == m
	}
	return ctx.Sim.EachProcess(func(p *simulation.Process) bool {
		if in(p.CWD()) {
			return true
		}
		for _, e := range p.FDEntries() {
			if e.Hold != nil && trees[e.Hold.Tree] || e.VFSPath != "" && in(e.VFSPath) {
				return true
			}
		}
		return false
	})
}
