//go:build linux

// Syscalls that name files.  Each is anchored in the guest's view, and then either answered by the supervisor or passed through with the host path substituted; one that cannot be is failed.

package ptrace

import (
	"fmt"
	"path"
	"strconv"
	"strings"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// syscalls newer than the constants available to this module
const (
	sysFchmodat2     = 452
	sysSetxattrat    = 463
	sysGetxattrat    = 464
	sysListxattrat   = 465
	sysRemovexattrat = 466
)

// exists reports whether the guest's view has a directory at vpath (of a task's working directory, which it can remove).
func (s *supervisor) exists(ctx *simulation.SyscallCtx, vpath string) bool {
	_, err := ctx.Sim.VFS.Resolve(vpath, resolveOpts(ctx.Process, true))
	return err == nil
}

// atCWD reports whether dirfd is AT_FDCWD.  gcc zero-extends the 32-bit constant instead of sign-extending it; the kernel truncates to int either way, so both encodings must be recognized.
func atCWD(dirfd uintptr) bool { return int32(dirfd) == int32(unix.AT_FDCWD) }

// dirfdBase returns the virtual path that names relative to dirfd start from.
func dirfdBase(proc *simulation.Process, dirfd uintptr) (string, syscall.Errno) {
	if atCWD(dirfd) {
		return proc.CWD(), 0
	}
	e, ok := proc.GetFD(simulation.VirtualFD(int32(dirfd)))
	switch {
	case !ok:
		// not a descriptor the VFS knows: where it points on the host is no answer, but a pipe, a socket, a file of memory or the like is open, and is no directory
		if link := descriptorLink(proc.HostPID(), dirfd); link != "" && (link[0] != '/' || strings.HasPrefix(link, "/memfd:")) {
			return "", syscall.ENOTDIR
		}
		return "", syscall.EBADF
	case e.VFSPath == "":
		return "", syscall.ENOTDIR
	}
	return e.VFSPath, 0
}

// joinVPath anchors a name at a directory's virtual path.  Dot segments are left for resolution, which has to follow symlinks before it can apply "..".
func joinVPath(base, name string) string {
	switch {
	case name == "": // a program that is run by an empty name, which is looked for in each directory of the path
		return base
	case name[0] == '/':
		return name
	case base == "" || base == "/":
		return "/" + name
	}
	return base + "/" + name
}

// virtualPath reads the path argument at addr and anchors it in the guest's view, at the working directory or at the directory open as dirfd.  emptyPath is AT_EMPTY_PATH, under which byFD reports that the call is about dirfd itself.  When ok is false the syscall has been failed.
func (s *supervisor) virtualPath(ctx *simulation.SyscallCtx, regs *ptraceRegs, dirfd, addr uintptr, emptyPath bool) (vpath string, byFD, ok bool) {
	var name string
	if !emptyPath || addr != 0 {
		if name, ok = s.guestPath(ctx, regs, addr); !ok {
			return "", false, false
		}
	}
	if name == "" {
		switch {
		case !emptyPath:
			s.intercept(ctx.Thread, regs, negErrno(syscall.ENOENT))
			return "", false, false
		case atCWD(dirfd):
			return ctx.Process.CWD(), false, true
		}
		return "", true, true
	}
	if name[0] == '/' {
		return anchored(ctx.Process, name), false, true // dirfd is not consulted
	}
	base, errno := dirfdBase(ctx.Process, dirfd)
	if errno != 0 {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return "", false, false
	}
	if atCWD(dirfd) && (name == ".." || strings.HasPrefix(name, "../")) {
		// a directory that has been removed still has the one it was in, which ".." leads to (the lookup goes through the directory, which is not there, and so would find nothing)
		for (name == ".." || strings.HasPrefix(name, "../")) && base != "/" && !s.exists(ctx, base) {
			base, name = path.Dir(base), strings.TrimPrefix(strings.TrimPrefix(name, ".."), "/")
		}
		if name == "" {
			return base, false, true
		}
	}
	return joinVPath(base, name), false, true
}

// anchored is the virtual path of the absolute name, which a task that has had its root moved (chroot) takes from there.
func anchored(proc *simulation.Process, name string) string {
	if root := proc.Root(); root != "/" {
		return underRoot(root, name)
	}
	return name
}

// underRoot is the virtual path of the absolute name as seen from the root directory root: where the name, which starts with a slash, is below it.  Dot segments are left for resolution, which stops ".." at the root.
func underRoot(root, name string) string {
	return strings.TrimSuffix(root, "/") + name
}

// resolveOpts is the context in which proc's paths resolve: its credentials, its root directory, and its own identity for /proc/self.
func resolveOpts(proc *simulation.Process, follow bool) vfs.ResolveOpts {
	root := proc.Root()
	opts := vfs.ResolveOpts{
		Follow: follow,
		Creds:  toVFSCreds(proc.Creds()),
		// the kernel's working directory is where the process started, and its root the host's: both links are the guest's own
		Self: &vfs.Self{TGID: proc.HostTGID(), TID: proc.HostPID(), Exe: proc.Exe(), Cwd: simulation.SeenFromRoot(root, proc.CWD()), Root: "/"},
	}
	if view := proc.ProcView(); view != nil { // the guest's /proc is of the tasks of its PID namespace, by the IDs it has for them
		opts.Self.Procs = view
		opts.Self.VTGID, opts.Self.VTID = int(proc.Leader().VirtualPID()), int(proc.VirtualTID())
	}
	if root != "/" { // ".." at the root stays there, and a link to an absolute path starts there
		opts.Limits = &vfs.Limits{Root: root, InRoot: true, Chroot: true}
	}
	return opts
}

// resolve resolves vpath for the calling task, failing the syscall if it cannot.
func (s *supervisor) resolve(ctx *simulation.SyscallCtx, regs *ptraceRegs, vpath string, follow bool) (*vfs.Resolved, bool) {
	r, err := ctx.Sim.VFS.Resolve(vpath, resolveOpts(ctx.Process, follow))
	if err != nil {
		s.intercept(ctx.Thread, regs, negErrno(vfs.ErrnoOf(err)))
		return nil, false
	}
	return r, true
}

// handleInotifyAddWatch passes the watch of a host file to the kernel, with the host path.  A file of an in-memory tree is ENOSPC, the answer that a program takes to mean that it cannot watch and has to poll: the kernel would see nothing happen to it, since what a guest does to one by its descriptor is the kernel's to do on the supervisor's anonymous file, and what it does by name is the supervisor's, neither of which the kernel's watch can see; and the host path of one of its directories is the host's root, which a watch on it would be, in silence.
func (s *supervisor) handleInotifyAddWatch(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	if descriptorLink(ctx.HostPID, ctx.Args[0]) != "anon_inode:inotify" {
		return // the kernel's to refuse (EBADF, EINVAL), before it looks at the name
	}
	vpath, byFD, ok := s.virtualPath(ctx, regs, atFDCWD, ctx.Args[1], false)
	if !ok || byFD {
		return
	}
	r, ok := s.resolve(ctx, regs, vpath, ctx.Args[2]&unix.IN_DONT_FOLLOW == 0)
	switch {
	case !ok:
	case r.Mem != nil:
		s.intercept(ctx.Thread, regs, negErrno(syscall.ENOSPC))
	default:
		s.redirectPath(ctx, regs, 1, r.HostPath)
	}
}

// ---- mutations (a host directory is read-only until phase 4) -----------------

// mutation describes how a syscall that would change the filesystem names its target, so that it can fail the way it would on a read-only mount.
type mutation struct {
	dirfd   int  // argument holding the directory descriptor, or noArg for the working directory
	path    int  // argument holding the path, or noArg when the target is the descriptor in dirfd
	creates bool // the target must not exist yet
}

const noArg = -1

var mutations = map[uintptr]mutation{
	sysMkdir:              {noArg, 0, true},
	unix.SYS_MKDIRAT:      {0, 1, true},
	sysMknod:              {noArg, 0, true},
	unix.SYS_MKNODAT:      {0, 1, true},
	sysSymlink:            {noArg, 1, true},
	unix.SYS_SYMLINKAT:    {1, 2, true},
	sysLink:               {noArg, 1, true},
	unix.SYS_LINKAT:       {2, 3, true},
	sysUnlink:             {noArg, 0, false},
	unix.SYS_UNLINKAT:     {0, 1, false},
	sysRmdir:              {noArg, 0, false},
	sysRename:             {noArg, 0, false},
	unix.SYS_RENAMEAT:     {0, 1, false},
	unix.SYS_RENAMEAT2:    {0, 1, false},
	unix.SYS_TRUNCATE:     {noArg, 0, false},
	sysChmod:              {noArg, 0, false},
	unix.SYS_FCHMODAT:     {0, 1, false},
	sysFchmodat2:          {0, 1, false},
	sysChown:              {noArg, 0, false},
	sysLchown:             {noArg, 0, false},
	unix.SYS_FCHOWNAT:     {0, 1, false},
	sysUtime:              {noArg, 0, false},
	sysUtimes:             {noArg, 0, false},
	sysFutimesat:          {0, 1, false},
	unix.SYS_UTIMENSAT:    {0, 1, false},
	unix.SYS_SETXATTR:     {noArg, 0, false},
	unix.SYS_LSETXATTR:    {noArg, 0, false},
	unix.SYS_REMOVEXATTR:  {noArg, 0, false},
	unix.SYS_LREMOVEXATTR: {noArg, 0, false},
	sysSetxattrat:         {0, 1, false},
	sysRemovexattrat:      {0, 1, false},
	unix.SYS_FTRUNCATE:    {0, noArg, false},
	unix.SYS_FCHMOD:       {0, noArg, false},
	unix.SYS_FCHOWN:       {0, noArg, false},
	unix.SYS_FSETXATTR:    {0, noArg, false},
	unix.SYS_FREMOVEXATTR: {0, noArg, false},
}

// handleMutation fails a syscall that would change the filesystem by path.  One that names a descriptor instead is for [supervisor.changeDescriptor].
func (s *supervisor) handleMutation(ctx *simulation.SyscallCtx, regs *ptraceRegs, m mutation) {
	dirfd := atFDCWD
	if m.dirfd != noArg {
		dirfd = ctx.Args[m.dirfd]
	}
	// utimensat and futimesat name the descriptor itself by passing no path
	nullPath := (ctx.Nr == unix.SYS_UTIMENSAT || ctx.Nr == sysFutimesat) && ctx.Args[1] == 0
	if m.path == noArg || nullPath {
		if nullPath && ctx.Nr == unix.SYS_UTIMENSAT && ctx.Args[3] != 0 {
			s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
			return
		}
		s.changeDescriptor(ctx, regs, dirfd)
		return
	}
	flagArg, takesEmpty := emptyPathFlags[ctx.Nr]
	vpath, byFD, ok := s.virtualPath(ctx, regs, dirfd, ctx.Args[m.path], takesEmpty && ctx.Args[flagArg]&unix.AT_EMPTY_PATH != 0)
	if !ok {
		return
	}
	if byFD {
		s.changeDescriptor(ctx, regs, dirfd)
		return
	}
	if s.mutateLayer(ctx, regs, vpath) { // the tree of an in-memory layer can be changed
		return
	}
	errno := syscall.EROFS
	opts := resolveOpts(ctx.Process, false)
	_, err := ctx.Sim.VFS.Resolve(vpath, opts)
	switch {
	case m.creates && ctx.Sim.VFS.Reserved(vpath, opts):
		errno = syscall.EACCES
	case m.creates && err == nil:
		errno = syscall.EEXIST
	}
	s.intercept(ctx.Thread, regs, negErrno(errno))
}

// ownDescriptor returns which of the task's descriptors the host path is the /proc magic link of, if it is one.
func ownDescriptor(proc *simulation.Process, host string) (simulation.VirtualFD, bool) {
	dir, name := path.Split(host)
	switch dir {
	case fmt.Sprintf("/proc/%d/fd/", proc.HostTGID()), fmt.Sprintf("/proc/%d/fd/", proc.HostPID()), fmt.Sprintf("/proc/%d/task/%d/fd/", proc.HostTGID(), proc.HostPID()):
		fd, err := strconv.Atoi(name)
		return simulation.VirtualFD(fd), err == nil
	}
	return 0, false
}

// ---- access (virtual permission check) ----------------------------------------

// handleAccess answers access(2), faccessat(2), and faccessat2(2) using virtual credentials and Residual-overlaid metadata (the host kernel would answer for the host user).
func (s *supervisor) handleAccess(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	dirfd, pathArg, mode, flags := atFDCWD, 0, ctx.Args[1], uintptr(0)
	if ctx.Nr != sysAccess {
		dirfd, pathArg, mode = ctx.Args[0], 1, ctx.Args[2]
	}
	if ctx.Nr == unix.SYS_FACCESSAT2 {
		flags = ctx.Args[3]
	}
	if mode&^7 != 0 || flags&^(unix.AT_EACCESS|unix.AT_SYMLINK_NOFOLLOW|unix.AT_EMPTY_PATH) != 0 {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
		return
	}
	vpath, byFD, ok := s.virtualPath(ctx, regs, dirfd, ctx.Args[pathArg], flags&unix.AT_EMPTY_PATH != 0)
	if !ok {
		return
	}
	if byFD {
		e, found := ctx.Process.GetFD(simulation.VirtualFD(int32(dirfd)))
		if !found || e.VFSPath == "" {
			return // the kernel's to answer
		}
		vpath = e.VFSPath
	}
	opts := resolveOpts(ctx.Process, !byFD && flags&unix.AT_SYMLINK_NOFOLLOW == 0)
	if flags&unix.AT_EACCESS == 0 { // access checks as the real user
		opts.Creds.EUID, opts.Creds.EGID = opts.Creds.RUID, opts.Creds.RGID
	}
	r, err := ctx.Sim.VFS.Resolve(vpath, opts)
	if err != nil {
		s.intercept(ctx.Thread, regs, negErrno(vfs.ErrnoOf(err)))
		return
	}
	s.intercept(ctx.Thread, regs, negErrno(s.accessErrno(ctx.Thread, r, opts.Creds, mode)))
}

// accessErrno is the outcome of checking r for the access in mode (an OR of R_OK, W_OK, and X_OK).
func (s *supervisor) accessErrno(thread *simulation.TracedThread, r *vfs.Resolved, creds *vfs.Creds, mode uintptr) syscall.Errno {
	if mode&unix.W_OK != 0 {
		if _, errno := s.writableOnReadOnly(thread, r); errno != 0 {
			return errno
		}
	}
	if mode&unix.X_OK != 0 && r.NobodyMayExecute() { // even root cannot execute a file that nobody may
		return syscall.EACCES
	}
	for _, check := range []struct {
		mode uintptr
		bits uint32
	}{{unix.R_OK, 0o444}, {unix.W_OK, 0o222}, {unix.X_OK, 0o111}} {
		if mode&check.mode != 0 && !r.HasAccessPerm(creds, check.bits) {
			return syscall.EACCES
		}
	}
	return 0
}

// guestJoin anchors name as the guest names it, at the directory base, or from the root of the task that opts are of if it is absolute.
func guestJoin(opts vfs.ResolveOpts, base, name string) string {
	if opts.Limits != nil && opts.Limits.Chroot && path.IsAbs(name) {
		return underRoot(opts.Limits.Root, name)
	}
	return joinVPath(base, name)
}
