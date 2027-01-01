//go:build linux

// VFS read-side handlers: stat/statx synthesis with Residual overlay, openat path substitution, merged/synthetic getdents64, readlink, fakeroot ID queries, and the working directory.

package ptrace

import (
	"bytes"
	"encoding/binary"
	"errors"
	"path"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"github.com/values-conflict/simulacra/pkg/vfs/inode"
)

// atFDCWD is AT_FDCWD (-100) as an unsigned register value (0xffffffffffffff9c on amd64, 0xffffff9c on a 32-bit build).
const atFDCWD = ^uintptr(99)

// pathMax bounds a guest path read (the kernel's NAME_MAX chain cap); longer paths are ENAMETOOLONG.
const pathMax = 4096

// pageSize is the smallest page size of any architecture supported, so that a read that stays within one such page never crosses the boundary of a larger one.
const pageSize = 4096

// readPath reads the NUL-terminated path at addr in the guest.  The error is the syscall's: a path the supervisor cannot read must fail the syscall, never pass it through, or the kernel would resolve it against the host.
func readPath(read func(uintptr, []byte) error, addr uintptr) (string, syscall.Errno) {
	if addr == 0 {
		return "", syscall.EFAULT
	}
	var sb strings.Builder
	var chunk [512]byte
	for sb.Len() < pathMax {
		at := addr + uintptr(sb.Len())
		// never past the page the NUL might end in: what follows need not be mapped
		n := min(len(chunk), pathMax-sb.Len(), int(pageSize-at%pageSize))
		if err := read(at, chunk[:n]); err != nil {
			return "", syscall.EFAULT
		}
		if i := bytes.IndexByte(chunk[:n], 0); i >= 0 {
			sb.Write(chunk[:i])
			return sb.String(), 0
		}
		sb.Write(chunk[:n])
	}
	return "", syscall.ENAMETOOLONG
}

// guestPath reads the path argument at addr, failing the syscall (and returning false) when that cannot be done.
func (s *supervisor) guestPath(ctx *simulation.SyscallCtx, regs *ptraceRegs, addr uintptr) (string, bool) {
	name, errno := readPath(ctx.ReadMem, addr)
	if errno != 0 {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return "", false
	}
	return name, true
}

// toVFSCreds translates a process's virtual credentials into the VFS permission-check context.  Files are checked by the IDs the kernel checks them by, the file-system ones, which are the effective IDs unless setfsuid(2) or setfsgid(2) has made them other; access(2) is by the real ones, and says so itself.
func toVFSCreds(c *simulation.SharedCreds) *vfs.Creds {
	s := c.Snapshot()
	return &vfs.Creds{RUID: s.RUID, EUID: s.FsUID, RGID: s.RGID, EGID: s.FsGID, Groups: s.Groups, Caps: uint64(s.Caps.Effective)}
}

// statTBytes serializes a syscall.Stat_t into the wire layout of the struct stat the guest's ABI has: for the native one, its size and layout are the architecture's, 144 bytes on x86-64 and 128 on arm64, and Go's Stat_t matches the kernel field-for-field; a 32-bit ABI's is its struct stat64.
func statTBytes(st *syscall.Stat_t, a abi) []byte {
	if a == abiNarrow {
		return stat64Bytes(st, stat32)
	}
	b := make([]byte, unsafe.Sizeof(*st))
	*(*syscall.Stat_t)(unsafe.Pointer(&b[0])) = *st
	return b
}

// statxBytes serializes a struct statx (256 bytes).
func statxBytes(x *unix.Statx_t) []byte {
	b := make([]byte, unsafe.Sizeof(*x))
	*(*unix.Statx_t)(unsafe.Pointer(&b[0])) = *x
	return b
}

// serveStat intercepts a stat-family syscall: the synthesized stat bytes are written to guestAddr and RAX is 0.
func (s *supervisor) serveStat(thread *simulation.TracedThread, regs *ptraceRegs, guestAddr uintptr, data []byte) {
	s.redirectHarmless(regs)
	thread.StageWrite(guestAddr, data)
	thread.HasPendingRaxRewrite = true
	thread.PendingRax = 0
}

// serveResolvedStat intercepts with the synthesized stat for r, as struct stat or struct statx (EIO on synthesis failure).
func (s *supervisor) serveResolvedStat(thread *simulation.TracedThread, regs *ptraceRegs, r *vfs.Resolved, guestAddr uintptr, statx bool) {
	var data []byte
	var err error
	if statx {
		var x *unix.Statx_t
		if x, err = r.Statx(); err == nil {
			data = statxBytes(x)
		}
	} else {
		var st *syscall.Stat_t
		if st, err = r.StatT(); err == nil {
			data = statTBytes(st, abi(thread.ABI))
		}
	}
	if err != nil { // coverage exception: a file that was stat'd by the host has the Stat_t that this is made from, as has a file of a tree, so that nothing can fail it
		s.intercept(thread, regs, negErrno(syscall.EIO))
		return
	}
	s.serveStat(thread, regs, guestAddr, data)
}

// ---- ID queries (fakeroot) --------------------------------------------------

// handleGetID answers getuid/geteuid/getgid/getegid from virtual credentials.
func (s *supervisor) handleGetID(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	c := ctx.Process.Creds().Snapshot()
	switch ctx.Nr {
	case unix.SYS_GETUID:
		s.intercept(ctx.Thread, regs, uint64(c.RUID))
	case unix.SYS_GETEUID:
		s.intercept(ctx.Thread, regs, uint64(c.EUID))
	case unix.SYS_GETGID:
		s.intercept(ctx.Thread, regs, uint64(c.RGID))
	case unix.SYS_GETEGID:
		s.intercept(ctx.Thread, regs, uint64(c.EGID))
	}
}

// handleGetres answers getresuid/getresgid: three 4-byte little-endian writes to the caller's pointers.
func (s *supervisor) handleGetres(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	c := ctx.Process.Creds().Snapshot()
	var ids [3]uint32
	if ctx.Nr == unix.SYS_GETRESUID {
		ids = [3]uint32{c.RUID, c.EUID, c.SUID}
	} else {
		ids = [3]uint32{c.RGID, c.EGID, c.SGID}
	}
	s.redirectHarmless(regs)
	for i := 0; i < 3; i++ {
		buf := make([]byte, 4)
		binaryLE32(buf, ids[i])
		ctx.Thread.StageWrite(ctx.Args[uintptr(i)], buf)
	}
	ctx.Thread.HasPendingRaxRewrite = true
	ctx.Thread.PendingRax = 0
}

// handleGetgroups answers getgroups(size, list) from virtual supplementary groups: size 0 returns the count; size below the count writes size entries and returns EINVAL (kernel semantics).
func (s *supervisor) handleGetgroups(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	groups := ctx.Process.Creds().Groups()
	size := int(ctx.Args[0])
	if size == 0 {
		s.intercept(ctx.Thread, regs, uint64(len(groups)))
		return
	}
	n := size
	if n > len(groups) {
		n = len(groups)
	}
	buf := make([]byte, n*4)
	for i := 0; i < n; i++ {
		binaryLE32(buf[i*4:i*4+4], groups[i])
	}
	s.redirectHarmless(regs)
	ctx.Thread.StageWrite(ctx.Args[1], buf)
	ctx.Thread.HasPendingRaxRewrite = true
	if size < len(groups) {
		ctx.Thread.PendingRax = negErrno(syscall.EINVAL)
	} else {
		ctx.Thread.PendingRax = uint64(n)
	}
}

// binaryLE32 writes v as a 4-byte little-endian word.
func binaryLE32(b []byte, v uint32) {
	b[0] = byte(v)
	b[1] = byte(v >> 8)
	b[2] = byte(v >> 16)
	b[3] = byte(v >> 24)
}

// ---- stat family -------------------------------------------------------------

// handleNewfstatat synthesizes newfstatat(dirfd, path, buf, flags): VFS resolve + Residual-overlaid stat written to buf.
func (s *supervisor) handleNewfstatat(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	s.serveStatAt(ctx, regs, ctx.Args[0], 1, ctx.Args[3], ctx.Args[2], false)
}

// handleStatx synthesizes statx(dirfd, path, flags, mask, buf) -- the same overlay as newfstatat, serialized as struct statx.
func (s *supervisor) handleStatx(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	s.serveStatAt(ctx, regs, ctx.Args[0], 1, ctx.Args[2], ctx.Args[4], true)
}

// handleStatLegacy synthesizes the legacy stat(2)/lstat(2) syscalls (single path pointer argument).
func (s *supervisor) handleStatLegacy(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	var flags uintptr
	if ctx.Nr == sysLstat {
		flags = unix.AT_SYMLINK_NOFOLLOW
	}
	s.serveStatAt(ctx, regs, atFDCWD, 0, flags, ctx.Args[1], false)
}

// serveStatAt answers a stat of the file the path argument names, in the layout of struct stat or struct statx.
func (s *supervisor) serveStatAt(ctx *simulation.SyscallCtx, regs *ptraceRegs, dirfd uintptr, pathArg int, flags, buf uintptr, statx bool) {
	vpath, byFD, ok := s.virtualPath(ctx, regs, dirfd, ctx.Args[pathArg], flags&unix.AT_EMPTY_PATH != 0)
	if !ok {
		return
	}
	follow := flags&unix.AT_SYMLINK_NOFOLLOW == 0
	if byFD {
		e, found := ctx.Process.GetFD(simulation.VirtualFD(int32(dirfd)))
		if found && e.Hold != nil {
			s.serveHeldStat(ctx, regs, e.Hold, buf, statx)
			return
		}
		if !found || e.VFSPath == "" {
			return // inherited and anonymous descriptors: the kernel's answer is the right one
		}
		// the file the descriptor holds, which is not what the name it was opened by leads to once that has been moved, replaced or removed (fstat asks the same)
		var state heldName
		vpath, state = s.heldNameOf(ctx, dirfd, e)
		if state == heldNone {
			return // the kernel's own answer is the file's
		}
		follow = false // resolved already: a link here was opened as itself
	}
	if r, ok := s.resolve(ctx, regs, vpath, follow); ok {
		s.serveResolvedStat(ctx.Thread, regs, r, buf, statx)
	}
}

// serveHeldStat answers a stat of a file of an in-memory tree by what the supervisor holds of it, which is the file itself: a name it had when it was opened may be another's now, or none.
func (s *supervisor) serveHeldStat(ctx *simulation.SyscallCtx, regs *ptraceRegs, hold *simulation.MemHold, guestAddr uintptr, statx bool) {
	info, err := hold.Handle().Info()
	if err != nil { // coverage exception: the descriptor of the guest holds the handle open, which only a close of it by another thread of the guest, at this moment, ends
		return // it is closed: the kernel's to answer
	}
	s.serveResolvedStat(ctx.Thread, regs, vfs.HeldResolved(info), guestAddr, statx)
}

// handleFstat re-resolves the fd's recorded VFS path so the guest sees virtual metadata (uid/gid/mode/ino) rather than the host file's, or for a file of an in-memory tree asks the file.  Fds without a VFS path (inherited 0/1/2) pass through: their host metadata is what the guest expects.
func (s *supervisor) handleFstat(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	e, ok := ctx.Process.GetFD(simulation.VirtualFD(int32(ctx.Args[0])))
	if ok && e.Hold != nil {
		s.serveHeldStat(ctx, regs, e.Hold, ctx.Args[1], false)
		return
	}
	if !ok || e.VFSPath == "" {
		return
	}
	vpath, state := s.heldNameOf(ctx, ctx.Args[0], e)
	if state == heldNone {
		return // the kernel's own answer is the file's: its size, times and the links it has left, whose owner and mode are the host's
	}
	if r, ok := s.resolve(ctx, regs, vpath, false); ok {
		s.serveResolvedStat(ctx.Thread, regs, r, ctx.Args[1], false)
	}
}

// ---- readlink ----------------------------------------------------------------

// handleReadlink serves readlink(2)/readlinkat(2): the resolved symlink's target, truncated to bufsiz without a NUL (kernel semantics) or NUL-terminated when it fits.
func (s *supervisor) handleReadlink(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	dirfd, pathArg := atFDCWD, 0
	if ctx.Nr == unix.SYS_READLINKAT {
		dirfd, pathArg = ctx.Args[0], 1
	}
	bufAddr, bufsizArg := ctx.Args[pathArg+1], ctx.Args[pathArg+2]
	vpath, byFD, ok := s.virtualPath(ctx, regs, dirfd, ctx.Args[pathArg], !atCWD(dirfd))
	if !ok || byFD { // byFD: an O_PATH descriptor of the link itself
		return
	}
	r, ok := s.resolve(ctx, regs, vpath, false)
	if !ok {
		return
	}
	if r.Mode&unix.S_IFMT != unix.S_IFLNK {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL)) // not a symlink
		return
	}
	target := r.SymlinkTarget
	bufsiz := int(int32(bufsizArg))
	if bufsiz <= 0 {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
		return
	}
	out := []byte(target)
	if bufsiz < len(out) {
		out = out[:bufsiz] // truncated, no NUL (kernel semantics)
	}
	s.intercept(ctx.Thread, regs, uint64(len(out)))
	ctx.Thread.StageWrite(bufAddr, out)
}

// ---- openat (path substitution) -----------------------------------------------

// handleOpenat implements the openat protocol: the guest path is resolved through the VFS, the path argument is pointed at the host path in scratch memory, and the syscall passes through to the kernel (which opens the real file).  At the exit stop the guest's argument is put back and, on success, the fd is recorded in the process fd table with its VFS path and (for merged/synthetic directories) its listing cursor.
func (s *supervisor) handleOpenat(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	s.serveOpen(ctx, regs, ctx.Args[0], 1, int32(ctx.Args[2]), uint32(ctx.Args[3]))
}

// handleOpen serves open(2) -- glibc's opendir() is built on open(), not openat, so the plain form must go through the same VFS path (dirfd is AT_FDCWD).
func (s *supervisor) handleOpen(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	s.serveOpen(ctx, regs, atFDCWD, 0, int32(ctx.Args[1]), uint32(ctx.Args[2]))
}

// serveOpen is the open(2) family's read side, for the path argument pathArg anchored at dirfd.
func (s *supervisor) serveOpen(ctx *simulation.SyscallCtx, regs *ptraceRegs, dirfd uintptr, pathArg int, flags int32, mode uint32) {
	if vpath, _, ok := s.virtualPath(ctx, regs, dirfd, ctx.Args[pathArg], false); ok {
		if pass, kernelFlags := s.openPath(ctx, regs, vpath, pathArg, flags, mode, nil); pass && kernelFlags != flags {
			setArg(ctx.Thread, regs, pathArg+1, uint64(uint32(kernelFlags))) // the flags follow the path in open and openat
		}
	}
}

// openPath resolves the anchored path vpath, within limits, refuses what would change the filesystem where no layer takes the change, and otherwise substitutes what the kernel is to open for argument pathArg, allocating a getdents64 cursor for merged and synthetic directories.  mode is what a file it makes is to have.  It reports whether the kernel is to run the call with the path substituted, and with which flags (the guest's, but for a file that was made here, which the kernel is only to open), and false after failing the syscall, or after dealing with it altogether, as the open of a file of an in-memory layer is, which gives the guest a descriptor and the call a result of its own.
func (s *supervisor) openPath(ctx *simulation.SyscallCtx, regs *ptraceRegs, vpath string, pathArg int, flags int32, mode uint32, limits *vfs.Limits) (pass bool, kernelFlags int32) {
	guestFlags := flags
	fail := func(errno syscall.Errno) (bool, int32) {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return false, guestFlags
	}
	pathOnly := flags&unix.O_PATH != 0 // the kernel ignores the access and creation flags
	exclusive := !pathOnly && flags&(unix.O_CREAT|unix.O_EXCL) == unix.O_CREAT|unix.O_EXCL
	opts := resolveOpts(ctx.Process, flags&unix.O_NOFOLLOW == 0 && !exclusive)
	if limits != nil { // those of an openat2, which have the root as well in what they are
		opts.Limits = limits
	}
	r, err := ctx.Sim.VFS.Resolve(vpath, opts)
	made := false        // the file is one that this open has just made, which the kernel is only to open
	var afterOpen func() // what is to be done once it has been, if its mode is the host's file's to say and the open needed more of it than the guest asked for
	if err != nil {
		errno := vfs.ErrnoOf(err)
		if errno != syscall.ENOENT || flags&unix.O_CREAT == 0 || pathOnly {
			return fail(errno)
		}
		if flags&unix.O_NOFOLLOW == 0 { // a name that is a link to nothing is made where the link leads
			var lerr error
			if vpath, lerr = ctx.Sim.VFS.CreationPath(vpath, opts); lerr != nil { // coverage exception: the resolution above followed the same links to the same missing name, so that only a chain that it refused fails here (more links than are followed, or a link that a RESOLVE_ flag refuses), and it refused those first with their own errors
				return fail(vfs.ErrnoOf(lerr))
			}
		}
		if ctx.Sim.VFS.Reserved(vpath, opts) {
			return fail(syscall.EACCES)
		}
		// a directory of an in-memory layer takes the file, and so does one of a directory layer that guests change; any other is a tree that cannot be changed
		if handled := s.createInMemory(ctx, regs, vpath, flags, mode, opts.Creds, opts); handled {
			return false, guestFlags
		}
		// the kernel's own make and open are one step, so a task that removes the name between this open's making it and its looking at it does not make this one fail: the name is made again (one that is removed as often as that is a few tries, and not a loop to be in for ever)
		for attempt := 0; ; attempt++ {
			var createErrno syscall.Errno
			if made, afterOpen, createErrno = s.createOnHost(ctx, vpath, flags, mode, opts); createErrno != 0 {
				return fail(createErrno)
			}
			if r, err = ctx.Sim.VFS.Resolve(vpath, opts); err == nil {
				break
			}
			if errno := vfs.ErrnoOf(err); errno != syscall.ENOENT || attempt >= 50 { // coverage exception: the name was made a moment ago by this open, and is gone, or not itself, only if other tasks remove or replace it again at each of fifty tries
				return fail(errno)
			}
		}
		if made {
			flags &^= unix.O_EXCL // the kernel opens what is there; it is still asked to make it, which it does only if another task has removed it since (as the kernel's own make and open are one step, nothing can be between them)
			exclusive = false
		}
	}
	if flags&unix.O_DIRECTORY != 0 && flags&unix.O_TMPFILE != unix.O_TMPFILE && !r.Magic && r.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fail(syscall.ENOTDIR) // also with O_PATH, which the kernel does not let ignore it (mv asks whether a name is a directory this way)
	}
	if flags&unix.O_TMPFILE == unix.O_TMPFILE && !pathOnly && !r.Magic && s.openTemp(ctx, regs, r, flags, mode, opts) {
		return false, guestFlags // a file with no name, in a tree, or the refusal of one
	}
	if r.Mem == nil && !made && !pathOnly && !r.Magic && !r.Synthetic && r.Mode&unix.S_IFMT == unix.S_IFREG && (flags&unix.O_ACCMODE != unix.O_RDONLY || flags&unix.O_TRUNC != 0) {
		// a file of a layer below an in-memory tree is copied into the tree to be written
		copied, errno := s.copyUpForWrite(ctx, r, vpath, flags, exclusive, opts)
		if errno != 0 {
			return fail(errno)
		}
		r = copied
	}
	if r.ProcFile != nil && !pathOnly {
		s.openProcFile(ctx, regs, r, flags, opts.Creds)
		return false, guestFlags
	}
	if r.Mem != nil && !pathOnly && r.Mode&unix.S_IFMT == unix.S_IFREG {
		s.openMemFile(ctx, regs, r, flags, mode, exclusive, opts.Creds, opts)
		return false, guestFlags
	}
	if kind := r.Mode & unix.S_IFMT; r.Synthetic && r.HostPath == "" && !pathOnly && !r.IsSymlink && kind != unix.S_IFDIR {
		return fail(syscall.ENXIO) // a node that the guest made in /dev, of numbers that nothing of the host's is behind
	}
	if kind := r.Mode & unix.S_IFMT; r.Mem != nil && !pathOnly && !r.IsSymlink && kind != unix.S_IFDIR && !((kind == unix.S_IFIFO || kind == unix.S_IFCHR) && r.HostPath != "") {
		return fail(syscall.ENXIO) // a socket, a block device, or a device the synthetic /dev has no kind of has nothing behind it to open (a FIFO has the real one, and a device of a kind it has the host's, which the kernel opens)
	}
	if rec := r.Record; r.Mem == nil && !pathOnly && !r.Synthetic && !r.Magic && !r.IsSymlink && rec != nil && rec.DevType != nil && *rec.DevType != inode.DevTypeNone {
		// a device node that a directory layer has as a record, on a regular file that stands for it, which is not what the kernel opens: a device of the kinds that the synthetic /dev has is opened as the host's, and any other has nothing behind it, as in the tree
		hostDev, ok := "", false
		if r.Mode&unix.S_IFMT == unix.S_IFCHR {
			hostDev, ok = vfs.DeviceHostPath(r.RdevMajor(), r.RdevMinor())
		}
		if !ok {
			return fail(syscall.ENXIO)
		}
		dev := *r
		dev.HostPath = hostDev
		r = &dev
	}
	host := r.HostPath
	if pathOnly && (r.Mem != nil || r.Synthetic && r.HostPath == "") && r.Mode&unix.S_IFMT != unix.S_IFDIR {
		host = vfs.MemHostPath // a descriptor to name the file by, which the supervisor answers for
	}
	if !pathOnly {
		var errno syscall.Errno
		if host, errno = s.openTarget(ctx.Thread, r, opts.Creds, flags, exclusive, made); errno != 0 {
			return fail(errno)
		}
		if !made && !r.Synthetic && !r.Magic && r.Mem == nil && r.Mount != nil && (flags&unix.O_ACCMODE != unix.O_RDONLY || flags&unix.O_TRUNC != 0) {
			dropSetID(ctx.Sim.VFS, opts, r) // a file of a directory layer that the guest writes
		}
	}

	// merged/synthetic directories need a supervisor-served getdents64: materialize the listing now (phase 2 is read-only: it cannot change under an open fd)
	var cursor uint64
	if !pathOnly && r.Mode&unix.S_IFMT == unix.S_IFDIR && ctx.Sim.VFS.DirNeedsMerge(r) {
		entries, derr := ctx.Sim.VFS.ReadDirMergedFor(r.VPath, vfs.ResolveOpts{Follow: true, Creds: opts.Creds, Self: opts.Self})
		if derr != nil { // coverage exception: the directory is read by the layer that has it, which is the one that the open found it in a moment ago, and a directory that the host user may not list is not one that needs merging (a name of another layer in it is one that the supervisor could not make there)
			return fail(vfs.ErrnoOf(derr))
		}
		cursor = ctx.Sim.AllocateDirCursor(append(s.dotEntries(ctx.Process, r), entries...))
	}

	if !s.redirectPath(ctx, regs, pathArg, host) {
		ctx.Sim.ReleaseDirCursor(cursor)
		return false, guestFlags
	}
	if afterOpen != nil {
		ctx.Thread.OnExit = func(int64) { afterOpen() }
	}
	ctx.Thread.PendingOpenRecord = true
	ctx.Thread.PendingOpenDirCursor = cursor
	ctx.Thread.PendingOpenPathOnly = pathOnly
	if r.NSKind == "uts" && r.Proc != nil { // the descriptor names the namespace of that task, for a setns to join
		if t, ok := ctx.Process.PIDNamespace().Lookup(simulation.VirtualPID(r.Proc.ID)); ok {
			ctx.Thread.PendingOpenUTS = t.UTS()
		}
	}
	if !r.Magic {
		ctx.Thread.PendingOpenVFSPath = r.VPath
	} else if fd, ok := ownDescriptor(ctx.Process, r.HostPath); ok { // reopening keeps what the descriptor was
		if e, found := ctx.Process.GetFD(fd); found {
			ctx.Thread.PendingOpenVFSPath = e.VFSPath
		}
	}
	return true, flags
}

// openTarget returns the host path the kernel is to open for r with flags, or why r may not be so opened.  Permission is checked against the VIRTUAL metadata: the kernel's own check would use the host file's owner and mode, which is exactly what fakeroot must override.  A file that this open has just made (made) is open to the one who made it, whatever mode it was given.  A file that a task runs is refused before this, by copyUpForWrite, which every open of a regular file of the host for writing goes through.
func (s *supervisor) openTarget(thread *simulation.TracedThread, r *vfs.Resolved, creds *vfs.Creds, flags int32, exclusive, made bool) (string, syscall.Errno) {
	access := flags & unix.O_ACCMODE
	writes := access != unix.O_RDONLY || flags&unix.O_TRUNC != 0 || flags&unix.O_TMPFILE == unix.O_TMPFILE
	kind := r.Mode & unix.S_IFMT
	switch {
	case exclusive:
		return "", syscall.EEXIST
	case r.IsSymlink:
		return "", syscall.ELOOP // O_NOFOLLOW
	case writes && kind == unix.S_IFDIR && flags&unix.O_TMPFILE != unix.O_TMPFILE:
		return "", syscall.EISDIR
	case r.Mount != nil && r.Mount.NoDev && !r.Synthetic && (kind == unix.S_IFCHR || kind == unix.S_IFBLK):
		return "", syscall.EACCES
	}
	host := r.HostPath
	if writes {
		var errno syscall.Errno
		if host, errno = s.writableOnReadOnly(thread, r); errno != 0 {
			return "", errno // phase 2: read-only VFS
		}
	}
	if !made && (access != unix.O_WRONLY && !r.HasAccessPerm(creds, 0o444) || access != unix.O_RDONLY && !r.HasAccessPerm(creds, 0o222)) {
		return "", syscall.EACCES
	}
	return host, 0
}

// ---- getdents (merged/synthetic listings) -------------------------------------

// handleGetdents serves getdents64(2)/getdents(2) for fds carrying a listing cursor (merged or synthetic directories); cursor-less fds (pure passthrough directories) fall through to the kernel's native OFD cursor.  The records of getdents64 have one layout in every ABI; those of the old getdents hold the C library's long, so that a 32-bit program's are 4 bytes in the entry, and an inode number that does not fit is EOVERFLOW, as the kernel's compat call has it.
func (s *supervisor) handleGetdents(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	e, ok := ctx.Process.GetFD(simulation.VirtualFD(int32(ctx.Args[0])))
	if !ok || e.DirCursorKey == 0 {
		return
	}
	cur := ctx.Sim.DirCursorFor(e.DirCursorKey)
	if cur == nil { // coverage exception: the cursor of a descriptor that is open is reclaimed only if another thread closes the descriptor at this moment
		// cursor concurrently reclaimed; passthrough would return EBADF-ish garbage, report cleanly
		s.intercept(ctx.Thread, regs, negErrno(syscall.EBADF))
		return
	}
	count := int(int32(uint32(ctx.Args[2]))) // the kernel keeps its unsigned count in an int, so that one of 2^31 or more has room for nothing
	form := simulation.Dirent64
	switch {
	case ctx.Nr == unix.SYS_GETDENTS64:
	case isNarrow(ctx):
		form = simulation.DirentLong32
	default:
		form = simulation.DirentLong
	}
	n, pending, err := cur.Serve(form, count, func(data []byte) error { return ctx.WriteMem(ctx.Args[1], data) })
	switch {
	case errors.Is(err, simulation.ErrDirentOverflow): // coverage exception: an inode number of 2^32 or more is the host filesystem's own, which a 32-bit task's old getdents has no room for, and no filesystem that a test can have numbers its files so
		s.intercept(ctx.Thread, regs, negErrno(syscall.EOVERFLOW)) // the inode number does not fit the entry
	case err != nil:
		s.intercept(ctx.Thread, regs, negErrno(syscall.EFAULT)) // the buffer cannot be written, and the listing has not moved
	case n == 0 && pending:
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL)) // not the end: the buffer cannot hold the next entry
	default:
		s.intercept(ctx.Thread, regs, uint64(n))
	}
}

// handleLseek repositions a supervisor-served directory listing (rewinddir, seekdir, telldir).  Other descriptors are the kernel's.
func (s *supervisor) handleLseek(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	e, ok := ctx.Process.GetFD(simulation.VirtualFD(int32(ctx.Args[0])))
	if !ok || e.DirCursorKey == 0 {
		return
	}
	cur := ctx.Sim.DirCursorFor(e.DirCursorKey)
	if cur == nil { // coverage exception: as for getdents, a descriptor that another thread closes at this moment
		return
	}
	want := int64(ctx.Args[1])
	if isNarrow(ctx) {
		want = int64(int32(ctx.Args[1])) // a signed 32-bit offset
	}
	offset, ok := cur.Reposition(want, int(int32(ctx.Args[2])))
	if !ok {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
		return
	}
	s.intercept(ctx.Thread, regs, uint64(offset)) // never more than the largest 32-bit offset, which is what the end of a listing is
}

// handleLlseek serves _llseek(fd, offset_high, offset_low, result, whence), the way the 32-bit ABIs seek by a 64-bit offset: it is two words, and the new position is written through a pointer.  Other descriptors are the kernel's.
func (s *supervisor) handleLlseek(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	e, ok := ctx.Process.GetFD(simulation.VirtualFD(int32(ctx.Args[0])))
	if !ok || e.DirCursorKey == 0 {
		return
	}
	cur := ctx.Sim.DirCursorFor(e.DirCursorKey)
	if cur == nil { // coverage exception: as for getdents, a descriptor that another thread closes at this moment
		return
	}
	want := int64(uint64(uint32(ctx.Args[1]))<<32 | uint64(uint32(ctx.Args[2])))
	offset, ok := cur.Reposition(want, int(int32(ctx.Args[4])))
	if !ok {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
		return
	}
	s.intercept(ctx.Thread, regs, 0)
	ctx.Thread.StageWrite(ctx.Args[3], binary.LittleEndian.AppendUint64(nil, uint64(offset)))
}

// dotEntries returns the "." and ".." entries that head the listing of the directory r.
func (s *supervisor) dotEntries(proc *simulation.Process, r *vfs.Resolved) []vfs.DirEntry {
	self, parent := r, r
	if p, err := s.sim.VFS.Resolve(path.Dir(r.VPath), resolveOpts(proc, true)); err == nil {
		parent = p
	}
	var out []vfs.DirEntry
	for _, d := range []struct {
		name string
		r    *vfs.Resolved
	}{{".", self}, {"..", parent}} {
		e := vfs.DirEntry{Name: d.name, Mode: unix.S_IFDIR}
		if st, err := d.r.StatT(); err == nil {
			e.Ino = st.Ino
		}
		out = append(out, e)
	}
	return out
}

// ---- working directory (phase 2) ----------------------------------------------

// handleChdir virtualizes chdir(2) and fchdir(2): the target is resolved through the VFS and, on success, the process's virtual CWD is set.  The syscall is NOT passed to the host: every path syscall is anchored in the guest's view, so the host's own cwd is irrelevant.
func (s *supervisor) handleChdir(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	var vpath string
	if ctx.Nr == unix.SYS_FCHDIR {
		base, errno := dirfdBase(ctx.Process, ctx.Args[0])
		if errno != 0 {
			s.intercept(ctx.Thread, regs, negErrno(errno))
			return
		}
		vpath = base // the dirfd's VFS path IS the target; no guest name to read
	} else {
		var ok bool
		if vpath, _, ok = s.virtualPath(ctx, regs, atFDCWD, ctx.Args[0], false); !ok {
			return
		}
	}
	r, ok := s.resolve(ctx, regs, vpath, true)
	if !ok {
		return
	}
	if r.Mode&unix.S_IFMT != unix.S_IFDIR {
		s.intercept(ctx.Thread, regs, negErrno(syscall.ENOTDIR))
		return
	}
	if !r.HasAccessPerm(toVFSCreds(ctx.Process.Creds()), 0o111) {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EACCES))
		return
	}
	ctx.Process.SetCWD(r.VPath) // as getcwd reports it: with symlinks resolved
	s.intercept(ctx.Thread, regs, 0)
}

// handleGetcwd serves getcwd(2) from the tracked virtual CWD: it writes the path plus NUL into the buffer and returns the byte count, or ERANGE if the buffer is too small.
func (s *supervisor) handleGetcwd(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	if !s.exists(ctx, ctx.Process.CWD()) { // a directory that has no name has no path
		s.intercept(ctx.Thread, regs, negErrno(syscall.ENOENT))
		return
	}
	cwd := simulation.SeenFromRoot(ctx.Process.Root(), ctx.Process.CWD()) // as the task sees it, from its root
	// the size is an unsigned long, which the kernel compares as one: a length of 2^63 or more is room enough
	if uint64(len(cwd)+1) > uint64(ctx.Args[1]) {
		s.intercept(ctx.Thread, regs, negErrno(syscall.ERANGE))
		return
	}
	buf := make([]byte, len(cwd)+1)
	copy(buf, cwd)
	ctx.Thread.StageWrite(ctx.Args[0], buf)
	s.intercept(ctx.Thread, regs, uint64(len(buf)))
}
