//go:build linux

// What each syscall that changes an in-memory tree asks for, read from its arguments into a layerOp: where the arguments are, in what layout, and in the ABI of the task.

package ptrace

import (
	"encoding/binary"
	"syscall"
	"time"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// narrowIs reports whether the syscall of a 32-bit task is the call of the kernel's name, where one number of the task's ABI and another of it are the same call of the native one but not the same call to read the arguments of: the `_time64` forms, which have 64-bit times, and the 64-bit `truncate64`.
func narrowIs(regs *ptraceRegs, name string) bool {
	n, ok := narrowNumbers[name]
	return ok && regs.abi == abiNarrow && syscallNumber(regs.nr()) == n
}

// mutateLayer serves the change to the filesystem that the syscall asks for, if it is one the tree of an in-memory layer serves, and reports whether it did.  The path the change is made to is vpath, as anchored; a second path, an old name, is read here.  A syscall that this does not read is not handled, and is refused as a read-only tree refuses it.
func (s *supervisor) mutateLayer(ctx *simulation.SyscallCtx, regs *ptraceRegs, vpath string) (handled bool) {
	op, state := s.layerOpOf(ctx, regs, ctx.Nr, vpath)
	if state != argsRead {
		return state == argsFailed // a call that failed is answered, and one that is not served is left to be refused
	}
	opts := resolveOpts(ctx.Process, op.follow)
	handled, errno := serveLayerOp(ctx.Sim.VFS, opts, guestUmask(ctx.Process.HostTGID()), op)
	if handled {
		s.intercept(ctx.Thread, regs, negErrno(errno))
	}
	return handled
}

// whether the arguments of a syscall were read into an op
const (
	argsRead = iota
	argsFailed
	argsUnserved
)

// layerOpOf reads the arguments of syscall nr into the op they ask for.  It fails the syscall itself (argsFailed) when an argument cannot be read.
func (s *supervisor) layerOpOf(ctx *simulation.SyscallCtx, regs *ptraceRegs, nr uintptr, vpath string) (layerOp, int) {
	a := ctx.Args
	fail := func(errno syscall.Errno) (layerOp, int) {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return layerOp{}, argsFailed
	}
	second := func(dirfd uintptr, addr uintptr) (string, bool) {
		p, _, ok := s.virtualPath(ctx, regs, dirfd, addr, false)
		return p, ok
	}
	switch nr {
	case sysMkdir:
		return layerOp{kind: opMkdir, path: vpath, mode: uint32(a[1])}, argsRead
	case unix.SYS_MKDIRAT:
		return layerOp{kind: opMkdir, path: vpath, mode: uint32(a[2])}, argsRead
	case sysMknod:
		return layerOp{kind: opMknod, path: vpath, mode: uint32(a[1]), dev: uint64(a[2]), newFIFO: s.backings.fifo}, argsRead
	case unix.SYS_MKNODAT:
		return layerOp{kind: opMknod, path: vpath, mode: uint32(a[2]), dev: uint64(a[3]), newFIFO: s.backings.fifo}, argsRead
	case sysSymlink, unix.SYS_SYMLINKAT:
		target, errno := readPath(ctx.ReadMem, a[0])
		if errno != 0 {
			return fail(errno)
		}
		return layerOp{kind: opSymlink, path: vpath, target: target}, argsRead
	case sysLink:
		old, ok := second(atFDCWD, a[0])
		if !ok {
			return layerOp{}, argsFailed
		}
		return layerOp{kind: opLink, path: old, path2: vpath}, argsRead
	case unix.SYS_LINKAT:
		if held, state := s.heldForLink(ctx, regs, vpath); state != argsUnserved {
			return held, state
		}
		old, ok := second(a[0], a[1])
		if !ok {
			return layerOp{}, argsFailed
		}
		return layerOp{kind: opLink, path: old, path2: vpath, follow: a[4]&unix.AT_SYMLINK_FOLLOW != 0}, argsRead
	case sysUnlink:
		return layerOp{kind: opUnlink, path: vpath}, argsRead
	case unix.SYS_UNLINKAT:
		if a[2]&^unix.AT_REMOVEDIR != 0 {
			return fail(syscall.EINVAL)
		}
		kind := opUnlink
		if a[2]&unix.AT_REMOVEDIR != 0 {
			kind = opRmdir
		}
		return layerOp{kind: kind, path: vpath}, argsRead
	case sysRmdir:
		return layerOp{kind: opRmdir, path: vpath}, argsRead
	case sysRename:
		to, ok := second(atFDCWD, a[1])
		if !ok {
			return layerOp{}, argsFailed
		}
		return layerOp{kind: opRename, path: vpath, path2: to}, argsRead
	case unix.SYS_RENAMEAT, unix.SYS_RENAMEAT2:
		to, ok := second(a[2], a[3])
		if !ok {
			return layerOp{}, argsFailed
		}
		op := layerOp{kind: opRename, path: vpath, path2: to}
		if nr == unix.SYS_RENAMEAT2 {
			op.flags = uint32(a[4])
			// the flags are looked at before any name is
			if op.flags&^(unix.RENAME_NOREPLACE|unix.RENAME_EXCHANGE|unix.RENAME_WHITEOUT) != 0 || op.flags&unix.RENAME_EXCHANGE != 0 && op.flags&(unix.RENAME_NOREPLACE|unix.RENAME_WHITEOUT) != 0 {
				return fail(syscall.EINVAL)
			}
		}
		return op, argsRead
	case sysChmod:
		return layerOp{kind: opChmod, path: vpath, follow: true, mode: uint32(a[1])}, argsRead
	case unix.SYS_FCHMODAT:
		return layerOp{kind: opChmod, path: vpath, follow: true, mode: uint32(a[2])}, argsRead
	case sysFchmodat2:
		if a[3]&^(unix.AT_SYMLINK_NOFOLLOW|unix.AT_EMPTY_PATH) != 0 {
			return fail(syscall.EINVAL)
		}
		return layerOp{kind: opChmod, path: vpath, follow: a[3]&unix.AT_SYMLINK_NOFOLLOW == 0, mode: uint32(a[2])}, argsRead
	case sysChown:
		return layerOp{kind: opChown, path: vpath, follow: true, uid: uint32(a[1]), gid: uint32(a[2])}, argsRead
	case sysLchown:
		return layerOp{kind: opChown, path: vpath, uid: uint32(a[1]), gid: uint32(a[2])}, argsRead
	case unix.SYS_FCHOWNAT:
		if a[4]&^(unix.AT_SYMLINK_NOFOLLOW|unix.AT_EMPTY_PATH) != 0 {
			return fail(syscall.EINVAL)
		}
		return layerOp{kind: opChown, path: vpath, follow: a[4]&unix.AT_SYMLINK_NOFOLLOW == 0, uid: uint32(a[2]), gid: uint32(a[3])}, argsRead
	case sysUtime, sysUtimes, sysFutimesat:
		return s.timesOp(ctx, regs, vpath)
	case unix.SYS_UTIMENSAT:
		return s.timesOp(ctx, regs, vpath)
	case unix.SYS_TRUNCATE:
		length := int64(a[1])
		switch {
		case narrowIs(regs, "truncate64"):
			length = int64(registerPair(a[:], 1, narrowPadsWideArgs))
		case isNarrow(ctx):
			length = int64(int32(a[1]))
		}
		return layerOp{kind: opTruncate, path: vpath, follow: true, length: length, busy: s.textBusy}, argsRead
	case unix.SYS_SETXATTR, unix.SYS_LSETXATTR:
		return s.setxattrOp(ctx, regs, vpath, nr == unix.SYS_SETXATTR, a[1], a[2], uint64(a[3]), uint32(a[4]))
	case sysSetxattrat:
		value, size, flags, errno := readXattrArgs(ctx.ReadMem, a[4], uint64(a[5]))
		if errno != 0 {
			return fail(errno)
		}
		if a[2]&^(unix.AT_SYMLINK_NOFOLLOW|unix.AT_EMPTY_PATH) != 0 {
			return fail(syscall.EINVAL)
		}
		return s.setxattrOp(ctx, regs, vpath, a[2]&unix.AT_SYMLINK_NOFOLLOW == 0, a[3], value, uint64(size), flags)
	case unix.SYS_REMOVEXATTR, unix.SYS_LREMOVEXATTR:
		name, errno := xattrName(ctx.ReadMem, a[1])
		if errno != 0 {
			return fail(errno)
		}
		return layerOp{kind: opRemovexattr, path: vpath, follow: nr == unix.SYS_REMOVEXATTR, name: name}, argsRead
	case sysRemovexattrat:
		if a[2]&^(unix.AT_SYMLINK_NOFOLLOW|unix.AT_EMPTY_PATH) != 0 {
			return fail(syscall.EINVAL)
		}
		name, errno := xattrName(ctx.ReadMem, a[3])
		if errno != 0 {
			return fail(errno)
		}
		return layerOp{kind: opRemovexattr, path: vpath, follow: a[2]&unix.AT_SYMLINK_NOFOLLOW == 0, name: name}, argsRead
	}
	return layerOp{}, argsUnserved // coverage exception: every call that is asked about is read above, and linkat asks heldForLink first
}

// setxattrOp reads what an extended attribute is set to, as the kernel does: the name, the flags, the size of the value, and the value, in that order.
func (s *supervisor) setxattrOp(ctx *simulation.SyscallCtx, regs *ptraceRegs, vpath string, follow bool, nameAddr, valueAddr uintptr, size uint64, flags uint32) (layerOp, int) {
	fail := func(errno syscall.Errno) (layerOp, int) {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return layerOp{}, argsFailed
	}
	name, errno := xattrName(ctx.ReadMem, nameAddr)
	if errno != 0 {
		return fail(errno)
	}
	if flags&^(unix.XATTR_CREATE|unix.XATTR_REPLACE) != 0 {
		return fail(syscall.EINVAL)
	}
	if size > xattrValueMax {
		return fail(syscall.E2BIG)
	}
	value := make([]byte, size)
	if len(value) > 0 {
		if err := ctx.ReadMem(valueAddr, value); err != nil {
			return fail(syscall.EFAULT)
		}
	}
	return layerOp{kind: opSetxattr, path: vpath, follow: follow, name: name, value: value, flags: flags}, argsRead
}

// readXattrArgs reads the struct xattr_args of size usize at addr, as the kernel does: one that is too small is EINVAL, one of more than a page is E2BIG, and so is a larger one that has anything but zeros in what it adds to what this knows of.  The value is an address of the guest's in a field of 64 bits, which a 32-bit build can hold only if it is one that the guest can have.
func readXattrArgs(read func(uintptr, []byte) error, addr uintptr, usize uint64) (value uintptr, size, flags uint32, errno syscall.Errno) {
	switch {
	case usize < xattrArgsSize:
		return 0, 0, 0, syscall.EINVAL
	case usize > pageSize:
		return 0, 0, 0, syscall.E2BIG
	}
	args := make([]byte, usize)
	if err := read(addr, args); err != nil {
		return 0, 0, 0, syscall.EFAULT
	}
	for _, b := range args[xattrArgsSize:] {
		if b != 0 {
			return 0, 0, 0, syscall.E2BIG
		}
	}
	value, fits := guestPointer(binary.LittleEndian.Uint64(args))
	if !fits { // a 64-bit build holds every address that a field of 64 bits does, so that only a 32-bit build gets here
		return 0, 0, 0, syscall.EFAULT
	}
	return value, binary.LittleEndian.Uint32(args[8:]), binary.LittleEndian.Uint32(args[12:]), 0
}

// heldForLink reads a linkat that names the file by a descriptor of the guest's: by its link in /proc, with AT_SYMLINK_FOLLOW (the way a file made with O_TMPFILE is given a name), or with an empty path and AT_EMPTY_PATH, which the kernel lets only a caller that can read any file (root, here).  A descriptor of a file that has a name (of a directory layer or of the host's own, a directory among them) is that name linked, where the file still has it, and ENOENT where not.  argsUnserved is any other: a name, or a descriptor that holds no file that has one, which are linked, or refused, as before.
func (s *supervisor) heldForLink(ctx *simulation.SyscallCtx, regs *ptraceRegs, newpath string) (layerOp, int) {
	a := ctx.Args
	flags := a[4]
	var fd simulation.VirtualFD
	switch {
	case flags&unix.AT_EMPTY_PATH != 0:
		old, errno := readPath(ctx.ReadMem, a[1])
		if errno != 0 || old != "" {
			return layerOp{}, argsUnserved // the read fails, or it is a name, for the usual path to say
		}
		if !resolveOpts(ctx.Process, true).Creds.Capable(unix.CAP_DAC_READ_SEARCH) {
			s.intercept(ctx.Thread, regs, negErrno(syscall.ENOENT))
			return layerOp{}, argsFailed
		}
		fd = simulation.VirtualFD(int32(a[0]))
	case flags&unix.AT_SYMLINK_FOLLOW != 0:
		old, _, ok := s.virtualPath(ctx, regs, a[0], a[1], false)
		if !ok {
			return layerOp{}, argsFailed
		}
		r, err := ctx.Sim.VFS.Resolve(old, resolveOpts(ctx.Process, true))
		if err != nil || !r.Magic {
			return layerOp{}, argsUnserved
		}
		var own bool
		if fd, own = ownDescriptor(ctx.Process, r.HostPath); !own {
			return layerOp{}, argsUnserved
		}
	default:
		return layerOp{}, argsUnserved
	}
	e, found := ctx.Process.GetFD(fd)
	if found && e.Hold == nil && e.PathOnly && e.VFSPath != "" {
		// a descriptor that only names a file (O_PATH): the file is the one that its name leads to, which the kernel links if it has one still
		return layerOp{kind: opLink, path: e.VFSPath, path2: newpath}, argsRead
	}
	if found && e.Hold == nil && e.VFSPath != "" {
		// a file that the guest opened by its name, of a directory layer or of the host's own (a directory among them, which the kernel does not link): the file is the one that the descriptor holds, which the kernel links if it has a name still
		vpath, state := s.heldNameOf(ctx, uintptr(fd), e)
		if state == heldNone {
			s.intercept(ctx.Thread, regs, negErrno(syscall.ENOENT))
			return layerOp{}, argsFailed
		}
		return layerOp{kind: opLink, path: vpath, path2: newpath}, argsRead
	}
	if !found || e.Hold == nil {
		return layerOp{}, argsUnserved
	}
	return layerOp{kind: opLinkHeld, path2: newpath, held: e.Hold.Handle(), heldTree: e.Hold.Tree}, argsRead
}

// timesOp reads the times of utime, utimes, futimesat and utimensat, in the layout of the task's ABI.
func (s *supervisor) timesOp(ctx *simulation.SyscallCtx, regs *ptraceRegs, vpath string) (layerOp, int) {
	a := ctx.Args
	op := layerOp{kind: opUtimens, path: vpath, follow: true}
	var addr uintptr
	switch ctx.Nr {
	case sysUtime, sysUtimes:
		addr = a[1]
	case sysFutimesat:
		addr = a[2]
	default: // utimensat
		addr = a[2]
		if a[3]&^(unix.AT_SYMLINK_NOFOLLOW|unix.AT_EMPTY_PATH) != 0 {
			s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
			return layerOp{}, argsFailed
		}
		op.follow = a[3]&unix.AT_SYMLINK_NOFOLLOW == 0
	}
	if addr == 0 {
		return op, argsRead // the time now
	}
	// the size of one second field and one fraction field, by syscall and ABI
	word := 8
	if isNarrow(ctx) && !narrowIs(regs, "utimensat_time64") {
		word = 4
	}
	buf := make([]byte, 4*word)
	n := 4 * word
	if ctx.Nr == sysUtime {
		n = 2 * word // a struct utimbuf: two times, with no fractions
	}
	if err := ctx.ReadMem(addr, buf[:n]); err != nil {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EFAULT))
		return layerOp{}, argsFailed
	}
	field := func(i int) int64 {
		if word == 8 {
			return int64(binary.LittleEndian.Uint64(buf[i*8:]))
		}
		return int64(int32(binary.LittleEndian.Uint32(buf[i*4:])))
	}
	op.times = make([]*time.Time, 2)
	for i := range 2 {
		sec, frac := field(2*i), field(2*i+1)
		if ctx.Nr == sysUtime { // the two seconds follow each other, with no fractions between
			sec, frac = field(i), 0
		}
		switch {
		case ctx.Nr == unix.SYS_UTIMENSAT && frac == utimeNow:
			// the time now, which is no chosen time: nil, as when no times are given
		case ctx.Nr == unix.SYS_UTIMENSAT && frac == utimeOmit:
			op.omit[i] = true
		default:
			if ctx.Nr != unix.SYS_UTIMENSAT { // microseconds
				frac *= 1000
			}
			if frac < 0 || frac >= 1e9 {
				op.invalid = true // the kernel looks for the file first
				continue
			}
			t := time.Unix(sec, frac)
			op.times[i] = &t
		}
	}
	return op, argsRead
}

// changeNameless serves the change that a syscall makes by descriptor to a file of a directory layer that has no name (a file that was made to be used and removed, as a temporary file is), by the rules that a named one has, to the host's file; it reports whether it did.
func (s *supervisor) changeNameless(ctx *simulation.SyscallCtx, regs *ptraceRegs, fd uintptr) bool {
	opts := resolveOpts(ctx.Process, true)
	file, r := s.namelessFileOf(ctx, fd, opts.Creds)
	if file == nil {
		return false
	}
	defer file.close()
	nr := ctx.Nr
	switch nr {
	case unix.SYS_FCHMOD:
		nr = sysChmod
	case unix.SYS_FCHOWN:
		nr = sysChown
	case unix.SYS_UTIMENSAT, sysFutimesat:
		if ctx.Args[1] != 0 { // a name, which is not a file that is held
			return false
		}
	default:
		return false
	}
	op, state := s.layerOpOf(ctx, regs, nr, "")
	if state != argsRead {
		return state == argsFailed // the calls that get here are all read, so that this is a call that failed, which is answered
	}
	errno, handled := changeAttributes(opts.Creds, r, file, func(bool) syscall.Errno { return 0 }, op)
	if handled {
		s.intercept(ctx.Thread, regs, negErrno(errno))
	}
	return handled
}

// mutateLayerByDescriptor serves the change that a syscall makes to the file open as fd, if that is a file of an in-memory layer: the by-descriptor syscalls take the arguments of the by-path ones with the descriptor in the place of the path.  A file the supervisor holds for the descriptor is changed as it is, whatever it is called now, or if it is called nothing; any other, a directory, by the name it was opened by, if it still has it.  ftruncate is the kernel's, since the guest holds the file.
func (s *supervisor) mutateLayerByDescriptor(ctx *simulation.SyscallCtx, regs *ptraceRegs, fd uintptr) bool {
	e, ok := ctx.Process.GetFD(simulation.VirtualFD(int32(fd)))
	if !ok || e.Hold == nil && e.VFSPath == "" {
		return false
	}
	if e.Hold == nil {
		// a file of a layer that guests change, the tree of an in-memory one or a directory of the host (by its name: a host file's data is the kernel's, which the guest holds)
		vpath, state := s.heldNameOf(ctx, fd, e)
		if state == heldNone {
			if ctx.Nr == unix.SYS_FTRUNCATE {
				return false // the kernel does it, to the descriptor it holds
			}
			return s.changeNameless(ctx, regs, fd)
		}
		e.VFSPath = vpath
		if _, err := ctx.Sim.VFS.FindEntry(e.VFSPath, resolveOpts(ctx.Process, true)); err != nil {
			return false
		}
		if ctx.Nr == unix.SYS_FTRUNCATE {
			if r, err := ctx.Sim.VFS.Resolve(e.VFSPath, resolveOpts(ctx.Process, true)); err == nil && r.Mem == nil {
				return true // the kernel does it, to the descriptor it holds, which it holds to being open for writing
			}
		}
	}
	nr := ctx.Nr
	switch nr {
	case unix.SYS_FCHMOD:
		nr = sysChmod
	case unix.SYS_FCHOWN:
		nr = sysChown
	case unix.SYS_FSETXATTR:
		nr = unix.SYS_SETXATTR
	case unix.SYS_FREMOVEXATTR:
		nr = unix.SYS_REMOVEXATTR
	case unix.SYS_FTRUNCATE:
		return s.limitTruncate(ctx, regs, e.Hold) // the kernel does it, if the file may be that long
	}
	op, state := s.layerOpOf(ctx, regs, nr, e.VFSPath)
	if state != argsRead {
		return state == argsFailed // the calls that get here are all read, so that this is a call that failed, which is answered
	}
	op.follow = true
	opts := resolveOpts(ctx.Process, true)
	var (
		handled bool
		errno   syscall.Errno
	)
	if e.Hold != nil {
		h := e.Hold.Handle()
		info, err := h.Info()
		if err != nil { // coverage exception: it is closed, and no longer this descriptor's, which only a close by another thread of the guest, at this moment, does (the descriptor holds it open)
			return false
		}
		errno, handled = changeAttributes(opts.Creds, vfs.HeldResolved(info), h, func(bool) syscall.Errno { return 0 }, op)
	} else {
		handled, errno = serveLayerOp(ctx.Sim.VFS, opts, guestUmask(ctx.Process.HostTGID()), op)
	}
	if handled {
		s.intercept(ctx.Thread, regs, negErrno(errno))
	}
	return handled
}

// registerPair is the 64-bit argument that a 32-bit ABI passes in the two registers from first, low half first.  An ABI that pads its wide arguments to an even register (pads: the ARM EABI does, and i386 does not) starts it at the next one where first is odd.
func registerPair(a []uintptr, first int, pads bool) uint64 {
	if pads && first%2 == 1 {
		first++
	}
	return uint64(uint32(a[first+1]))<<32 | uint64(uint32(a[first]))
}
