//go:build linux

// Extended attributes as the guest's view has them.  Where a file's Residual entry records attributes, it is authoritative: a recorded value is the attribute's, a recorded deletion hides it, and names it says nothing of are the real file's.  security.* names never come from the real file, whose host security labels mean nothing to the guest.

package ptrace

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

const (
	xattrNameMax  = 255     // XATTR_NAME_MAX
	xattrListMax  = 1 << 16 // XATTR_LIST_MAX
	xattrValueMax = 1 << 16 // XATTR_SIZE_MAX
	xattrArgsSize = 16      // struct xattr_args: value (64 bits), size and flags (32 each)
	securityNames = "security."
)

// xattrCall is what an attribute read asks, whichever syscall asked it.
type xattrCall struct {
	list       bool
	nameAddr   uintptr // unless listing
	buf        uintptr
	size       uint64
	pathArg    int // the argument to substitute when the real file is to answer, or -1 for a descriptor
	dirfd      uintptr
	follow     bool
	emptyPath  bool
	descriptor bool // fgetxattr and flistxattr: dirfd is the file
}

// xattrArguments decodes the attribute-reading syscall being entered, reporting whether it is one.
func (s *supervisor) xattrArguments(ctx *simulation.SyscallCtx, regs *ptraceRegs) (c xattrCall, served, ok bool) {
	a := ctx.Args
	byPathCall := xattrCall{dirfd: atFDCWD, pathArg: 0, follow: ctx.Nr == unix.SYS_GETXATTR || ctx.Nr == unix.SYS_LISTXATTR}
	switch ctx.Nr {
	case unix.SYS_GETXATTR, unix.SYS_LGETXATTR:
		c = byPathCall
		c.nameAddr, c.buf, c.size = a[1], a[2], uint64(a[3])
	case unix.SYS_LISTXATTR, unix.SYS_LLISTXATTR:
		c = byPathCall
		c.list, c.buf, c.size = true, a[1], uint64(a[2])
	case unix.SYS_FGETXATTR:
		c = xattrCall{descriptor: true, dirfd: a[0], pathArg: -1, follow: true, nameAddr: a[1], buf: a[2], size: uint64(a[3])}
	case unix.SYS_FLISTXATTR:
		c = xattrCall{descriptor: true, dirfd: a[0], pathArg: -1, follow: true, list: true, buf: a[1], size: uint64(a[2])}
	case sysGetxattrat, sysListxattrat:
		c = xattrCall{dirfd: a[0], pathArg: 1, follow: a[2]&unix.AT_SYMLINK_NOFOLLOW == 0, emptyPath: a[2]&unix.AT_EMPTY_PATH != 0}
		if ctx.Nr == sysListxattrat {
			c.list, c.buf, c.size = true, a[3], uint64(a[4])
			break
		}
		value, size, _, errno := readXattrArgs(ctx.ReadMem, a[4], uint64(a[5]))
		if errno != 0 {
			s.intercept(ctx.Thread, regs, negErrno(errno))
			return c, true, false
		}
		c.nameAddr, c.buf, c.size = a[3], value, uint64(size)
	default:
		return c, false, false
	}
	return c, true, true
}

// guestPointer is the address that a guest gave in a field of 64 bits (as `struct xattr_args` has its pointer, whatever the guest's ABI), and whether this build can address it: the address of a guest of a 32-bit build is no more than 32 bits, so one with higher bits set is none of the guest's, and is EFAULT to the caller, as it is to a 64-bit kernel, where the low half taken for it would be another address of the guest's.
func guestPointer(v uint64) (uintptr, bool) {
	p := uintptr(v)
	return p, uint64(p) == v
}

// handleXattr serves the syscalls that read extended attributes, reporting whether ctx is one.
func (s *supervisor) handleXattr(ctx *simulation.SyscallCtx, regs *ptraceRegs) bool {
	c, served, ok := s.xattrArguments(ctx, regs)
	if !ok {
		return served
	}
	var vpath string
	byFD := c.descriptor
	if !byFD {
		if vpath, byFD, ok = s.virtualPath(ctx, regs, c.dirfd, ctx.Args[c.pathArg], c.emptyPath); !ok {
			return true
		}
	}
	if byFD {
		e, found := ctx.Process.GetFD(simulation.VirtualFD(int32(c.dirfd)))
		if found && e.PathOnly && c.descriptor { // a descriptor that only names a file reads nothing of it, but by an empty name
			s.intercept(ctx.Thread, regs, negErrno(syscall.EBADF))
			return true
		}
		if found && e.Hold != nil { // the file of an in-memory tree, whatever it is called now
			h := e.Hold.Handle()
			if info, err := h.Info(); err == nil {
				s.memXattr(ctx, regs, vfs.HeldResolved(info), c, h.Listxattr, h.Getxattr)
				return true
			}
		}
		if !found || e.VFSPath == "" {
			return true // inherited and anonymous descriptors: the kernel's answer is the right one
		}
		vpath, c.follow = e.VFSPath, false
	}
	r, ok := s.resolve(ctx, regs, vpath, c.follow)
	if !ok {
		return true
	}
	// real answers with the file itself, as the kernel has it
	real := func() {
		if !byFD {
			s.redirectPath(ctx, regs, c.pathArg, r.HostPath)
		}
	}
	switch {
	case r.Synthetic && r.HostPath == "": // a node that the guest made in /dev has no attributes, and no file of the host's to ask
		if c.list {
			s.answerXattr(ctx, regs, c, nil)
		} else {
			s.intercept(ctx.Thread, regs, negErrno(syscall.ENODATA))
		}
	case r.Synthetic:
		real()
	case r.Mem != nil:
		s.memXattr(ctx, regs, r, c,
			func() ([]string, error) { return r.Mem.Listxattr(r.Rel) },
			func(name string) ([]byte, error) { return r.Mem.Getxattr(r.Rel, name) })
	case c.list:
		s.listXattrs(ctx, regs, r, c)
	default:
		s.getXattr(ctx, regs, r, c, real)
	}
	return true
}

func (s *supervisor) getXattr(ctx *simulation.SyscallCtx, regs *ptraceRegs, r *vfs.Resolved, c xattrCall, real func()) {
	fail := func(errno syscall.Errno) { s.intercept(ctx.Thread, regs, negErrno(errno)) }
	name, errno := xattrName(ctx.ReadMem, c.nameAddr)
	if errno != 0 {
		fail(errno)
		return
	}
	var value []byte
	recorded := false
	if r.Record != nil {
		value, recorded = r.Record.Xattrs[name]
	}
	switch {
	case recorded && strings.HasPrefix(name, "user.") && !r.HasAccessPerm(toVFSCreds(ctx.Process.Creds()), 0o444):
		fail(syscall.EACCES)
	case recorded && value != nil:
		s.answerXattr(ctx, regs, c, value)
	case recorded || strings.HasPrefix(name, securityNames):
		fail(syscall.ENODATA)
	default:
		real()
	}
}

func (s *supervisor) listXattrs(ctx *simulation.SyscallCtx, regs *ptraceRegs, r *vfs.Resolved, c xattrCall) {
	names, err := hostXattrNames(r)
	var recorded map[string][]byte
	if r.Record != nil {
		recorded = r.Record.Xattrs
	}
	if err != nil && (!errors.Is(err, syscall.ENOTSUP) || len(recorded) == 0) { // coverage exception: the host lists the attributes of a file that was resolved a moment ago, and fails only on a filesystem that cannot (or for a file that was removed since), which none of a test's is
		s.intercept(ctx.Thread, regs, negErrno(vfs.ErrnoOf(err)))
		return
	}
	names = slices.DeleteFunc(names, func(name string) bool {
		_, known := recorded[name]
		return known || strings.HasPrefix(name, securityNames)
	})
	var added []string
	for name, value := range recorded {
		if value != nil {
			added = append(added, name)
		}
	}
	slices.Sort(added)
	var out []byte
	for _, name := range append(names, added...) {
		out = append(append(out, name...), 0)
	}
	s.answerXattr(ctx, regs, c, out)
}

// hostXattrNames lists the attributes of the real file behind r.
func hostXattrNames(r *vfs.Resolved) ([]string, error) {
	list := unix.Llistxattr
	if r.Magic {
		list = unix.Listxattr
	}
	buf := make([]byte, xattrListMax)
	// ISOLATION: listing the attributes of a resolved file.
	// Checked against: the supervisor file access rule -- the path is what the VFS resolved.
	// Safe because: only attribute names are read.
	n, err := list(r.HostPath, buf)
	if err != nil { // coverage exception: the same, one level down: the path is what the VFS resolved a moment ago, and the filesystems of the tests list attributes of everything
		return nil, err
	}
	var names []string
	for _, name := range bytes.Split(buf[:n], []byte{0}) {
		if len(name) > 0 {
			names = append(names, string(name))
		}
	}
	return names, nil
}

// answerXattr returns value as an attribute read does: its length alone when the guest's buffer is empty, ERANGE when it is too small.
func (s *supervisor) answerXattr(ctx *simulation.SyscallCtx, regs *ptraceRegs, c xattrCall, value []byte) {
	switch {
	case c.size == 0:
		s.intercept(ctx.Thread, regs, uint64(len(value)))
	case uint64(len(value)) > c.size:
		s.intercept(ctx.Thread, regs, negErrno(syscall.ERANGE))
	default:
		s.intercept(ctx.Thread, regs, uint64(len(value)))
		if len(value) > 0 {
			ctx.Thread.StageWrite(c.buf, value)
		}
	}
}

// xattrName reads the name of an extended attribute at addr as the kernel does: one that is empty or longer than the limit (or longer than any name is read) is ERANGE, and one that cannot be read is EFAULT.
func xattrName(read func(uintptr, []byte) error, addr uintptr) (string, syscall.Errno) {
	name, errno := readPath(read, addr)
	if errno == syscall.ENAMETOOLONG || errno == 0 && (name == "" || len(name) > xattrNameMax) {
		return "", syscall.ERANGE
	}
	return name, errno
}
