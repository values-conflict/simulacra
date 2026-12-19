//go:build linux

// openat2(2).  Its flags arrive in guest memory, which another thread can rewrite after the supervisor has read it, and its RESOLVE_ restrictions are about the guest's tree, which the kernel never walks.  So the supervisor checks the arguments as the kernel would, applies the restrictions itself, and has the kernel run the equivalent openat, whose flags are in registers.

package ptrace

import (
	"encoding/binary"
	"strings"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

const (
	openHowSize   = 24   // struct open_how: flags, mode, resolve, each 64 bits
	resolveCached = 0x20 // RESOLVE_CACHED, newer than the constants available to this module

	largeFile = 0o100000 // O_LARGEFILE, which the C library's headers give as zero

	openFlags = unix.O_ACCMODE | unix.O_CREAT | unix.O_EXCL | unix.O_NOCTTY | unix.O_TRUNC | unix.O_APPEND | unix.O_NONBLOCK | unix.O_SYNC | unix.O_ASYNC | unix.O_DIRECT | largeFile | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_NOATIME | unix.O_CLOEXEC | unix.O_PATH | unix.O_TMPFILE
	pathFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

	resolveFlags  = unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_BENEATH | unix.RESOLVE_IN_ROOT | resolveCached
	resolveScoped = unix.RESOLVE_BENEATH | unix.RESOLVE_IN_ROOT
)

// openHow reads and checks the struct open_how of size usize at addr.
func openHow(read func(uintptr, []byte) error, addr uintptr, usize uint64) (flags, mode, resolve uint64, errno syscall.Errno) {
	switch {
	case usize < openHowSize:
		return 0, 0, 0, syscall.EINVAL
	case usize > pageSize:
		return 0, 0, 0, syscall.E2BIG
	}
	how := make([]byte, usize)
	if err := read(addr, how); err != nil {
		return 0, 0, 0, syscall.EFAULT
	}
	for _, b := range how[openHowSize:] {
		if b != 0 {
			return 0, 0, 0, syscall.E2BIG // fields from a later kernel, in use
		}
	}
	flags, mode, resolve = binary.LittleEndian.Uint64(how), binary.LittleEndian.Uint64(how[8:]), binary.LittleEndian.Uint64(how[16:])
	creates := flags&unix.O_CREAT != 0 || flags&unix.O_TMPFILE == unix.O_TMPFILE
	switch {
	case flags&^openFlags != 0 || resolve&^resolveFlags != 0,
		resolve&resolveScoped == resolveScoped,
		mode&^0o7777 != 0 || mode != 0 && !creates,
		flags&unix.O_PATH != 0 && flags&^pathFlags != 0:
		return 0, 0, 0, syscall.EINVAL
	}
	return flags, mode, resolve, 0
}

// scopedPath anchors name, for an openat2 from the directory base under the RESOLVE_ flags in resolve, and returns what confines its resolution (nil for none).
func scopedPath(base, name string, resolve uint64) (string, *vfs.Limits, syscall.Errno) {
	if resolve&^resolveCached == 0 { // RESOLVE_CACHED only permits failing
		return joinVPath(base, name), nil, 0
	}
	limits := &vfs.Limits{
		Root:         base,
		Beneath:      resolve&unix.RESOLVE_BENEATH != 0,
		InRoot:       resolve&unix.RESOLVE_IN_ROOT != 0,
		NoSymlinks:   resolve&unix.RESOLVE_NO_SYMLINKS != 0,
		NoMagicLinks: resolve&unix.RESOLVE_NO_MAGICLINKS != 0,
		NoXDev:       resolve&unix.RESOLVE_NO_XDEV != 0,
	}
	if strings.HasPrefix(name, "/") {
		switch {
		case limits.Beneath:
			return "", nil, syscall.EXDEV
		case limits.InRoot:
			return joinVPath(base, strings.TrimLeft(name, "/")), limits, 0
		}
		limits.Root = "/"
	}
	return joinVPath(base, name), limits, 0
}

// handleOpenat2 serves openat2(2).
func (s *supervisor) handleOpenat2(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	fail := func(errno syscall.Errno) { s.intercept(ctx.Thread, regs, negErrno(errno)) }
	flags, mode, resolve, errno := openHow(ctx.ReadMem, ctx.Args[2], uint64(ctx.Args[3]))
	if errno != 0 {
		fail(errno) // never pass through an open the supervisor has not seen
		return
	}
	name, ok := s.guestPath(ctx, regs, ctx.Args[1])
	if !ok {
		return
	}
	if name == "" {
		fail(syscall.ENOENT)
		return
	}
	if root := ctx.Process.Root(); root != "/" && strings.HasPrefix(name, "/") && resolve&unix.RESOLVE_IN_ROOT == 0 {
		name = underRoot(root, name) // from the task's own root
	}
	base := ""
	if !strings.HasPrefix(name, "/") || resolve&resolveScoped != 0 {
		if base, errno = dirfdBase(ctx.Process, ctx.Args[0]); errno != 0 {
			fail(errno)
			return
		}
	}
	vpath, limits, errno := scopedPath(base, name, resolve)
	if errno != 0 {
		fail(errno)
		return
	}
	if pass, kernelFlags := s.openPath(ctx, regs, vpath, 1, int32(flags), uint32(mode), limits); pass {
		if kernelFlags != int32(flags) { // a file that was made here is only opened by the kernel
			flags = uint64(uint32(kernelFlags))
		}
		setNumber(ctx.Thread, regs, unix.SYS_OPENAT)
		setArg(ctx.Thread, regs, 2, flags)
		setArg(ctx.Thread, regs, 3, mode)
	}
}
