//go:build linux

// Socket addresses.  The path of a unix socket is a path like any other, so it is resolved in the guest's view.  The kernel is always handed a copy in scratch memory, whatever the family, so that no other thread can turn what was checked into something else before it is read.

package ptrace

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// socket address sizes, which are the same in every ABI
const (
	sockaddrMax = 128 // sizeof(struct sockaddr_storage)
	familySize  = 2
	sunPathMax  = 108
)

// socketPath returns the path a unix socket address names.  ok is false for other families, for abstract and unnamed addresses, and for ones too long for the kernel to accept.
func socketPath(address []byte) (name string, ok bool) {
	if len(address) <= familySize || len(address) > familySize+sunPathMax || binary.LittleEndian.Uint16(address) != unix.AF_UNIX || address[familySize] == 0 {
		return "", false
	}
	path, _, _ := bytes.Cut(address[familySize:], []byte{0})
	return string(path), true
}

// unixAddress returns the address of the unix socket at the host path, which must fit.
func unixAddress(path string) []byte {
	out := append(binary.LittleEndian.AppendUint16(nil, unix.AF_UNIX), path...)
	if len(path) < sunPathMax {
		out = append(out, 0)
	}
	return out
}

// hostAddress reads the n-byte socket address at addr and returns what the kernel is to be given in its place.  binding is bind(2), which creates what it names.
func (s *supervisor) hostAddress(ctx *simulation.SyscallCtx, regs *ptraceRegs, addr uintptr, n int, binding bool) ([]byte, bool) {
	fail := func(errno syscall.Errno) ([]byte, bool) {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return nil, false
	}
	address := make([]byte, n)
	if err := ctx.ReadMem(addr, address); err != nil {
		return fail(syscall.EFAULT)
	}
	name, ok := socketPath(address)
	if !ok {
		return address, true
	}
	opts := resolveOpts(ctx.Process, !binding)
	r, err := ctx.Sim.VFS.Resolve(joinVPath(ctx.Process.CWD(), name), opts)
	switch {
	case binding && err == nil:
		return fail(syscall.EADDRINUSE)
	case binding:
		return s.bindInTree(ctx, regs, joinVPath(ctx.Process.CWD(), name), opts)
	case err != nil:
		return fail(vfs.ErrnoOf(err))
	case !r.HasAccessPerm(opts.Creds, 0o222):
		return fail(syscall.EACCES)
	case r.HostPath == "" && r.Mem != nil:
		return fail(syscall.ECONNREFUSED) // a file of a tree that is no socket, or a socket that nothing is bound to
	case r.HostPath == "":
		return fail(syscall.ENOENT)
	case len(r.HostPath) <= sunPathMax:
		return unixAddress(r.HostPath), true
	}
	// too long for an address: name it through a descriptor of the supervisor's, held until the syscall is over
	// ISOLATION: O_PATH open of a resolved socket.
	// Checked against: the supervisor file access rule -- the path is what the VFS resolved.
	// Safe because: O_PATH gives no access to the file, and the guest is only pointed at this descriptor for one syscall.
	f, err := os.OpenFile(r.HostPath, unix.O_PATH, 0)
	if err != nil {
		return fail(vfs.ErrnoOf(err))
	}
	keepScratch(ctx.Thread, func() { f.Close() }) //nolint:errcheck // nothing was written
	return unixAddress(fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), f.Fd())), true
}

// bindInTree makes the socket that a bind to a name in a tree is to make, and returns the address the kernel is to bind: the node of the tree is made now, with the host path of a real socket behind it (see backing_linux.go), which the kernel makes of the bind; and if the bind does not succeed the node is taken back.  A name where no tree can make one is refused as a read-only tree is.
func (s *supervisor) bindInTree(ctx *simulation.SyscallCtx, regs *ptraceRegs, vpath string, opts vfs.ResolveOpts) ([]byte, bool) {
	fail := func(errno syscall.Errno) ([]byte, bool) {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return nil, false
	}
	if ctx.Sim.VFS.Reserved(vpath, opts) {
		return fail(syscall.EACCES)
	}
	target, err := ctx.Sim.VFS.CreateTarget(vpath, opts)
	switch {
	case err != nil:
		return fail(vfs.ErrnoOf(err)) // EROFS where no tree takes it
	case target.Slash:
		return fail(syscall.ENOENT)
	case !mayChangeDirectory(opts.Creds, target.Parent):
		return fail(syscall.EACCES)
	}
	host, err := s.backings.path()
	if err != nil || len(host) > sunPathMax-1 {
		return fail(syscall.ENAMETOOLONG)
	}
	gid := opts.Creds.EGID
	if target.Parent.Mode&unix.S_ISGID != 0 {
		gid = target.Parent.GID
	}
	mode := 0o777 &^ guestUmask(ctx.Process.HostTGID())
	if err := target.Mem.Mknod(target.Rel, unix.S_IFSOCK|mode, 0, opts.Creds.EUID, gid); err != nil {
		return fail(vfs.ErrnoOf(err))
	}
	if err := target.Mem.SetBacking(target.Rel, host); err != nil { // coverage exception: it was made a moment ago
		target.Mem.Unlink(target.Rel) //nolint:errcheck // and so is it taken back
		return fail(vfs.ErrnoOf(err))
	}
	tree, rel := target.Mem, target.Rel
	ctx.Thread.OnExit = func(result int64) {
		if result != 0 {
			tree.Unlink(rel) //nolint:errcheck // the bind failed: there is no socket, and the name is free again
		}
	}
	return unixAddress(host), true
}

// handleAddress serves the calls that take a socket address in argument i and its length in the next: connect(2), bind(2), and sendto(2).
func (s *supervisor) handleAddress(ctx *simulation.SyscallCtx, regs *ptraceRegs, i int, binding bool) {
	addr, n := ctx.Args[i], int(int32(ctx.Args[i+1]))
	switch {
	case addr == 0:
		return // no address to read, and a register cannot change under the kernel
	case n < 0 || n > sockaddrMax:
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
		return
	}
	address, ok := s.hostAddress(ctx, regs, addr, n, binding)
	if !ok {
		return
	}
	view, guest, ok := s.scratch(ctx, regs, scratchAddress, len(address))
	if !ok {
		return
	}
	copy(view, address)
	setArg(ctx.Thread, regs, i, uint64(guest))
	setArg(ctx.Thread, regs, i+1, uint64(len(address)))
}

// handleSendHeader serves the destination in the message header of sendmsg(2) and sendmmsg(2), by handing the kernel a copy of the header.  The kernel writes each length sent back into a sendmmsg vector, which scratch memory cannot take, so only the first message is sent, as a sendmsg: callers must expect fewer messages sent than asked.
func (s *supervisor) handleSendHeader(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	many := ctx.Nr == unix.SYS_SENDMMSG
	if many && uint32(ctx.Args[2]) == 0 {
		return // reads nothing
	}
	l := msgLayoutOf(abi(ctx.Thread.ABI))
	w := uintptr(l.align)
	var header [56]byte
	if err := ctx.ReadMem(ctx.Args[1], header[:l.size]); err != nil {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EFAULT))
		return
	}
	var address []byte
	name := word(header[l.name:], w)
	if n := int(int32(binary.LittleEndian.Uint32(header[l.namelen:]))); name != 0 && n != 0 {
		if n < 0 {
			s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
			return
		}
		var ok bool
		if address, ok = s.hostAddress(ctx, regs, name, min(n, sockaddrMax), false); !ok {
			return
		}
	}
	view, guest, ok := s.scratch(ctx, regs, scratchAddress, l.size+len(address))
	if !ok {
		return
	}
	if address == nil {
		name = 0
	} else {
		name = guest + uintptr(l.size)
	}
	copy(header[l.name:], appendWord(nil, name, w))
	binary.LittleEndian.PutUint32(header[l.namelen:], uint32(len(address)))
	copy(view[copy(view, header[:l.size]):], address)
	if !many {
		setArg(ctx.Thread, regs, 1, uint64(guest))
		return
	}
	ctx.Thread.PendingSentOne = ctx.Args[1]
	setNumber(ctx.Thread, regs, unix.SYS_SENDMSG)
	setArg(ctx.Thread, regs, 1, uint64(guest))
	setArg(ctx.Thread, regs, 2, uint64(ctx.Args[3])) // sendmsg's flags
}

// finishSentOne reports the sendmsg that stood in for a sendmmsg as sendmmsg would: the length in the first entry of the vector at addr, and one message sent.
func (s *supervisor) finishSentOne(hostPID int, addr uintptr, regs *ptraceRegs) {
	sent := int64(regs.result())
	if sent < 0 {
		return // including to be restarted
	}
	regs.setResult(1)
	if err := s.writeMem(hostPID, addr+uintptr(msgLayoutOf(regs.abi).size), binary.LittleEndian.AppendUint32(nil, uint32(sent))); err != nil {
		regs.setResult(negErrno(syscall.EFAULT))
	}
}
