//go:build linux

// Socket addresses.  The path of a unix socket is a path like any other, so it is resolved in the guest's view.  The kernel is always handed a copy in scratch memory, whatever the family, so that no other thread can turn what was checked into something else before it is read.

package ptrace

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"os"
	"path"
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
	r, err := ctx.Sim.VFS.Resolve(guestJoin(opts, ctx.Process.CWD(), name), opts)
	switch {
	case binding && err == nil:
		return fail(syscall.EADDRINUSE)
	case binding:
		return s.bindInTree(ctx, regs, guestJoin(opts, ctx.Process.CWD(), name), name, opts)
	case err != nil:
		return fail(vfs.ErrnoOf(err))
	case !r.HasAccessPerm(opts.Creds, 0o222):
		return fail(syscall.EACCES)
	case r.HostPath == "" || r.HostPath == vfs.MemHostPath:
		return fail(syscall.ECONNREFUSED) // what is no socket (a file or directory of a tree, a node of the synthetic /dev), or a socket that nothing is bound to
	case len(r.HostPath) <= sunPathMax:
		return unixAddress(r.HostPath), true
	}
	// too long for an address: name it through a link in the store's directory, which the kernel follows as it does any name (a link's target is not held to what an address holds), kept until the syscall is over.  A path of /proc to a descriptor of the supervisor's is not one that a guest may follow: the supervisor is not dumpable, so that its guests cannot reach into it.
	link, err := s.backings.path()
	if err != nil || len(link) > sunPathMax-1 {
		return fail(syscall.ENAMETOOLONG)
	}
	// ISOLATION: a symbolic link to a resolved socket, in the supervisor's own directory.
	// Checked against: the supervisor file access rule -- the target is what the VFS resolved.
	// Safe because: the directory is the supervisor's alone (mode 0700) and the link is removed when the syscall is over; the guest's kernel follows it to the socket that was resolved, and asks for the guest's own access to that socket as it does.
	if err := os.Symlink(r.HostPath, link); err != nil { // coverage exception: the name is new, in a directory that is the supervisor's alone
		return fail(vfs.ErrnoOf(err))
	}
	keepScratch(ctx.Thread, func() { os.Remove(link) }) //nolint:errcheck // a link that is gone is as good
	return unixAddress(link), true
}

// bindInTree makes the socket that a bind to a name in a tree is to make, and returns the address the kernel is to bind: the node of the tree is made now, with the host path of a real socket behind it (see backing_linux.go), which the kernel makes of the bind; and if the bind does not succeed the node is taken back.  A name where no tree can make one is refused as a read-only tree is.
func (s *supervisor) bindInTree(ctx *simulation.SyscallCtx, regs *ptraceRegs, vpath, name string, opts vfs.ResolveOpts) ([]byte, bool) {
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
	case target.Mem == nil:
		return s.bindOnHost(ctx, regs, target, name, opts)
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
	s.backings.name(host, name) // which is what getsockname is to say
	tree, rel := target.Mem, target.Rel
	ctx.Thread.OnExit = func(result int64) {
		if result != 0 {
			tree.Unlink(rel) //nolint:errcheck // the bind failed: there is no socket, and the name is free again
		}
	}
	return unixAddress(host), true
}

// bindOnHost has the kernel make the socket that a bind to a name in a directory layer of the host makes, as a real socket at the real path, and returns the address to bind it by (the path, or a name through a link to its directory, see bindAddress).  Whose it is, as the guest sees it, is recorded when the bind has succeeded.  The kernel gives it the mode the guest's umask leaves, which may leave the supervisor's user nothing to connect with, so it is given the owner's access.
func (s *supervisor) bindOnHost(ctx *simulation.SyscallCtx, regs *ptraceRegs, target *vfs.WriteTarget, name string, opts vfs.ResolveOpts) ([]byte, bool) {
	if target.Layer < 0 { // the synthetic /dev has no directory of the host to bind in
		s.intercept(ctx.Thread, regs, negErrno(syscall.EROFS))
		return nil, false
	}
	host := path.Join(target.Mount.Layers[target.Layer].Backend.Dir(), target.Rel)
	gid := opts.Creds.EGID
	if target.Parent.Mode&unix.S_ISGID != 0 {
		gid = target.Parent.GID
	}
	claimer, ok := target.Store.(interface {
		Claim(rel string, mode, uid, gid uint32) error
	})
	if !ok { // coverage exception: a directory layer's store is one
		s.intercept(ctx.Thread, regs, negErrno(syscall.EROFS))
		return nil, false
	}
	mode := 0o777 &^ guestUmask(ctx.Process.HostTGID())
	uid, rel := opts.Creds.EUID, target.Rel
	address, errno := s.bindAddress(ctx, host)
	if errno != 0 {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return nil, false
	}
	s.backings.name(address, name) // which is what getsockname is to say
	ctx.Thread.OnExit = func(result int64) {
		if result == 0 {
			if err := claimer.Claim(rel, unix.S_IFSOCK|mode, uid, gid); err != nil {
				slog.Warn("a socket was bound, and what the guest is to see of it could not be recorded", "path", host, "err", err)
			}
		}
	}
	return unixAddress(address), true
}

// bindAddress is the address that the kernel is to be given to make the socket at the real path host by: the path, where an address holds it; and else the name of the socket in a link to the directory it is in, which the kernel follows as it does any link (and the length of what a link leads to is not held to an address's), as the kernel binds a name that is relative to a directory that is deeper than an address holds.  The link is in the supervisor's own directory, and is taken away when the syscall is over.  There is no address where the link and the name together are more than an address holds (a name of seventy bytes or so, or a temporary directory whose own path is long).
func (s *supervisor) bindAddress(ctx *simulation.SyscallCtx, host string) (string, syscall.Errno) {
	if len(host) <= sunPathMax-1 {
		return host, 0
	}
	link, err := s.backings.path()
	address := link + "/" + path.Base(host)
	if err != nil || len(address) > sunPathMax-1 {
		return "", syscall.ENAMETOOLONG
	}
	// ISOLATION: a symbolic link to the directory that a socket is made in, in the supervisor's own directory.
	// Checked against: the supervisor file access rule -- the target is the real path of a directory that the VFS resolved for the bind, which the kernel would have been given as part of the address.
	// Safe because: the directory that holds the link is the supervisor's alone (mode 0700) and is not in any guest's view of the host (scratch.Own), so that nothing but this supervisor makes or changes the link; it is removed when the syscall is over, and the kernel is as free to make the socket in what it leads to as it would be at the path itself.
	if err := os.Symlink(path.Dir(host), link); err != nil { // coverage exception: the name is new, in a directory that is the supervisor's alone
		return "", vfs.ErrnoOf(err)
	}
	keepScratch(ctx.Thread, func() { os.Remove(link) }) //nolint:errcheck // a link that is gone is as good
	return address, 0
}

// socklen_t, the type of the length of an address, is 4 bytes in every ABI.
const socklenSize = 4

// translateName arranges for the unix socket address that the call is to write at argument addrArg (and the length of it at argument lenArg), as getsockname, getpeername, accept and recvfrom do, to say the name the guest bound the socket by where the kernel will say the real path of the socket the supervisor made for it (backing_linux.go).  The kernel writes no more than the length it is given, so it is that length that bounds what is written back, as the length it says the address has is the whole length of the one that is said.
func (s *supervisor) translateName(ctx *simulation.SyscallCtx, addrArg, lenArg int) {
	addr, lenAddr := ctx.Args[addrArg], ctx.Args[lenArg]
	if addr == 0 || lenAddr == 0 {
		return
	}
	var given [socklenSize]byte
	if ctx.ReadMem(lenAddr, given[:]) != nil {
		return
	}
	hostPID := ctx.HostPID
	capacity := int(binary.LittleEndian.Uint32(given[:]))
	ctx.Thread.OnExit = func(result int64) {
		if result >= 0 {
			s.fixName(hostPID, addr, lenAddr, capacity)
		}
	}
}

// fixName rewrites the address at addr, which a call has written, if it is the real path of a socket that the supervisor made: the guest's name is written in its place, and the length at lenAddr is that of the whole of it, as the kernel's is.
func (s *supervisor) fixName(hostPID int, addr, lenAddr uintptr, capacity int) {
	var lenBuf [socklenSize]byte
	if s.readMem(hostPID, lenAddr, lenBuf[:]) != nil {
		return
	}
	told := int(binary.LittleEndian.Uint32(lenBuf[:])) // the length of the address, which may be more than what was room for
	got := min(told, capacity, familySize+sunPathMax)
	if got <= familySize {
		return
	}
	raw := make([]byte, got)
	if s.readMem(hostPID, addr, raw) != nil {
		return
	}
	real, ok := socketPath(raw)
	if !ok {
		return
	}
	name, ok, ambiguous := s.backings.virtual(real, told > got)
	if ambiguous {
		// a beginning of a path of the supervisor's that cannot be told from another's is not left in the guest's buffer, which it would be a host path in
		s.writeMem(hostPID, addr+familySize, make([]byte, got-familySize)) //nolint:errcheck // a guest that can no longer be written to is gone
		return
	}
	if !ok {
		return
	}
	out := unixAddress(name)
	if capacity > 0 {
		if s.writeMem(hostPID, addr, out[:min(len(out), capacity)]) != nil {
			return
		}
	}
	s.writeMem(hostPID, lenAddr, binary.LittleEndian.AppendUint32(nil, uint32(len(out)))) //nolint:errcheck // a guest that can no longer be written to is gone
}

// translateRecvName is translateName for the address of the message that recvmsg is to receive, in the header at argument 1: the pointer to the address, and the length of it in the header.
func (s *supervisor) translateRecvName(ctx *simulation.SyscallCtx) {
	l := msgLayoutOf(abi(ctx.Thread.ABI))
	var header [56]byte
	if ctx.ReadMem(ctx.Args[1], header[:l.size]) != nil {
		return
	}
	addr := word(header[l.name:], uintptr(l.align))
	namelenAddr := ctx.Args[1] + uintptr(l.namelen)
	if addr == 0 {
		return
	}
	capacity := int(binary.LittleEndian.Uint32(header[l.namelen:]))
	hostPID := ctx.HostPID
	ctx.Thread.OnExit = func(result int64) {
		if result >= 0 {
			s.fixName(hostPID, addr, namelenAddr, capacity)
		}
	}
}

// handleAddress serves the calls that take a socket address in argument i and its length in the next: connect(2), bind(2), and sendto(2).
func (s *supervisor) handleAddress(ctx *simulation.SyscallCtx, regs *ptraceRegs, i int, binding bool) {
	addr, n := ctx.Args[i], int(int32(ctx.Args[i+1]))
	switch {
	case addr == 0:
		return // no address to read, and a register cannot change under the kernel
	case !isSocket(ctx.HostPID, ctx.Args[0]):
		return // the kernel's to refuse (EBADF, ENOTSOCK), before it reads the address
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
