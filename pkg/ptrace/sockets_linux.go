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

// amd64 socket address sizes, and the name fields of struct msghdr
const (
	sockaddrMax   = 128 // sizeof(struct sockaddr_storage)
	familySize    = 2
	sunPathMax    = 108
	msghdrName    = 0
	msghdrNamelen = 8
	mmsghdrLen    = msghdrSize // offset of msg_len in struct mmsghdr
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
func (s *supervisor) hostAddress(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs, addr uintptr, n int, binding bool) ([]byte, bool) {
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
		return fail(syscall.EROFS) // phase 2: read-only VFS
	case err != nil:
		return fail(vfs.ErrnoOf(err))
	case !r.HasAccessPerm(opts.Creds, 0o222):
		return fail(syscall.EACCES)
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

// handleAddress serves the calls that take a socket address in argument i and its length in the next: connect(2), bind(2), and sendto(2).
func (s *supervisor) handleAddress(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs, i int, binding bool) {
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
func (s *supervisor) handleSendHeader(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
	many := ctx.Nr == unix.SYS_SENDMMSG
	if many && uint32(ctx.Args[2]) == 0 {
		return // reads nothing
	}
	var header [msghdrSize]byte
	if err := ctx.ReadMem(ctx.Args[1], header[:]); err != nil {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EFAULT))
		return
	}
	var address []byte
	name := uintptr(binary.LittleEndian.Uint64(header[msghdrName:]))
	if n := int(int32(binary.LittleEndian.Uint32(header[msghdrNamelen:]))); name != 0 && n != 0 {
		if n < 0 {
			s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
			return
		}
		var ok bool
		if address, ok = s.hostAddress(ctx, regs, name, min(n, sockaddrMax), false); !ok {
			return
		}
	}
	view, guest, ok := s.scratch(ctx, regs, scratchAddress, msghdrSize+len(address))
	if !ok {
		return
	}
	if address == nil {
		name = 0
	} else {
		name = guest + msghdrSize
	}
	binary.LittleEndian.PutUint64(header[msghdrName:], uint64(name))
	binary.LittleEndian.PutUint32(header[msghdrNamelen:], uint32(len(address)))
	copy(view[copy(view, header[:]):], address)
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
func (s *supervisor) finishSentOne(hostPID int, addr uintptr, regs *syscall.PtraceRegs) {
	sent := int64(regs.Rax)
	if sent < 0 {
		return // including to be restarted
	}
	regs.Rax = 1
	if err := s.writeMem(hostPID, addr+mmsghdrLen, binary.LittleEndian.AppendUint32(nil, uint32(sent))); err != nil {
		regs.Rax = negErrno(syscall.EFAULT)
	}
}
