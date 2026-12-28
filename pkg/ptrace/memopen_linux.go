//go:build linux

// Opening the regular files of an in-memory layer.  Their data is an anonymous file the supervisor holds, and the guest's own kernel is to do the reads, writes and mappings on it, so the guest is given a descriptor of it, and that descriptor is the result of its open.  The supervisor makes the file description the open is to make (opening its own /proc link of the file, with the access mode and the other flags that mean something to a file the guest asked for, so that its offset and its flags are its own, as any open's are), and gets it into the guest over a socket: the guest makes one and connects it to a listening socket of the supervisor's (whose name nothing but the supervisor knows, one for each description, which accepts only the process it is expecting), the supervisor sends the description, and the guest receives it with a recvmsg.  Those calls, and the buffers they need, are injected before the guest's own syscall, which is then answered with the number of the descriptor and not run.  (A socket pair whose one end the supervisor took a copy of, by pidfd_getfd, would not need the listener, but container runtimes commonly refuse that call.)
//
// The supervisor's /proc entry cannot be the way for the guest to open the file itself: the supervisor is not dumpable, on purpose, so that a guest cannot reach into it through /proc, and that closes the descriptors it holds to the guest as well.
//
// What the supervisor reads of the guest's memory in the course of this, the number of the descriptor received, the guest could change, since the kernel wrote it where it can: a thread of its own process that did would be told its open gave a descriptor of its own that it already had, which is nothing it could not do.

package ptrace

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// the open flags of the guest that the file description made for it keeps: the access mode, and what changes how it is read and written; the rest is the work of the open that finds the file (creating, truncating, following), or of the descriptor's own flags
const memOpenKept = unix.O_ACCMODE | unix.O_APPEND | unix.O_NOATIME | unix.O_SYNC | unix.O_DSYNC | unix.O_NONBLOCK

// the memory the injected calls work in: a page the guest maps for them, in which are the address the socket is connected to, the byte the descriptor travels with, its iovec, the message header, and the control message
const (
	memPage          = 4096
	memAddrOffset    = 0
	memDataOffset    = 96
	memIovecOffset   = 112
	memHeaderOffset  = 144
	memControlOffset = 208
	memControlSize   = 32
)

// guestUmask is the file creation mask of the process, which only the kernel keeps.
func guestUmask(tgid int) uint32 {
	// ISOLATION: read of the host's /proc for one process.
	// Checked against: the supervisor file access rule -- the path is built from the ID of a supervised process, not from guest input.
	// Safe because: nothing is modified, and what is read, a number, decides only the mode a file is made with.
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", tgid))
	if err == nil {
		for line := range strings.Lines(string(data)) {
			if v, ok := strings.CutPrefix(line, "Umask:"); ok {
				if mask, err := strconv.ParseUint(strings.TrimSpace(v), 8, 32); err == nil {
					return uint32(mask)
				}
			}
		}
	}
	return 0o022
}

// createInMemory makes the file the guest's open of vpath asks for where it is not, if the directory it would be in is one of an in-memory layer, and gives the guest the open of it.  handled is false where it is not one, which is left as a tree that cannot be changed; otherwise the syscall is dealt with.
func (s *supervisor) createInMemory(ctx *simulation.SyscallCtx, regs *ptraceRegs, vpath string, flags int32, mode uint32, creds *vfs.Creds, opts vfs.ResolveOpts) (handled bool) {
	fail := func(errno syscall.Errno) bool {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return true
	}
	target, err := ctx.Sim.VFS.CreateTarget(vpath, opts)
	switch {
	case err == syscall.EROFS:
		return false
	case err != nil:
		return fail(vfs.ErrnoOf(err))
	case target.Mem == nil:
		return false // a directory layer of the host: createOnHost
	case target.Slash:
		return fail(syscall.EISDIR) // a file is not made with a slash after its name
	case !target.Parent.HasAccessPerm(creds, 0o222) || !target.Parent.HasAccessPerm(creds, 0o111):
		return fail(syscall.EACCES)
	}
	gid := creds.EGID
	if target.Parent.Mode&unix.S_ISGID != 0 {
		gid = target.Parent.GID
	}
	h, _, err := target.Mem.Create(target.Rel, mode&^guestUmask(ctx.Process.HostTGID())&0o7777, creds.EUID, gid, flags&unix.O_EXCL != 0)
	if err != nil {
		return fail(vfs.ErrnoOf(err))
	}
	s.handOver(ctx, regs, path.Join(target.Parent.VPath, path.Base(vpath)), flags, h, target.Mem, target.Mount, target.Layer)
	return true
}

// openTemp makes the file with no name that an open of the directory r with O_TMPFILE asks for, in the tree that a file made in the directory would be in, and gives the guest the open of it; it is not left to the kernel, which would make it on the host.  handled is false for a directory that is no tree's to make a file in, which the open is refused for as a read-only one is (EROFS); otherwise the syscall is dealt with.
func (s *supervisor) openTemp(ctx *simulation.SyscallCtx, regs *ptraceRegs, r *vfs.Resolved, flags int32, mode uint32, opts vfs.ResolveOpts) (handled bool) {
	fail := func(errno syscall.Errno) bool {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return true
	}
	switch {
	case flags&unix.O_ACCMODE == unix.O_RDONLY || flags&unix.O_CREAT != 0: // the kernel asks for a way to write it, and for no name
		return fail(syscall.EINVAL)
	case r.Mode&unix.S_IFMT != unix.S_IFDIR:
		return fail(syscall.ENOTDIR)
	}
	e, err := ctx.Sim.VFS.FindEntry(r.VPath, opts)
	switch {
	case err == syscall.EROFS: // nothing here that is changed: the kernel refuses it as it does a read-only one
		return false
	case err != nil:
		return fail(vfs.ErrnoOf(err))
	case !mayChangeDirectory(opts.Creds, e.Entry):
		return fail(syscall.EACCES)
	case e.Mem == nil:
		// a directory layer's files are the host's, and a file with no name is a host file that has no name for the Residual to record the owner and mode the guest sees against: it would be somebody else's at the host and the supervisor's at once.  What the kernel says of a filesystem that has no such file is what the libraries that ask for one (glibc's tmpfile, Python's TemporaryFile, mkstemp's callers) take as the cue to make a named file and remove it, which the layer takes for the answer.  Serving it is left until a program is found that does not fall back (DESIGN.md, "Writes to a directory layer"): it would be the host's `open(O_TMPFILE)` in the layer's directory, with the owner and mode kept by the file's host inode while it is open, until a `linkat` names it.
		return fail(syscall.EOPNOTSUPP)
	}
	creds := opts.Creds
	gid := creds.EGID
	if e.Entry.Mode&unix.S_ISGID != 0 {
		gid = e.Entry.GID
	}
	h, err := e.Mem.CreateTemp(mode&^guestUmask(ctx.Process.HostTGID())&0o7777, creds.EUID, gid, flags&unix.O_EXCL == 0)
	if err != nil {
		return fail(vfs.ErrnoOf(err))
	}
	s.handOver(ctx, regs, "", flags, h, e.Mem, e.Mount, e.Layer)
	return true
}

// openMemFile opens the regular file r of an in-memory layer as the guest's open asks, and deals with the syscall.
func (s *supervisor) openMemFile(ctx *simulation.SyscallCtx, regs *ptraceRegs, r *vfs.Resolved, flags int32, mode uint32, exclusive bool, creds *vfs.Creds, opts vfs.ResolveOpts) {
	fail := func(errno syscall.Errno) {
		s.intercept(ctx.Thread, regs, negErrno(errno))
	}
	access := flags & unix.O_ACCMODE
	writes := access != unix.O_RDONLY || flags&unix.O_TRUNC != 0
	switch {
	case exclusive:
		fail(syscall.EEXIST)
		return
	case writes && !r.Mount.Layers[r.Layer].Writable:
		fail(syscall.EROFS)
		return
	case access != unix.O_WRONLY && !r.HasAccessPerm(creds, 0o444) || access != unix.O_RDONLY && !r.HasAccessPerm(creds, 0o222):
		fail(syscall.EACCES)
		return
	case writes && s.textBusy(r):
		fail(syscall.ETXTBSY)
		return
	}
	if writes {
		dropSetID(ctx.Sim.VFS, resolveOpts(ctx.Process, true), r)
	}
	h, err := r.Mem.Open(r.Rel)
	if errors.Is(err, syscall.ENOENT) && flags&unix.O_CREAT != 0 && s.createInMemory(ctx, regs, r.VPath, flags, mode, creds, opts) {
		return // another task removed the file between the lookup and the open: an open that may make the file makes it, as the kernel's, which is one step, would
	}
	if err != nil {
		fail(vfs.ErrnoOf(err))
		return
	}
	s.handOver(ctx, regs, r.VPath, flags, h, r.Mem, r.Mount, r.Layer)
}

// handOver arranges for the guest to be given the file h in answer to its open of vpath: the open is not run, but answered with the number of the descriptor that the calls queued to run before it deliver.  It takes the handle, into the hold that the descriptor will have on the file (the tree is the one of the mount m, as its layer), which lets go of it when no descriptor has the file any longer, or when the open fails.
func (s *supervisor) handOver(ctx *simulation.SyscallCtx, regs *ptraceRegs, vpath string, flags int32, h *mem.Handle, tree *mem.Backend, m *vfs.Mount, layer int) {
	fd, err := h.Fd() // the file is made if it has none yet
	if err == nil && flags&unix.O_TRUNC != 0 {
		err = h.Truncate(0)
	}
	if err != nil {
		h.Close() //nolint:errcheck // nothing was handed over
		s.intercept(ctx.Thread, regs, negErrno(vfs.ErrnoOf(err)))
		return
	}
	// the open is answered, not run; its result is the descriptor received, which the last of the calls puts there
	s.intercept(ctx.Thread, regs, 0)
	ctx.Thread.PendingOpenRecord = true
	ctx.Thread.PendingOpenVFSPath = vpath
	ctx.Thread.PendingOpenHold = simulation.NewMemHold(h, tree, m, layer)

	tgid, l := ctx.Process.HostTGID(), msgLayoutOf(abi(ctx.Thread.ABI))
	s.queueInjection(ctx.HostPID, func(in *injection) []injectedCall {
		// the open's result is the descriptor received
		deliver := func(received uint32) { in.thread.PendingRax = uint64(received) }
		return s.handOverCalls(in, fd, flags, tgid, l, deliver, func() {})
	})
}

// handOverCalls are the calls that give a task a file description of the anonymous file memfd made as flags say, and tell deliver the number of the descriptor it is.  release is called once the supervisor is done with memfd, which is when the description has been sent, or the calls have failed before they could send it.
func (s *supervisor) handOverCalls(in *injection, memfd uintptr, flags int32, tgid int, l msgLayout, deliver func(received uint32), release func()) []injectedCall {
	var (
		page     uintptr
		sock     = int32(-1) // the guest's socket
		received = int32(-1) // the description, as it is first received
		failed   bool
		released bool
	)
	done := func() {
		if !released {
			released = true
			release()
		}
	}
	dl, err := newDescriptorListener() // for this hand-over alone
	closeListener := sync.OnceFunc(func() {
		if dl != nil {
			dl.l.Close() //nolint:errcheck // nobody is to connect to it any more
		}
	})
	die := func(errno syscall.Errno) {
		if !failed {
			failed = true
			closeListener()
			done()
			in.fail(s, errno)
			in.thread.ClearPendingOpenState()
		}
	}
	tid := in.hostPID
	w := int(l.align)
	word := func(buf []byte, off int, v uintptr) {
		if w == 8 {
			binary.LittleEndian.PutUint64(buf[off:], uint64(v))
		} else {
			binary.LittleEndian.PutUint32(buf[off:], uint32(v))
		}
	}
	if err != nil {
		slog.Error("cannot listen for the descriptors of in-memory files", "err", err)
		// calls of which none is to run are not started, and the guest's syscall, which has been answered with 0 already, would then be the descriptor 0 that nothing was given (its standard input, to close); one harmless call runs, so that the syscall is failed in its finish as the failure of any other call fails it
		return []injectedCall{{
			prepare: func(*ptraceRegs) (uintptr, [6]uint64, bool) { return unix.SYS_GETPID, [6]uint64{}, true },
			finish:  func(int64) { die(syscall.EIO) },
		}}
	}
	addrLen := 2 + 1 + len(dl.name) // the family, and an abstract name: a NUL, then the name
	return []injectedCall{{         // a page to work in
		prepare: func(*ptraceRegs) (uintptr, [6]uint64, bool) {
			// ISOLATION: native mmap in the guest process.
			// Checked against: the isolation invariant -- it maps anonymous memory of the guest's own, which is unmapped again before the guest's syscall is answered.
			// Safe because: it maps nothing of the host, and what is read from it is read with care for what a thread of the guest could have written there.
			return sysMmap, [6]uint64{0, memPage, unix.PROT_READ | unix.PROT_WRITE, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS, ^uint64(0), 0}, true
		},
		finish: func(result int64) {
			if result < 0 && result > -4096 {
				die(syscall.Errno(-result))
				return
			}
			page = uintptr(result)
			if in.thread.ABI == uint8(abiNarrow) {
				page = uintptr(uint32(result))
			}
			buf := make([]byte, memControlOffset+memControlSize)
			binary.LittleEndian.PutUint16(buf[memAddrOffset:], unix.AF_UNIX)
			copy(buf[memAddrOffset+3:], dl.name) // the byte after the family is the NUL that makes the name abstract
			// the message the descriptor is received in: one byte of data, and room for the control message that carries it
			word(buf, memIovecOffset, page+memDataOffset)
			word(buf, memIovecOffset+w, 1)
			hdr := memHeaderOffset
			word(buf, hdr+l.namelen+w, page+memIovecOffset) // msg_iov
			word(buf, hdr+l.namelen+2*w, 1)                 // msg_iovlen
			word(buf, hdr+l.control, page+memControlOffset)
			word(buf, hdr+l.controllen, memControlSize)
			if err := s.writeMem(tid, page, buf); err != nil {
				die(syscall.EFAULT)
			}
		},
	}, { // a socket
		prepare: func(*ptraceRegs) (uintptr, [6]uint64, bool) {
			if failed {
				return 0, [6]uint64{}, false
			}
			// ISOLATION: native socket in the guest process.
			// Checked against: the isolation invariant -- it makes one descriptor of the guest's own, which is closed again before the guest's syscall is answered.
			// Safe because: nothing is bound, and it is connected only to the supervisor's own listening socket.
			return unix.SYS_SOCKET, [6]uint64{unix.AF_UNIX, unix.SOCK_STREAM | unix.SOCK_CLOEXEC, 0}, true
		},
		finish: func(result int64) {
			if result < 0 {
				die(syscall.Errno(-result))
				return
			}
			sock = int32(result)
		},
	}, { // connected to the supervisor, which sends the description
		prepare: func(*ptraceRegs) (uintptr, [6]uint64, bool) {
			if failed {
				return 0, [6]uint64{}, false
			}
			// ISOLATION: native connect in the guest process.
			// Checked against: the isolation invariant -- the address is the supervisor's own abstract listening socket, which the supervisor wrote and which no path of the guest's view leads to.
			// Safe because: the supervisor accepts the one connection it is expecting, from this process, and closes any other.
			return unix.SYS_CONNECT, [6]uint64{uint64(sock), uint64(page + memAddrOffset), uint64(addrLen)}, true
		},
		finish: func(result int64) {
			if result < 0 {
				die(syscall.Errno(-result))
				return
			}
			err := sendDescription(dl.l, tgid, memfd, flags)
			closeListener() // there is one connection to a listener
			done()          // sent, or not: the supervisor needs the file no more
			if err != nil {
				slog.Error("cannot give a guest a descriptor of an in-memory file", "pid", tgid, "err", err)
				die(syscall.EIO)
			}
		},
	}, { // the description, received
		prepare: func(*ptraceRegs) (uintptr, [6]uint64, bool) {
			if failed {
				return 0, [6]uint64{}, false
			}
			recvFlags := uint64(0)
			if flags&unix.O_CLOEXEC != 0 {
				recvFlags = unix.MSG_CMSG_CLOEXEC
			}
			// ISOLATION: native recvmsg in the guest process.
			// Checked against: the isolation invariant -- it receives, on the guest's own socket, the one description the supervisor sent.
			// Safe because: the data is waiting already, so it cannot block, and what arrives is a description of the file the guest asked to open.
			return unix.SYS_RECVMSG, [6]uint64{uint64(sock), uint64(page + memHeaderOffset), recvFlags}, true
		},
		finish: func(result int64) {
			var control [memControlSize]byte
			if result < 0 || s.readMem(tid, page+memControlOffset, control[:]) != nil {
				die(syscall.EIO)
				return
			}
			// the message is a header of the ABI's size, then the descriptor; a guest with one descriptor left, which the socket has taken, is given the message with no control part, since the kernel has no number to give the description
			if w == 8 && binary.LittleEndian.Uint64(control[:]) < 20 || w == 4 && binary.LittleEndian.Uint32(control[:]) < 16 {
				die(syscall.EMFILE)
				return
			}
			received = int32(binary.LittleEndian.Uint32(control[l.cmsgHeader:]))
		},
	}, { // put where the socket is, which closes it: what the guest is given is the lowest descriptor that is free, as the kernel gives for an open, and the socket was the lowest
		prepare: func(*ptraceRegs) (uintptr, [6]uint64, bool) {
			if failed || received < 0 {
				return 0, [6]uint64{}, false
			}
			var dupFlags uint64
			if flags&unix.O_CLOEXEC != 0 {
				dupFlags = unix.O_CLOEXEC
			}
			// ISOLATION: native dup3 in the guest process.
			// Checked against: the isolation invariant -- it copies one descriptor of the guest's own over another of its own, both made by this hand-over, and the one that it closes is the supervisor's socket.
			// Safe because: nothing of the host is named, and the descriptor that is closed by it is still the socket that was made for this hand-over, which nothing else of the guest has been given.
			return unix.SYS_DUP3, [6]uint64{uint64(received), uint64(sock), dupFlags}, true
		},
		finish: func(result int64) {
			if result < 0 {
				die(syscall.EIO)
				return
			}
			deliver(uint32(sock))
			sock = -1 // the description's number now, which is the guest's to close
		},
	}, { // the description as it was received, which is the second number that it had
		prepare: func(*ptraceRegs) (uintptr, [6]uint64, bool) {
			return unix.SYS_CLOSE, [6]uint64{uint64(received)}, received >= 0
		},
		finish: func(int64) {},
	}, {
		prepare: func(*ptraceRegs) (uintptr, [6]uint64, bool) {
			return unix.SYS_CLOSE, [6]uint64{uint64(sock)}, sock >= 0 // the socket, where the description did not go
		},
		finish: func(int64) {},
	}, {
		prepare: func(*ptraceRegs) (uintptr, [6]uint64, bool) {
			return unix.SYS_MUNMAP, [6]uint64{uint64(page), memPage}, page != 0
		},
		finish: func(int64) {},
	}}
}

// descriptorListener is the supervisor's listening socket for one description it gives a guest: an abstract one with a name made at random, which no path of any guest's view leads to.  Each hand-over has one of its own: with one for all of them, the tasks that open files at the same time take each other's connections (a thread of the same process could not be told from another, either), and a guest was given nothing, or the description of another's file.
type descriptorListener struct {
	l    *net.UnixListener
	name string // without the NUL
}

func newDescriptorListener() (*descriptorListener, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil { // coverage exception: the system's randomness does not fail
		return nil, err
	}
	name := "simulacra-" + hex.EncodeToString(random[:])
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: "@" + name, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(false) // abstract: there is no file
	return &descriptorListener{l, name}, nil
}

// sendDescription sends a new file description of the anonymous file memfd, opened as flags say, to the connection that the guest process tgid has made to the listening socket l, which is for this one alone.  The wait for the connection is short, since it has been made already.
func sendDescription(l *net.UnixListener, tgid int, memfd uintptr, flags int32) error {
	// ISOLATION: open of the supervisor's own descriptor through its own /proc, and the descriptors of a socket the supervisor listens on.
	// Checked against: the supervisor file access rule -- the file is the anonymous memfd the supervisor itself holds for the file the guest asked to open, and the connection is the supervisor's own.
	// Safe because: what is sent is a file the guest was entitled to open, with the access it asked for and was checked for, to the process that asked, and every descriptor made here is closed in this function.
	desc, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", memfd), int(flags)&memOpenKept|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open the file: %w", err)
	}
	defer unix.Close(desc)                         //nolint:errcheck
	l.SetDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck
	conn, err := l.AcceptUnix()
	if err != nil {
		return fmt.Errorf("accept: %w", err)
	}
	defer conn.Close() //nolint:errcheck // the guest has the description or has not, whatever closing does
	if peer, ok := peerPID(conn); !ok || peer != tgid {
		return errors.New("the connection is not from the process that is to have the description")
	}
	_, _, err = conn.WriteMsgUnix([]byte{0}, unix.UnixRights(desc), nil)
	return err
}

// peerPID is the process at the other end of the connection.
func peerPID(conn *net.UnixConn) (int, bool) {
	raw, err := conn.SyscallConn()
	if err != nil { // coverage exception: a connection accepted a moment ago has its descriptor
		return 0, false
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) { cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil || credErr != nil {
		return 0, false
	}
	return int(cred.Pid), true
}

// copyUpForWrite gives the file r, which a layer below an in-memory tree has, a copy in the tree, if the open of it for writing is one that is to be allowed, and returns what it then resolves to (r itself where there is no tree to put a copy in).
func (s *supervisor) copyUpForWrite(ctx *simulation.SyscallCtx, r *vfs.Resolved, vpath string, flags int32, exclusive bool, opts vfs.ResolveOpts) (*vfs.Resolved, syscall.Errno) {
	access := flags & unix.O_ACCMODE
	switch {
	case exclusive:
		return nil, syscall.EEXIST
	case access != unix.O_RDONLY && !r.HasAccessPerm(opts.Creds, 0o222):
		return nil, syscall.EACCES
	case s.textBusy(r): // before a copy is made of what cannot be written
		return nil, syscall.ETXTBSY
	}
	e, err := ctx.Sim.VFS.FindEntry(vpath, opts)
	if err != nil || e.InTree {
		return r, 0 // no layer to copy it into, or it is there: it is refused as a read-only one is, or opened, below
	}
	if err := ctx.Sim.VFS.CopyUpEntry(e, false); err != nil {
		return nil, vfs.ErrnoOf(err)
	}
	copied, err := ctx.Sim.VFS.Resolve(vpath, opts)
	if err != nil { // coverage exception: the name was found and copied up a moment ago, and another task removing it in between is a race with a window of microseconds that no test can arrange
		return nil, vfs.ErrnoOf(err)
	}
	return copied, 0
}
