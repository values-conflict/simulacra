//go:build linux

// SCM_CREDENTIALS control messages carry a PID, UID, and GID through sockets: outgoing ones are made real for the kernel to accept, incoming ones virtual again.

package ptrace

import (
	"encoding/binary"
	"os"
	"slices"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

const (
	ucredSize   = 12
	maxMessages = 1024    // UIO_MAXIOV, the kernel's sendmmsg/recvmmsg cap
	maxControl  = 1 << 16 // far beyond what the kernel accepts as control data
)

// msgLayout is how an ABI lays out struct msghdr, struct mmsghdr, and struct cmsghdr, whose lengths and pointers are as wide as the ABI's.  A msghdr holds the address of the destination and its length (a 32-bit socklen_t, followed by padding where the next field is 8-byte aligned), a vector of buffers, the control messages, and the flags; an mmsghdr follows its msghdr with the length sent, and a cmsghdr holds its own length (a size_t), the level, and the type.
type msgLayout struct {
	size       int // sizeof(struct msghdr): the offset of msg_len in an mmsghdr
	name       int
	namelen    int
	control    int
	controllen int
	mmsgSize   int // sizeof(struct mmsghdr)
	cmsgHeader int // sizeof(struct cmsghdr)
	align      int // CMSG_ALIGN: the size of a size_t
}

var (
	nativeMsgLayout = msgLayout{size: 56, name: 0, namelen: 8, control: 32, controllen: 40, mmsgSize: 64, cmsgHeader: 16, align: 8}
	narrowMsgLayout = msgLayout{size: 28, name: 0, namelen: 4, control: 16, controllen: 20, mmsgSize: 32, cmsgHeader: 12, align: 4}
)

func msgLayoutOf(a abi) msgLayout {
	if a == abiNarrow {
		return narrowMsgLayout
	}
	return nativeMsgLayout
}

// messageHeaders returns the guest addresses of the msghdr structures the current send or receive refers to.
func messageHeaders(ctx *simulation.SyscallCtx, l msgLayout) []uintptr {
	switch ctx.Nr {
	case unix.SYS_SENDMSG, unix.SYS_RECVMSG:
		return []uintptr{ctx.Args[1]}
	}
	n := min(int(uint32(ctx.Args[2])), maxMessages)
	addrs := make([]uintptr, n)
	for i := range addrs {
		addrs[i] = ctx.Args[1] + uintptr(i*l.mmsgSize)
	}
	return addrs
}

// readControl fetches the control buffer of the msghdr at addr.  ok is false when there is none, or it cannot be read (the kernel will report that itself).
func readControl(read func(uintptr, []byte) error, addr uintptr, l msgLayout) (control []byte, controlAddr uintptr, ok bool) {
	var hdr [56]byte
	if read(addr, hdr[:l.size]) != nil {
		return nil, 0, false
	}
	w := uintptr(l.align)
	controlAddr = word(hdr[l.control:], w)
	n := uint64(word(hdr[l.controllen:], w))
	if controlAddr == 0 || n < uint64(l.cmsgHeader) || n > maxControl {
		return nil, 0, false
	}
	control = make([]byte, n)
	if read(controlAddr, control) != nil {
		return nil, 0, false
	}
	return control, controlAddr, true
}

// credentialOffsets returns the offsets within control of the struct ucred of every SCM_CREDENTIALS message.
func credentialOffsets(control []byte, l msgLayout) []int {
	var offsets []int
	w := uintptr(l.align)
	data := (l.cmsgHeader + l.align - 1) &^ (l.align - 1) // CMSG_LEN(0) aligned: where the data starts
	for off := 0; off+l.cmsgHeader <= len(control); {
		n := uint64(word(control[off:], w))
		if n < uint64(l.cmsgHeader) || n > uint64(len(control)-off) {
			break
		}
		level := int32(binary.LittleEndian.Uint32(control[off+l.align:]))
		kind := int32(binary.LittleEndian.Uint32(control[off+l.align+4:]))
		if level == unix.SOL_SOCKET && kind == unix.SCM_CREDENTIALS && n >= uint64(l.cmsgHeader+ucredSize) {
			offsets = append(offsets, off+data)
		}
		off += (int(n) + l.align - 1) &^ (l.align - 1)
	}
	return offsets
}

// realID is the ID the kernel will accept for a claim of claimed, from a task whose virtual IDs are own: one of its own becomes the supervisor's, which is the task's real one.  Anything else is left for the kernel to refuse.
func realID(claimed uint32, supervisors int, own ...uint32) uint32 {
	if slices.Contains(own, claimed) {
		return uint32(supervisors)
	}
	return claimed
}

// handleSend makes outgoing credential messages real for the duration of the syscall, reporting false after failing it when they cannot be.
func (s *supervisor) handleSend(ctx *simulation.SyscallCtx, regs *ptraceRegs) bool {
	c := ctx.Process.Creds().Snapshot()
	l := msgLayoutOf(abi(ctx.Thread.ABI))
	for _, addr := range messageHeaders(ctx, l) {
		control, controlAddr, ok := readControl(ctx.ReadMem, addr, l)
		if !ok {
			continue
		}
		for _, off := range credentialOffsets(control, l) {
			vpid := simulation.VirtualPID(int32(binary.LittleEndian.Uint32(control[off:])))
			hostPID := uint32(vpid) // zero and below: the kernel's to reject
			if vpid > 0 {
				if p, ok := ctx.Sim.RootPIDNS.Lookup(vpid); ok {
					hostPID = uint32(p.HostTGID()) // the kernel checks the sender's thread group ID, even from a worker thread
				} else if !ctx.Sim.RootPIDNS.Identity() {
					hostPID = noSuchPID
				}
			}
			ucred := binary.LittleEndian.AppendUint32(nil, hostPID)
			ucred = binary.LittleEndian.AppendUint32(ucred, realID(binary.LittleEndian.Uint32(control[off+4:]), os.Getuid(), c.RUID, c.EUID, c.SUID))
			ucred = binary.LittleEndian.AppendUint32(ucred, realID(binary.LittleEndian.Uint32(control[off+8:]), os.Getgid(), c.RGID, c.EGID, c.SGID))
			if err := rewriteMem(ctx, controlAddr+uintptr(off), ucred); err != nil {
				s.intercept(ctx.Thread, regs, negErrno(syscall.EFAULT))
				return false
			}
		}
	}
	return true
}

// handleRecv arms the exit-stop translation of incoming credential messages.
func (s *supervisor) handleRecv(ctx *simulation.SyscallCtx) {
	ctx.Thread.PendingRecv = messageHeaders(ctx, msgLayoutOf(abi(ctx.Thread.ABI)))
}

// finishRecv makes received credential messages virtual: the sender's PID, and its real IDs in place of the supervisor's.
func (s *supervisor) finishRecv(hostPID int, receiver *simulation.Process, addrs []uintptr, regs *ptraceRegs) {
	ns := s.sim.RootPIDNS
	received := int64(regs.result())
	if received < 0 {
		return
	}
	if len(addrs) > 1 {
		addrs = addrs[:min(int(received), len(addrs))] // recvmmsg returns a message count
	}
	read := func(a uintptr, b []byte) error { return s.readMem(hostPID, a, b) }
	l := msgLayoutOf(regs.abi)
	for _, addr := range addrs {
		control, controlAddr, ok := readControl(read, addr, l)
		if !ok {
			continue
		}
		for _, off := range credentialOffsets(control, l) {
			vpid, _ := ns.VirtualID(int(int32(binary.LittleEndian.Uint32(control[off:])))) // zero when unknown: never leak a host PID
			c := receiver.Creds().Snapshot()
			if sender, ok := ns.Lookup(vpid); ok {
				c = sender.Creds().Snapshot()
			}
			uid, gid := binary.LittleEndian.Uint32(control[off+4:]), binary.LittleEndian.Uint32(control[off+8:])
			if uid == uint32(os.Getuid()) {
				uid = c.RUID
			}
			if gid == uint32(os.Getgid()) {
				gid = c.RGID
			}
			ucred := binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(nil, uint32(vpid)), uid), gid)
			if err := s.writeMem(hostPID, controlAddr+uintptr(off), ucred); err != nil {
				regs.setResult(negErrno(syscall.EFAULT))
				return
			}
		}
	}
}

// handlePeerCred arms the translation of what getsockopt(SO_PEERCRED) reports of the process at the other end of a socket: the kernel gives its ID and its effective IDs as the host has them, which are none of the guest's.
func (s *supervisor) handlePeerCred(ctx *simulation.SyscallCtx) {
	if int32(ctx.Args[1]) != unix.SOL_SOCKET || int32(ctx.Args[2]) != unix.SO_PEERCRED || ctx.Args[3] == 0 || ctx.Args[4] == 0 || ctx.Sim.RootPIDNS.Identity() {
		return
	}
	hostPID, receiver, value, length := ctx.HostPID, ctx.Process, ctx.Args[3], ctx.Args[4]
	ctx.Thread.OnExit = func(result int64) {
		if result == 0 {
			s.finishPeerCred(hostPID, receiver, value, length)
		}
	}
}

// finishPeerCred makes the credentials that the kernel wrote at value virtual: the peer's ID, which reads as zero for a process that is none of the simulation's, and its effective IDs where they are the supervisor's own, which are the peer's (or the caller's own, for a peer outside the simulation).  The kernel writes as much as the length at length takes, which is no more than the three words, and a part of one is left as it is.
func (s *supervisor) finishPeerCred(hostPID int, receiver *simulation.Process, value, length uintptr) {
	var told [socklenSize]byte
	if s.readMem(hostPID, length, told[:]) != nil {
		return
	}
	n := min(int(binary.LittleEndian.Uint32(told[:])), ucredSize)
	n -= n % 4 // whole words
	if n < 4 {
		return
	}
	cred := make([]byte, n)
	if s.readMem(hostPID, value, cred) != nil {
		return
	}
	ns := s.sim.RootPIDNS
	vpid, _ := ns.VirtualID(int(int32(binary.LittleEndian.Uint32(cred))))
	c := receiver.Creds().Snapshot()
	if peer, ok := ns.Lookup(vpid); ok {
		c = peer.Creds().Snapshot()
	}
	binary.LittleEndian.PutUint32(cred, uint32(vpid))
	if n >= 8 && binary.LittleEndian.Uint32(cred[4:]) == uint32(os.Geteuid()) {
		binary.LittleEndian.PutUint32(cred[4:], c.EUID)
	}
	if n >= 12 && binary.LittleEndian.Uint32(cred[8:]) == uint32(os.Getegid()) {
		binary.LittleEndian.PutUint32(cred[8:], c.EGID)
	}
	s.writeMem(hostPID, value, cred) //nolint:errcheck // a guest that can no longer be written to is gone
}
