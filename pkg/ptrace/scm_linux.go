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

// amd64 layouts of struct msghdr, struct mmsghdr, and struct cmsghdr
const (
	msghdrSize       = 56
	msghdrControl    = 32
	msghdrControllen = 40
	mmsghdrSize      = 64
	cmsghdrSize      = 16
	ucredSize        = 12
	maxMessages      = 1024    // UIO_MAXIOV, the kernel's sendmmsg/recvmmsg cap
	maxControl       = 1 << 16 // far beyond what the kernel accepts as control data
)

// messageHeaders returns the guest addresses of the msghdr structures the current send or receive refers to.
func messageHeaders(ctx *simulation.SyscallCtx) []uintptr {
	switch ctx.Nr {
	case unix.SYS_SENDMSG, unix.SYS_RECVMSG:
		return []uintptr{ctx.Args[1]}
	}
	n := min(int(uint32(ctx.Args[2])), maxMessages)
	addrs := make([]uintptr, n)
	for i := range addrs {
		addrs[i] = ctx.Args[1] + uintptr(i*mmsghdrSize)
	}
	return addrs
}

// readControl fetches the control buffer of the msghdr at addr.  ok is false when there is none, or it cannot be read (the kernel will report that itself).
func readControl(read func(uintptr, []byte) error, addr uintptr) (control []byte, controlAddr uintptr, ok bool) {
	var hdr [msghdrSize]byte
	if read(addr, hdr[:]) != nil {
		return nil, 0, false
	}
	controlAddr = uintptr(binary.LittleEndian.Uint64(hdr[msghdrControl:]))
	n := binary.LittleEndian.Uint64(hdr[msghdrControllen:])
	if controlAddr == 0 || n < cmsghdrSize || n > maxControl {
		return nil, 0, false
	}
	control = make([]byte, n)
	if read(controlAddr, control) != nil {
		return nil, 0, false
	}
	return control, controlAddr, true
}

// credentialOffsets returns the offsets within control of the struct ucred of every SCM_CREDENTIALS message.
func credentialOffsets(control []byte) []int {
	var offsets []int
	for off := 0; off+cmsghdrSize <= len(control); {
		n := binary.LittleEndian.Uint64(control[off:])
		if n < cmsghdrSize || n > uint64(len(control)-off) {
			break
		}
		level := int32(binary.LittleEndian.Uint32(control[off+8:]))
		kind := int32(binary.LittleEndian.Uint32(control[off+12:]))
		if level == unix.SOL_SOCKET && kind == unix.SCM_CREDENTIALS && n >= cmsghdrSize+ucredSize {
			offsets = append(offsets, off+cmsghdrSize)
		}
		off += (int(n) + 7) &^ 7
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
func (s *supervisor) handleSend(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) bool {
	c := ctx.Process.Creds()
	for _, addr := range messageHeaders(ctx) {
		control, controlAddr, ok := readControl(ctx.ReadMem, addr)
		if !ok {
			continue
		}
		for _, off := range credentialOffsets(control) {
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
			ucred = binary.LittleEndian.AppendUint32(ucred, realID(binary.LittleEndian.Uint32(control[off+4:]), os.Getuid(), c.VirtualRUID, c.VirtualEUID, c.VirtualSUID))
			ucred = binary.LittleEndian.AppendUint32(ucred, realID(binary.LittleEndian.Uint32(control[off+8:]), os.Getgid(), c.VirtualRGID, c.VirtualEGID, c.VirtualSGID))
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
	ctx.Thread.PendingRecv = messageHeaders(ctx)
}

// finishRecv makes received credential messages virtual: the sender's PID, and its real IDs in place of the supervisor's.
func (s *supervisor) finishRecv(hostPID int, receiver *simulation.Process, addrs []uintptr, regs *syscall.PtraceRegs) {
	ns := s.sim.RootPIDNS
	received := int64(regs.Rax)
	if received < 0 {
		return
	}
	if len(addrs) > 1 {
		addrs = addrs[:min(int(received), len(addrs))] // recvmmsg returns a message count
	}
	read := func(a uintptr, b []byte) error { return s.readMem(hostPID, a, b) }
	for _, addr := range addrs {
		control, controlAddr, ok := readControl(read, addr)
		if !ok {
			continue
		}
		for _, off := range credentialOffsets(control) {
			vpid, _ := ns.VirtualID(int(int32(binary.LittleEndian.Uint32(control[off:])))) // zero when unknown: never leak a host PID
			c := receiver.Creds()
			if sender, ok := ns.Lookup(vpid); ok {
				c = sender.Creds()
			}
			uid, gid := binary.LittleEndian.Uint32(control[off+4:]), binary.LittleEndian.Uint32(control[off+8:])
			if uid == uint32(os.Getuid()) {
				uid = c.VirtualRUID
			}
			if gid == uint32(os.Getgid()) {
				gid = c.VirtualRGID
			}
			ucred := binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(nil, uint32(vpid)), uid), gid)
			if err := s.writeMem(hostPID, controlAddr+uintptr(off), ucred); err != nil {
				regs.Rax = negErrno(syscall.EFAULT)
				return
			}
		}
	}
}
