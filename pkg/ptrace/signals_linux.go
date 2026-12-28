//go:build linux

// Signals between guest processes: the target is translated for the kernel to deliver, and the sender is translated back when the signal arrives.

package ptrace

import (
	"encoding/binary"
	"log/slog"
	"math"
	"os"
	"syscall"
	"unsafe"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

const (
	siUser    = 0  // SI_USER: kill()
	siTkill   = -6 // SI_TKILL: tkill() and tgkill()
	cldFirst  = 1  // CLD_EXITED
	cldLast   = 6  // CLD_CONTINUED
	signalMax = 64

	siginfoHeader = 32 // enough of siginfo_t to cover si_signo through si_pid
)

// handleKill delivers kill(2).  A single target passes through with its PID translated, so the kernel applies its own permission checks, zombie rules, and synchronous self-delivery.  Group and broadcast targets are expanded by the supervisor, because the host's groups reach outside the simulation.
func (s *supervisor) handleKill(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	switch pid := int32(ctx.Args[0]); {
	case pid > 0:
		s.translatePIDs(ctx, regs, firstArg)
	case pid != math.MinInt32: // the kernel itself answers ESRCH for INT_MIN
		s.intercept(ctx.Thread, regs, s.killMany(ctx, int(pid), int(int32(ctx.Args[1]))))
	}
}

// killMany implements kill(2) for pid 0 (the caller's process group), -1 (everything but the caller and the initial process), and -pgrp, over supervised processes only.  A process group is named by its leader's virtual PID, which becomes the host group ID the kernel keeps for it; the group's members are the supervised processes in it.
func (s *supervisor) killMany(ctx *simulation.SyscallCtx, pid, sig int) uint64 {
	caller := ctx.Process.Leader()
	pgrp := -pid
	if pid < -1 {
		host, ok := ctx.Sim.RootPIDNS.HostTID(simulation.VirtualPID(pgrp))
		if !ok {
			return negErrno(syscall.ESRCH)
		}
		pgrp = host
	}
	if pid == 0 {
		g, err := syscall.Getpgid(caller.HostTGID())
		if err != nil {
			return negErrno(syscall.ESRCH)
		}
		pgrp = g
	}
	result := negErrno(syscall.ESRCH)
	delivered := false
	for _, target := range ctx.Sim.Leaders() {
		if pid == -1 {
			if target == caller || target.IsInit() {
				continue
			}
		} else if g, err := syscall.Getpgid(target.HostTGID()); err != nil || g != pgrp {
			continue
		}
		if sig < 0 || sig > signalMax { // the kernel looks at the signal as it comes to a process, so that a group with no one in it is ESRCH whatever the signal is
			return negErrno(syscall.EINVAL)
		}
		if sig != 0 {
			target.QueueSender(sig, caller.VirtualPID())
		}
		// ISOLATION: native kill from the supervisor.
		// Checked against: the isolation invariant -- only supervised processes are signalled.
		// Safe because: targets come from the simulation's own process table, never from a host process group, and each is signalled only if the kernel says that this supervisor traces it.
		if err := signalTraced(target.HostTGID(), syscall.Signal(sig)); err == nil {
			delivered = true
		} else if errno, ok := err.(syscall.Errno); ok {
			result = negErrno(errno)
		}
	}
	if delivered || (pid < -1 && s.isGuestZombie(pgrp)) {
		return 0 // a group whose leader has ended and is not waited for yet is one that a signal is sent to, which has no effect on it
	}
	return result
}

// translateSender rewrites the sender PID of a signal about to be delivered to the guest.  Only kernel-filled sender fields are rewritten (kill, tgkill, and child status changes); a sigqueue() sender supplies its own, which is already virtual.  A sender outside the simulation reads as PID 0, as across a real PID namespace boundary.
func (s *supervisor) translateSender(hostPID int, proc *simulation.Process, sig syscall.Signal) {
	info, err := s.ptraceGetSiginfo(hostPID)
	if err != nil {
		return // group-stop: no siginfo to rewrite
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&info)), siginfoHeader)
	if !s.rewriteSender(proc, sig, info.Code, raw[siginfoPIDOffset(ptraceSiginfoABI):]) {
		return
	}
	if err := s.ptraceSetSiginfo(hostPID, &info); err != nil {
		slog.Error("PTRACE_SETSIGINFO", "pid", hostPID, "err", err)
	}
}

// translateCollected is translateSender for a signal the guest collected synchronously into the siginfo_t of the ABI a at addr.
func (s *supervisor) translateCollected(hostPID int, proc *simulation.Process, addr uintptr, a abi) {
	var raw [siginfoHeader]byte
	if err := s.readMem(hostPID, addr, raw[:]); err != nil {
		return
	}
	sig := syscall.Signal(binary.LittleEndian.Uint32(raw[0:4]))
	code := int32(binary.LittleEndian.Uint32(raw[8:12]))
	if s.rewriteSender(proc, sig, code, raw[siginfoPIDOffset(a):]) {
		if err := s.writeMem(hostPID, addr, raw[:]); err != nil {
			slog.Debug("rewrite collected siginfo", "pid", hostPID, "err", err)
		}
	}
}

// rewriteSender makes the si_pid field of a signal for proc virtual, reporting whether it changed anything.
func (s *supervisor) rewriteSender(proc *simulation.Process, sig syscall.Signal, code int32, field []byte) bool {
	ns := s.sim.RootPIDNS
	fromChild := sig == syscall.SIGCHLD && code >= cldFirst && code <= cldLast
	if ns.Identity() || (code != siUser && code != siTkill && !fromChild) {
		return false
	}
	// si_pid sits at the same offset for every signal source that carries one
	sender := int(int32(binary.LittleEndian.Uint32(field)))
	if sender == 0 {
		return false
	}
	var vpid simulation.VirtualPID
	if sender == os.Getpid() {
		vpid = proc.TakeSender(int(sig))
	} else {
		vpid, _ = ns.VirtualID(sender) // zero when unknown
	}
	binary.LittleEndian.PutUint32(field, uint32(vpid))
	return true
}

// ptraceSetSiginfo replaces the siginfo of the signal pid is stopped for.
func (s *supervisor) ptraceSetSiginfo(pid int, info *unix.Siginfo) error {
	return s.sendPtraceReq(ptraceReq{
		op: unix.PTRACE_SETSIGINFO, pid: pid, dataPtr: unsafe.Pointer(info),
		resultCh: make(chan error, 1),
	})
}
