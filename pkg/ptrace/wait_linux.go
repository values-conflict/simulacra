//go:build linux

// Guest waiting (wait4, waitid): the real kernel does the waiting and the supervisor translates PIDs on the way in and out.

package ptrace

import (
	"encoding/binary"
	"log/slog"
	"math"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// noSuchPID is far above any kernel pid_max, so waiting for it always fails ECHILD (after the kernel's own argument validation)
const noSuchPID = math.MaxInt32

// siginfoPIDOffset is the offset of si_pid in the siginfo_t of the ABI: after the three ints of its header, at the next 8-byte boundary where a pointer is that wide
func siginfoPIDOffset(a abi) uintptr {
	if a == abiNarrow {
		return 12
	}
	return 16
}

// handleWait translates the PID or process group argument of wait4 and waitid and arms the exit-stop translation.  A group is named by its leader's virtual PID, as getpgid reports it, and a group that no supervised leader names is waited for as one that does not exist.
func (s *supervisor) handleWait(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	// ISOLATION: native wait4/waitid on the guest's behalf.
	// Checked against: the isolation invariant -- no resource shared outside the supervised process tree is modified.
	// Safe because: the kernel only lets a process wait for its own children, all of them supervised, and single PIDs are translated in both directions.
	wait := &simulation.PendingWait{Nr: ctx.Nr}
	ns := ctx.Sim.RootPIDNS

	switch ctx.Nr {
	case unix.SYS_WAIT4:
		switch pid := int32(ctx.Args[0]); {
		case pid > 0:
			setArg(ctx.Thread, regs, 0, waitTarget(ns, simulation.VirtualPID(pid)))
		case pid < -1 && pid != math.MinInt32: // the kernel answers ESRCH for INT_MIN, which is no group
			setArg(ctx.Thread, regs, 0, uint64(uint32(-int32(groupTarget(ns, simulation.VirtualPID(-pid))))))
		}
	case unix.SYS_WAITID:
		wait.InfoAddr = ctx.Args[2]
		// non-positive IDs are left for the kernel to reject
		if id := int32(ctx.Args[1]); id > 0 {
			switch int32(ctx.Args[0]) {
			case unix.P_PID:
				setArg(ctx.Thread, regs, 1, waitTarget(ns, simulation.VirtualPID(id)))
			case unix.P_PGID:
				setArg(ctx.Thread, regs, 1, groupTarget(ns, simulation.VirtualPID(id)))
			}
		}
	}
	ctx.Thread.PendingWait = wait
}

// groupTarget returns the host process group ID that the virtual one names: the group is its leader's PID.  A group no supervised task leads is the one that does not exist.
func groupTarget(ns *simulation.PIDNamespace, vgroup simulation.VirtualPID) uint64 {
	if host, ok := ns.HostTID(vgroup); ok {
		return uint64(host)
	}
	return noSuchPID
}

// waitTarget returns the host PID to wait for in place of vpid.
func waitTarget(ns *simulation.PIDNamespace, vpid simulation.VirtualPID) uint64 {
	if hostPID, ok := ns.WaitableHostPID(vpid); ok {
		return uint64(hostPID)
	}
	return noSuchPID
}

// finishWait makes any child PID the kernel reported virtual.
func (s *supervisor) finishWait(hostPID int, ns *simulation.PIDNamespace, wait *simulation.PendingWait, regs *ptraceRegs) {
	switch wait.Nr {
	case unix.SYS_WAIT4:
		child := int(int64(regs.result()))
		if child <= 0 {
			return // error, restart, or WNOHANG with nothing to report
		}
		vpid, ok := ns.WaitableVirtualPID(child)
		if !ok {
			slog.Error("wait4 reported an unknown child", "hostPID", child)
			regs.setResult(negErrno(syscall.ECHILD))
			return
		}
		regs.setResult(uint64(vpid))
		forgetIfReaped(ns, child)

	case unix.SYS_WAITID:
		if regs.result() != 0 || wait.InfoAddr == 0 {
			return
		}
		var buf [4]byte
		if err := s.readMem(hostPID, wait.InfoAddr+siginfoPIDOffset(regs.abi), buf[:]); err != nil {
			regs.setResult(negErrno(syscall.EFAULT))
			return
		}
		child := int(int32(binary.LittleEndian.Uint32(buf[:])))
		if child <= 0 {
			return // WNOHANG with nothing to report
		}
		vpid, ok := ns.WaitableVirtualPID(child)
		if !ok {
			slog.Error("waitid reported an unknown child", "hostPID", child)
		}
		binary.LittleEndian.PutUint32(buf[:], uint32(vpid)) // zero when unknown: never leak the host PID
		if err := s.writeMem(hostPID, wait.InfoAddr+siginfoPIDOffset(regs.abi), buf[:]); err != nil {
			regs.setResult(negErrno(syscall.EFAULT))
			return
		}
		if ok {
			forgetIfReaped(ns, child)
		}
	}
}

// forgetIfReaped drops the PID mapping for a child that the guest's wait consumed.  Stop and continue reports, and WNOWAIT peeks, leave the process in existence and so keep the mapping.
func forgetIfReaped(ns *simulation.PIDNamespace, child int) {
	// ISOLATION: native kill(pid, 0) existence probe.
	// Checked against: the isolation invariant -- signal 0 delivers nothing and modifies nothing.
	// Safe because: child is a PID the kernel just reported to the guest's own wait.
	if err := syscall.Kill(child, 0); err == syscall.ESRCH {
		ns.Reaped(child)
	}
}
