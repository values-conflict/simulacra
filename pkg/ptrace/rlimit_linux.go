//go:build linux

// Resource limits: the guest's view is virtual, and the supervisor applies the enforceable ones to the real process itself.

package ptrace

import (
	"encoding/binary"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

const (
	rlimitCount = 16 // RLIM_NLIMITS
	rlimitSize  = 16 // sizeof(struct rlimit)
)

func rlimitBytes(rl unix.Rlimit) []byte {
	buf := make([]byte, rlimitSize)
	binary.LittleEndian.PutUint64(buf[0:8], rl.Cur)
	binary.LittleEndian.PutUint64(buf[8:16], rl.Max)
	return buf
}

func readRlimit(ctx *simulation.SyscallCtx, addr uintptr) (unix.Rlimit, error) {
	var buf [rlimitSize]byte
	if err := ctx.ReadMem(addr, buf[:]); err != nil {
		return unix.Rlimit{}, err
	}
	return unix.Rlimit{Cur: binary.LittleEndian.Uint64(buf[0:8]), Max: binary.LittleEndian.Uint64(buf[8:16])}, nil
}

// applyRlimit changes one limit of target on behalf of caller, updating the virtual value only if the change is accepted.  Raising a hard limit takes the capability of the one who asks, not of the one whose limit it is.
func applyRlimit(caller, target *simulation.Process, resource int, rl unix.Rlimit) syscall.Errno {
	if rl.Cur > rl.Max {
		return syscall.EINVAL
	}
	if rl.Max > target.GetRlimit(resource).Max && caller.VirtualEUID() != 0 && !simulation.UlimitResource(resource).VirtualOnly() {
		// raising a hard limit takes CAP_SYS_RESOURCE, which the guest has only as virtual root; the native prlimit below would check the supervisor's own capabilities instead, so where the supervisor has it any guest could raise the limit for itself
		return syscall.EPERM
	}
	if simulation.UlimitResource(resource).VirtualOnly() {
		if rl.Max > target.GetRlimit(resource).Max {
			return syscall.EPERM // raising a hard limit needs privilege
		}
	} else {
		// ISOLATION: native prlimit on a guest process.
		// Checked against: the isolation invariant -- per-process limits reach nothing outside that process (per-user ones are virtual only).
		// Safe because: target is a supervised process.
		if err := unix.Prlimit(target.HostTGID(), resource, &rl, nil); err != nil {
			if errno, ok := err.(syscall.Errno); ok {
				return errno
			}
			return syscall.EPERM
		}
	}
	target.SetRlimit(resource, rl)
	return 0
}

func (s *supervisor) handleGetrlimit(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
	resource := int(int32(ctx.Args[0]))
	if resource < 0 || resource >= rlimitCount {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
		return
	}
	s.intercept(ctx.Thread, regs, 0)
	ctx.Thread.PendingWriteAddr = ctx.Args[1]
	ctx.Thread.PendingWriteData = rlimitBytes(ctx.Process.GetRlimit(resource))
}

func (s *supervisor) handleSetrlimit(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
	resource := int(int32(ctx.Args[0]))
	if resource < 0 || resource >= rlimitCount {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
		return
	}
	rl, err := readRlimit(ctx, ctx.Args[1])
	if err != nil {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EFAULT))
		return
	}
	s.intercept(ctx.Thread, regs, negErrno(applyRlimit(ctx.Process, ctx.Process, resource, rl)))
}

func (s *supervisor) handlePrlimit64(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
	vpid := simulation.VirtualPID(int32(ctx.Args[0]))
	resource := int(int32(ctx.Args[1]))
	newAddr, oldAddr := ctx.Args[2], ctx.Args[3]

	if resource < 0 || resource >= rlimitCount {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
		return
	}
	target := ctx.Process
	if vpid != 0 {
		t, ok := ctx.Sim.RootPIDNS.Lookup(vpid)
		if !ok {
			if ctx.Sim.RootPIDNS.Identity() {
				return // a host process outside the simulation, named by its real PID: the kernel decides
			}
			s.intercept(ctx.Thread, regs, negErrno(syscall.ESRCH))
			return
		}
		target = t
	}
	old := target.GetRlimit(resource)
	if newAddr != 0 {
		rl, err := readRlimit(ctx, newAddr)
		if err != nil {
			s.intercept(ctx.Thread, regs, negErrno(syscall.EFAULT))
			return
		}
		if errno := applyRlimit(ctx.Process, target, resource, rl); errno != 0 {
			s.intercept(ctx.Thread, regs, negErrno(errno))
			return
		}
	}
	s.intercept(ctx.Thread, regs, 0)
	if oldAddr != 0 {
		ctx.Thread.PendingWriteAddr = oldAddr
		ctx.Thread.PendingWriteData = rlimitBytes(old)
	}
}
