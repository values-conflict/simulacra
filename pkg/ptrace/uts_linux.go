//go:build linux

// The UTS namespace: uname(2), sethostname(2) and setdomainname(2) act on the namespace of the task that makes them, and the host's own names are neither written nor changed on a guest's behalf.  clone(2) and unshare(2) with CLONE_NEWUTS make the namespace in the simulation, and are not given to the kernel, which would make one that is real, and need a capability that the supervisor has no reason to have.

package ptrace

import (
	"log/slog"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// The fields of struct new_utsname, which every ABI lays out the same way: sysname, nodename, release, version, machine and domainname, each of the length that the kernel gives a name and the NUL that ends it.
const (
	utsFieldLen = 65
	utsNodename = 1 * utsFieldLen
	utsMachine  = 4 * utsFieldLen
	utsDomain   = 5 * utsFieldLen
)

// handleUname lets the kernel answer and puts the namespace's names over the host's in what it wrote: the host name and the domain name, and the machine where the simulation was given one, which is left as the kernel said it otherwise (it is the host's, except for a 32-bit program of a 64-bit ARM host, which the kernel tells armv8l).  The release and the version are the host's until the kernel version is the simulation's.
func (s *supervisor) handleUname(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	hostPID, task, buf, machine := ctx.HostPID, ctx.Process, ctx.Args[0], ctx.Sim.UnameMachine
	ctx.Thread.OnExit = func(result int64) {
		if result != 0 { // the kernel did not write: a pointer that is not the guest's
			return
		}
		ns := task.UTS()
		fields := []struct {
			offset int
			value  string
		}{{utsNodename, ns.Hostname()}, {utsDomain, ns.Domainname()}}
		if machine != "" {
			fields = append(fields, struct {
				offset int
				value  string
			}{utsMachine, machine})
		}
		for _, f := range fields {
			if err := s.writeMem(hostPID, buf+uintptr(f.offset), utsField(f.value)); err != nil { // the kernel has just written the answer there, so that only a guest that unmaps it in the moment between (another thread of it) fails the write
				slog.Debug("uname: writing a field of the answer", "pid", hostPID, "err", err)
				return
			}
		}
	}
}

// utsField is a name as a field of uname's answer holds it: the bytes of the name, and NUL after them to the end of the field.
func utsField(name string) []byte {
	field := make([]byte, utsFieldLen)
	copy(field[:utsFieldLen-1], name)
	return field
}

// handleSethostname sets the host name of the caller's namespace.
func (s *supervisor) handleSethostname(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	s.setUTSName(ctx, regs, (*simulation.UTSNamespace).SetHostname)
}

// handleSetdomainname sets the NIS domain name of the caller's namespace.
func (s *supervisor) handleSetdomainname(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	s.setUTSName(ctx, regs, (*simulation.UTSNamespace).SetDomainname)
}

// setUTSName serves the two calls that take a name and its length, and answers as the kernel does, in its order: a caller that may not is refused, a length that is negative or over the longest name is invalid, and a name that cannot be read from the caller's memory is a fault.
func (s *supervisor) setUTSName(ctx *simulation.SyscallCtx, regs *ptraceRegs, set func(*simulation.UTSNamespace, string)) {
	length := int32(ctx.Args[1])
	var name []byte
	var errno syscall.Errno
	switch {
	case !ctx.Process.Creds().Snapshot().Capable(unix.CAP_SYS_ADMIN):
		errno = syscall.EPERM
	case length < 0 || length > simulation.UTSNameMax:
		errno = syscall.EINVAL
	default:
		name = make([]byte, length)
		if length > 0 && ctx.ReadMem(ctx.Args[0], name) != nil {
			errno = syscall.EFAULT
		}
	}
	if errno != 0 {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return
	}
	set(ctx.Process.UTS(), string(name))
	s.intercept(ctx.Thread, regs, 0)
}

// refuseNewUTS reports whether a call that asks for a UTS namespace is refused, and refuses it if so: the caller must have CAP_SYS_ADMIN.
func (s *supervisor) refuseNewUTS(ctx *simulation.SyscallCtx, regs *ptraceRegs) bool {
	if ctx.Process.Creds().Snapshot().Capable(unix.CAP_SYS_ADMIN) {
		return false
	}
	s.intercept(ctx.Thread, regs, negErrno(syscall.EPERM))
	return true
}
