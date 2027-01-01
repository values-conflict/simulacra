//go:build linux

// capget(2), capset(2) and the bounding set of prctl(2): what a guest reads and changes of its capabilities is the simulation's (pkg/simulation, capabilities.go), and the kernel is not asked, whose answer would be about the supervisor's own.

package ptrace

import (
	"encoding/binary"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// The versions of the capability header, which say how many 32-bit words a set has in the data that follows: the first has one, and the others two (the second is obsolete, and the kernel answers it as the third).
const (
	capVersion1 = 0x19980330
	capVersion2 = 0x20071026
	capVersion3 = 0x20080522

	capPIDOffset = 4  // the task's ID, after the version, in the header of 8 bytes
	capWordLen   = 12 // the effective, permitted and inheritable sets, one 32-bit word of each
)

// capVersion reads the version of the header that a call of the two was given, as the kernel does, and before it reads anything else of it: a version that cannot be read is a fault, and one that is none of the three is told the one that the kernel prefers, written into the header, and is invalid.  words is how many 32-bit words of each set the data has.
func (s *supervisor) capVersion(ctx *simulation.SyscallCtx) (words int, errno syscall.Errno) {
	var version [4]byte
	if ctx.ReadMem(ctx.Args[0], version[:]) != nil {
		return 0, syscall.EFAULT
	}
	switch binary.LittleEndian.Uint32(version[:]) {
	case capVersion1:
		return 1, 0
	case capVersion2, capVersion3:
		return 2, 0
	}
	ctx.Thread.StageWrite(ctx.Args[0], binary.LittleEndian.AppendUint32(nil, capVersion3))
	return 0, syscall.EINVAL
}

// capPID reads the ID of the task that the header names, which the kernel reads when the version is one and there is something to do.
func (s *supervisor) capPID(ctx *simulation.SyscallCtx) (pid int32, errno syscall.Errno) {
	var field [4]byte
	if ctx.ReadMem(ctx.Args[0]+capPIDOffset, field[:]) != nil {
		return 0, syscall.EFAULT
	}
	return int32(binary.LittleEndian.Uint32(field[:])), 0
}

// handleCapget answers capget(2) from the capabilities of the task that the header names, which is the caller if it names none.  A call that has no data to write, and a version that is wrong, is only asking which version is the kernel's, and is answered without the error.
func (s *supervisor) handleCapget(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	words, errno := s.capVersion(ctx)
	switch {
	case errno == syscall.EINVAL && ctx.Args[1] == 0: // the version was written, which is all that was asked
		s.intercept(ctx.Thread, regs, 0)
		return
	case errno != 0:
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return
	case ctx.Args[1] == 0: // a version that is one, and nothing to write: the kernel reads no more of the header
		s.intercept(ctx.Thread, regs, 0)
		return
	}
	pid, errno := s.capPID(ctx)
	switch {
	case errno != 0:
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return
	case pid < 0:
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
		return
	}
	target := ctx.Process
	if pid != 0 && simulation.VirtualPID(pid) != ctx.Process.VirtualTID() {
		t, ok := ctx.Sim.RootPIDNS.Lookup(simulation.VirtualPID(pid))
		if !ok {
			if ctx.Sim.RootPIDNS.Identity() {
				return // a host process outside the simulation, named by its real ID: the kernel decides
			}
			s.intercept(ctx.Thread, regs, negErrno(syscall.ESRCH))
			return
		}
		target = t
	}
	caps := target.Creds().Capabilities()
	data := make([]byte, 0, words*capWordLen)
	for i := range words {
		shift := 32 * uint(i)
		data = binary.LittleEndian.AppendUint32(data, uint32(caps.Effective>>shift))
		data = binary.LittleEndian.AppendUint32(data, uint32(caps.Permitted>>shift))
		data = binary.LittleEndian.AppendUint32(data, uint32(caps.Inheritable>>shift))
	}
	s.intercept(ctx.Thread, regs, 0)
	ctx.Thread.StageWrite(ctx.Args[1], data)
}

// handleCapset answers capset(2) for the caller, which is the only task that it may change, and for the whole process that the caller is in, as a library of the C programs makes a change of capabilities in each of a process's threads.
func (s *supervisor) handleCapset(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	words, errno := s.capVersion(ctx)
	if errno == 0 {
		var pid int32
		switch pid, errno = s.capPID(ctx); {
		case errno != 0:
		case pid != 0 && simulation.VirtualPID(pid) != ctx.Process.VirtualTID():
			errno = syscall.EPERM
		default:
			errno = s.capsetFrom(ctx, words)
		}
	}
	if errno != 0 {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return
	}
	s.intercept(ctx.Thread, regs, 0)
}

// capsetFrom reads the three sets that capset was given, in as many words as its header said, and sets them if the process may.  What is beyond the last capability is not kept, and a set that is of one word has none of the high ones.
func (s *supervisor) capsetFrom(ctx *simulation.SyscallCtx, words int) syscall.Errno {
	data := make([]byte, words*capWordLen)
	if ctx.ReadMem(ctx.Args[1], data) != nil {
		return syscall.EFAULT
	}
	var sets [3]simulation.CapSet
	for i := range words {
		for j := range sets {
			word := binary.LittleEndian.Uint32(data[i*capWordLen+4*j:])
			sets[j] |= simulation.CapSet(word) << (32 * uint(i))
		}
	}
	return ctx.Process.Creds().Capset(sets[0]&simulation.AllCaps, sets[1]&simulation.AllCaps, sets[2]&simulation.AllCaps)
}

// handleCapbset answers prctl(PR_CAPBSET_READ) and prctl(PR_CAPBSET_DROP) from the bounding set of the caller's process.
func (s *supervisor) handleCapbset(ctx *simulation.SyscallCtx, regs *ptraceRegs, option int) {
	capability := int(ctx.Args[1])
	if ctx.Args[1] > uintptr(simulation.CapLast) {
		capability = -1 // beyond the last capability, whatever the width of the register
	}
	creds := ctx.Process.Creds()
	switch option {
	case unix.PR_CAPBSET_READ:
		in, valid := creds.CapbsetRead(capability)
		switch {
		case !valid:
			s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
		case in:
			s.intercept(ctx.Thread, regs, 1)
		default:
			s.intercept(ctx.Thread, regs, 0)
		}
	case unix.PR_CAPBSET_DROP:
		if errno := creds.CapbsetDrop(capability); errno != 0 {
			s.intercept(ctx.Thread, regs, negErrno(errno))
			return
		}
		s.intercept(ctx.Thread, regs, 0)
	}
}

// handleCapPrctl answers the prctl calls that read and change what the kernel does with the capability sets: whether they are kept over a change of the user IDs, the securebits that lock that and more, the ambient set, and the flag that an exec is to give no more than there is.  The last is also the kernel's, which a guest that installs a filter of seccomp has to have set for itself, so that the set is let through, and is recorded where it is taken.
func (s *supervisor) handleCapPrctl(ctx *simulation.SyscallCtx, regs *ptraceRegs, option int) {
	creds := ctx.Process.Creds()
	answer := func(value int64, errno syscall.Errno) {
		if errno != 0 {
			s.intercept(ctx.Thread, regs, negErrno(errno))
			return
		}
		s.intercept(ctx.Thread, regs, uint64(value))
	}
	switch option {
	case unix.PR_GET_KEEPCAPS:
		answer(int64(creds.KeepCaps()), 0)
	case unix.PR_SET_KEEPCAPS:
		answer(0, creds.SetKeepCaps(uint64(ctx.Args[1])))
	case unix.PR_GET_SECUREBITS:
		answer(int64(creds.Securebits()), 0)
	case unix.PR_SET_SECUREBITS:
		answer(0, creds.SetSecurebits(uint64(ctx.Args[1])))
	case unix.PR_CAP_AMBIENT:
		value, errno := creds.Ambient(uint64(ctx.Args[1]), uint64(ctx.Args[2]), uint64(ctx.Args[3])|uint64(ctx.Args[4]))
		answer(value, errno)
	case unix.PR_GET_NO_NEW_PRIVS:
		switch {
		case ctx.Args[1]|ctx.Args[2]|ctx.Args[3]|ctx.Args[4] != 0:
			answer(0, syscall.EINVAL)
		case creds.NoNewPrivs():
			answer(1, 0)
		default:
			answer(0, 0)
		}
	case unix.PR_SET_NO_NEW_PRIVS:
		if ctx.Args[1] != 1 || ctx.Args[2]|ctx.Args[3]|ctx.Args[4] != 0 {
			answer(0, syscall.EINVAL)
			return
		}
		ctx.Thread.OnExit = func(result int64) { // the kernel's own flag is set by the kernel, and the simulation's where that was done
			if result == 0 {
				creds.SetNoNewPrivs()
			}
		}
	}
}
