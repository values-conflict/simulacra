//go:build linux

// Running a program of an in-memory tree from memory.  The guest's kernel has no path to a file of a tree, so the supervisor gives the guest a description of a sealed file of memory that holds the program (backing_linux.go) and has the kernel run that: the guest's execve becomes execveat(fd, "", argv, envp, AT_EMPTY_PATH).  The descriptor is close-on-exec, so the exec that succeeds closes it; one that fails leaves it in the guest's table, and the supervisor closes it before the guest sees the failure.

package ptrace

import (
	"fmt"
	"log/slog"
	"os"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// runFromMemory has the kernel run plan.run, a description of a file of memory, in place of the program the guest's execve or execveat named.  The call is rewritten as execveat of a descriptor with an empty path, whose number is not known until the description has been given to the guest by the calls queued to run before it.  When the guest cannot be given the description, the call fails with EIO.
func (s *supervisor) runFromMemory(ctx *simulation.SyscallCtx, regs *ptraceRegs, pathArg int, plan *execPlan) {
	view, empty, ok := s.scratch(ctx, regs, scratchPath, 1)
	if !ok {
		return // the call has been failed
	}
	view[0] = 0
	if ctx.Nr == unix.SYS_EXECVE { // execve(path, argv, envp) is execveat(fd, path, argv, envp, flags)
		argv, envp := *regs.arg(pathArg + 1), *regs.arg(pathArg + 2)
		setNumber(ctx.Thread, regs, unix.SYS_EXECVEAT)
		setArg(ctx.Thread, regs, 2, argv)
		setArg(ctx.Thread, regs, 3, envp)
	}
	setArg(ctx.Thread, regs, 0, 0) // the descriptor: its number is put here when the guest has it
	setArg(ctx.Thread, regs, 1, uint64(empty))
	setArg(ctx.Thread, regs, 4, unix.AT_EMPTY_PATH)

	file := plan.run
	plan.run = nil // the calls that give it to the guest close it
	fd := file.Fd()
	var st unix.Stat_t
	if err := unix.Fstat(int(fd), &st); err != nil { // coverage exception: a description the supervisor holds can be asked about
		slog.Debug("cannot tell which file a program is", "err", err) // st is zero, which no descriptor matches, so that a failed exec leaves its descriptor open
	}
	thread, tgid, l := ctx.Thread, ctx.Process.HostTGID(), msgLayoutOf(abi(ctx.Thread.ABI))
	s.queueInjection(ctx.HostPID, func(in *injection) []injectedCall {
		deliver := func(received uint32) {
			*argReg(&in.displaced, 0) = uint64(received)
			thread.ProgramFD = &simulation.ProgramDescriptor{FD: int32(received), Dev: uint64(st.Dev), Ino: uint64(st.Ino)}
		}
		return s.handOverCalls(in, fd, unix.O_RDONLY|unix.O_CLOEXEC, tgid, l, deliver, func() {
			file.Close() //nolint:errcheck // only read
		})
	})
}

// closeProgramFD closes in the guest the descriptor it was given to run a program from, if the exec it was for has failed, and reports whether it has begun to: the task is then resumed, and it is not until the call has been answered again, as it was, that the guest goes on.  The exec that succeeds has no stop of this kind to come to (the descriptor closed with the old image, and the record of it was dropped with it).
func (s *supervisor) closeProgramFD(hostPID int, thread *simulation.TracedThread, regs *ptraceRegs) bool {
	pd := thread.ProgramFD
	thread.ProgramFD = nil
	if pd == nil || int64(regs.result()) >= 0 {
		return false
	}
	// the call is answered again, with what it said, once the descriptor is closed: it is run in the guest as a harmless call whose result is replaced
	displaced := *regs
	s.intercept(thread, &displaced, regs.result())
	in := &injection{displaced: displaced, hostPID: hostPID, thread: thread, replay: true}
	in.pending = []injectedCall{{
		prepare: func(*ptraceRegs) (uintptr, [6]uint64, bool) {
			if !holdsDescriptor(hostPID, pd) {
				return 0, [6]uint64{}, false // the guest has closed it, and the number may be another file's
			}
			// ISOLATION: native close in the guest process.
			// Checked against: the isolation invariant -- it closes one descriptor of the guest's own, which the supervisor gave it for the execve that failed and has just found to be still the same file.
			// Safe because: the number is the one the supervisor was told when it gave it, and the guest has no use for it: nothing of the guest's has been told of it.
			return unix.SYS_CLOSE, [6]uint64{uint64(pd.FD)}, true
		},
		finish: func(int64) {},
	}}
	next := displaced
	if !in.loadCall(&next) {
		thread.HasPendingRaxRewrite = false // the descriptor is not there to close: the call is as it was
		return false
	}
	next.setPC(next.pc() - next.syscallLen())
	s.blockSignals(hostPID, thread)
	if err := s.ptraceSetRegs(hostPID, &next); err != nil { // coverage exception: the task was killed while stopped
		slog.Debug("PTRACE_SETREGS to close a program's descriptor", "pid", hostPID, "err", err)
		s.unblockSignals(hostPID, thread)
		thread.HasPendingRaxRewrite = false
		return false
	}
	s.injections.Store(hostPID, in)
	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
	return true
}

// holdsDescriptor reports whether the task's descriptor pd.FD is still the file it was given as.
func holdsDescriptor(hostPID int, pd *simulation.ProgramDescriptor) bool {
	// ISOLATION: stat of a descriptor of a supervised task through the host's /proc.
	// Checked against: the supervisor file access rule -- the path is built from a supervised task ID and the number of a descriptor the supervisor gave that task.
	// Safe because: nothing is read or changed, and the answer only decides whether the supervisor closes that descriptor.
	info, err := os.Stat(fmt.Sprintf("/proc/%d/fd/%d", hostPID, pd.FD))
	if err != nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && uint64(st.Dev) == pd.Dev && uint64(st.Ino) == pd.Ino
}
