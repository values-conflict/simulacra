//go:build linux

// Syscall injection: calls the supervisor runs in a task before a syscall of its own, by rewinding the task onto the syscall instruction once for each.  The first use is the setup of a new process image, in place of (and before) the image's first syscall, when the task is the only one using its address space and has installed no signal handlers, so that nothing of the guest's can observe or interrupt the sequence.  The others are made at the entry of a syscall of a running task, whose other threads can see what it does to the descriptor table while it does it, and nothing else.

package ptrace

import (
	"errors"
	"log/slog"
	"syscall"
	"unsafe"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// injectedCall is one syscall of an injection.
type injectedCall struct {
	// prepare returns the syscall to run, or ok=false to skip it.  regs are the displaced syscall's.
	prepare func(regs *ptraceRegs) (nr uintptr, args [6]uint64, ok bool)
	// finish receives the kernel's return value
	finish func(result int64)
}

// injection is the state of a sequence in progress, owned by the task's B_pid goroutine.
type injection struct {
	displaced ptraceRegs     // the guest syscall being stood in for
	pending   []injectedCall // the head is in flight
	want      uintptr        // the number of the call in flight
	hostPID   int
	thread    *simulation.TracedThread
	replay    bool // the syscall was dealt with before the calls were injected: it is not to be again when it runs
}

// fail makes the syscall the calls are made before fail with errno, instead of running: what it was going to do cannot be done.
func (in *injection) fail(s *supervisor, errno syscall.Errno) {
	s.intercept(in.thread, &in.displaced, negErrno(errno))
}

// loadCall points regs at the next call that wants to run, discarding those that do not, and reports whether there is one.
func (in *injection) loadCall(regs *ptraceRegs) bool {
	for ; len(in.pending) > 0; in.pending = in.pending[1:] {
		nr, args, ok := in.pending[0].prepare(&in.displaced)
		if !ok {
			continue
		}
		in.want = nr
		regs.setInjected(uint64(nr)) // nr names the call of the native ABI: the task's own gives it its number
		for i, v := range args {
			*argReg(regs, i) = v
		}
		return true
	}
	return false
}

// startSetup begins the setup of a new image at the entry stop of its first syscall, reporting whether it took the stop over.
func (s *supervisor) startSetup(hostPID int, proc *simulation.Process, thread *simulation.TracedThread, regs *ptraceRegs) bool {
	if _, due := s.needsSetup.LoadAndDelete(hostPID); !due {
		return false
	}
	in := &injection{displaced: *regs, hostPID: hostPID, thread: thread}
	if hostPID == s.initHostPID && s.wantSubreaper {
		s.wantSubreaper = false
		in.pending = append(in.pending, s.subreaperCall())
	}
	if hostPID == s.initHostPID && s.wantNoNewPrivs {
		s.wantNoNewPrivs = false
		in.pending = append(in.pending, s.noNewPrivsCall())
	}
	in.pending = append(in.pending, s.scratchCalls(hostPID, proc)...)
	if name, ok := s.comms.LoadAndDelete(hostPID); ok {
		in.pending = append(in.pending, s.commCall(hostPID, proc, name.(string)))
	}

	return s.runInjection(hostPID, thread, regs, in)
}

// startInjection starts the calls a handler queued for the syscall it has just dealt with, which are to run before it does, reporting whether there were any.  The registers are the syscall's as the handler left them; the task is resumed with the first call's.
func (s *supervisor) startInjection(hostPID int, thread *simulation.TracedThread, regs *ptraceRegs) bool {
	v, queued := s.queuedInjections.LoadAndDelete(hostPID)
	if !queued {
		return false
	}
	in := &injection{displaced: *regs, hostPID: hostPID, thread: thread, replay: true}
	in.pending = v.(func(in *injection) []injectedCall)(in)
	return s.runInjection(hostPID, thread, regs, in)
}

// queueInjection has the calls build makes run in the task before the syscall that is being dealt with.
func (s *supervisor) queueInjection(hostPID int, build func(in *injection) []injectedCall) {
	s.queuedInjections.Store(hostPID, build)
}

// runInjection sets the task up to run the first call of in, if it has one.
func (s *supervisor) runInjection(hostPID int, thread *simulation.TracedThread, regs *ptraceRegs, in *injection) bool {
	next := *regs
	if !in.loadCall(&next) {
		return false
	}
	s.blockSignals(hostPID, thread)
	if err := s.ptraceSetRegs(hostPID, &next); err != nil {
		slog.Error("PTRACE_SETREGS for injection", "pid", hostPID, "err", err)
		s.unblockSignals(hostPID, thread)
		return false
	}
	s.injections.Store(hostPID, in)
	thread.AwaitingPassthroughExit = true
	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
	return true
}

// blockSignals blocks every signal of the task, for as long as the supervisor has it run calls of its own by rewinding it onto its syscall instruction.  The kernel takes a signal as a task returns to user mode, which is after the registers are set and before the instruction that uses them, and a handler that ran there would make syscalls that the supervisor would take for those of its own call, and end with an rt_sigreturn that puts the registers back: the exit stop of that was once taken for the exit of an injected connect, and the call that ran next was whatever the stale registers named (found on the emulated arm64 machine, whose Go guests are sent preemption signals often).  A blocked signal is not lost, but waits in the kernel, to be taken when the task's own mask is put back, at the entry stop of the syscall that is run again (endWindow).
func (s *supervisor) blockSignals(hostPID int, thread *simulation.TracedThread) {
	if thread.SigmaskSaved {
		return // already: a replay that follows calls, or another rewind in the same window
	}
	var own, all uint64 = 0, ^uint64(0)
	if err := s.sigmask(unix.PTRACE_GETSIGMASK, hostPID, &own); err != nil {
		return // gone, or a kernel without the request (3.11): the window is open, as it was
	}
	if err := s.sigmask(unix.PTRACE_SETSIGMASK, hostPID, &all); err != nil {
		return // gone between the two requests
	}
	thread.SavedSigmask, thread.SigmaskSaved = own, true
}

// unblockSignals puts the mask the task had back.
func (s *supervisor) unblockSignals(hostPID int, thread *simulation.TracedThread) {
	if !thread.SigmaskSaved {
		return
	}
	thread.SigmaskSaved = false
	mask := thread.SavedSigmask
	if err := s.sigmask(unix.PTRACE_SETSIGMASK, hostPID, &mask); err != nil && !errors.Is(err, syscall.ESRCH) { // ESRCH: gone
		slog.Error("cannot put a task's signal mask back", "pid", hostPID, "err", err)
	}
}

// endWindow is called at a stop of the task that is not in the middle of a sequence of injected calls: if the task was set to run a syscall of the supervisor's, it is that syscall's entry stop (or, if the sequence was given up, the next one), and the signals the task blocked itself are all that are blocked from here.
func (s *supervisor) endWindow(hostPID int, thread *simulation.TracedThread) {
	if _, injecting := s.injections.Load(hostPID); !injecting {
		s.unblockSignals(hostPID, thread)
	}
}

// sigmask runs PTRACE_GETSIGMASK or PTRACE_SETSIGMASK on a task's mask, which the kernel's sigset_t makes eight bytes.
func (s *supervisor) sigmask(op uintptr, hostPID int, mask *uint64) error {
	return s.sendPtraceReq(ptraceReq{
		op: op, pid: hostPID, addr: 8, dataPtr: unsafe.Pointer(mask),
		resultCh: make(chan error, 1),
	})
}

// resumeReplay lets the entry stop of a syscall that is run again go by to its exit stop without looking at it again: it is not the guest's, but the supervisor's, to run as it set it up.
func (s *supervisor) resumeReplay(hostPID int, thread *simulation.TracedThread) bool {
	if !thread.ReplayEntry {
		return false
	}
	thread.ReplayEntry = false
	thread.AwaitingPassthroughExit = true
	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
	return true
}

// injectionEntry resumes the entry stop of an injected call, whose registers are already in place.
func (s *supervisor) injectionEntry(hostPID int, thread *simulation.TracedThread) bool {
	if _, ok := s.injections.Load(hostPID); !ok {
		return false
	}
	thread.AwaitingPassthroughExit = true
	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
	return true
}

// injectionExit collects an injected call's result, then rewinds the task onto its syscall instruction: to run the next call, or finally the guest's own.
func (s *supervisor) injectionExit(hostPID int) bool {
	v, ok := s.injections.Load(hostPID)
	if !ok {
		return false
	}
	in := v.(*injection)
	if regs, info, err := s.ptraceEntry(hostPID); err == nil {
		entryABI(regs, info.arch)
		if call, _ := regs.call(); info.op != unix.PTRACE_SYSCALL_INFO_EXIT || call != in.want {
			// the result below is meant to be this call's: a stop that is not its exit has the wrong one, and the rewind that follows would send the task to the wrong instruction
			slog.Error("the stop taken for an injected call's exit is not it", "pid", hostPID, "op", info.op, "want", in.want, "orig_rax", int64(regs.nr()), "rax", int64(regs.result()), "rip", regs.pc())
		}
		in.pending[0].finish(int64(regs.result()))
		in.pending = in.pending[1:]

		next := in.displaced
		if !in.loadCall(&next) {
			next = in.displaced
			next.rearm()
			s.injections.Delete(hostPID)
			in.thread.ReplayEntry = in.replay
			if in.replay {
				if saved, ok := next.numberForReplay(); ok { // the guest's own number is put back when the call is done
					in.thread.SavedNumberReg, in.thread.HasSavedNumberReg = saved, true
				}
			}
		}
		next.setPC(next.pc() - next.syscallLen())
		if err := s.ptraceSetRegs(hostPID, &next); err != nil {
			slog.Error("PTRACE_SETREGS after injection", "pid", hostPID, "err", err)
		}
	} else {
		s.injections.Delete(hostPID)
	}
	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
	return true
}

// stackString puts str, NUL-terminated, in the unused stack of a new image's only task, returning its address and the function that restores what was there.
func (s *supervisor) stackString(hostPID int, regs *ptraceRegs, str string) (addr uintptr, restore func() error, err error) {
	addr = uintptr(regs.sp()) - 512
	saved := make([]byte, len(str)+1)
	if err := s.readMem(hostPID, addr, saved); err != nil {
		return 0, nil, err
	}
	if err := s.writeMem(hostPID, addr, append([]byte(str), 0)); err != nil {
		return 0, nil, err
	}
	return addr, func() error { return s.writeMem(hostPID, addr, saved) }, nil
}

// commLen is the longest task name the kernel keeps (TASK_COMM_LEN, less its NUL).
const commLen = 15

// commCall gives a new image the task name its guest path implies, where the kernel took one from the path the supervisor substituted.
func (s *supervisor) commCall(hostPID int, proc *simulation.Process, name string) injectedCall {
	restore := func() error { return nil }
	failed := func(err error) {
		slog.Debug("cannot set the task name", "pid", proc.VirtualPID(), "name", name, "err", err)
	}
	return injectedCall{
		prepare: func(regs *ptraceRegs) (uintptr, [6]uint64, bool) {
			addr, undo, err := s.stackString(hostPID, regs, name[:min(len(name), commLen)])
			if err != nil {
				failed(err)
				return 0, [6]uint64{}, false
			}
			restore = undo
			// ISOLATION: native prctl in the guest process.
			// Checked against: the isolation invariant -- it changes only the calling task's own name.
			// Safe because: the effect is confined to the supervised task.
			return unix.SYS_PRCTL, [6]uint64{unix.PR_SET_NAME, uint64(addr)}, true
		},
		finish: func(result int64) {
			if err := restore(); err != nil {
				failed(err)
			}
			if result != 0 {
				failed(syscall.Errno(-result))
			}
		},
	}
}

// noNewPrivsCall sets the kernel's own flag that an exec gives the initial process no more than it has, for the flag of the command line: the process and whatever it makes have it, which the kernel then enforces for the host's own set-ID files and the filters of seccomp that the guest installs, as well as the simulation does for the virtual ones.
func (s *supervisor) noNewPrivsCall() injectedCall {
	return injectedCall{
		prepare: func(*ptraceRegs) (uintptr, [6]uint64, bool) {
			// ISOLATION: native prctl in the initial guest process.
			// Checked against: the isolation invariant -- it only takes privileges from the initial process and its descendants, and gives none.
			// Safe because: the kernel's flag cannot be unset, and it is the guest's own, as the flag of the command line says.
			return unix.SYS_PRCTL, [6]uint64{unix.PR_SET_NO_NEW_PRIVS, 1}, true
		},
		finish: func(result int64) {
			if result != 0 {
				slog.Warn("cannot set the kernel's flag that an exec gives the initial process no more than it has; the simulation's own is set", "errno", syscall.Errno(-result))
			}
		},
	}
}

// subreaperCall makes the initial process the kernel's child subreaper, so that it is handed the guest's orphans as a real init would be.
func (s *supervisor) subreaperCall() injectedCall {
	return injectedCall{
		prepare: func(*ptraceRegs) (uintptr, [6]uint64, bool) {
			// ISOLATION: native prctl in the initial guest process.
			// Checked against: the isolation invariant -- it changes only which supervised process adopts supervised orphans.
			// Safe because: the effect is confined to the initial process's own descendants.
			return unix.SYS_PRCTL, [6]uint64{unix.PR_SET_CHILD_SUBREAPER, 1}, true
		},
		finish: func(result int64) {
			if result != 0 {
				slog.Warn("cannot make the initial process a child subreaper; orphans will not reach it", "errno", syscall.Errno(-result))
				return
			}
			s.sim.SetInitAdoptsOrphans()
		},
	}
}
