//go:build linux

// Process lifecycle: new processes and threads, exec by a non-leader thread, exit, and the initial process's role as the guest's init.

package ptrace

import (
	"bytes"
	"context"
	"encoding/binary"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// cloneArgs returns the clone(2) arguments of the fork-family syscall the registers describe; fork and vfork take none.
func cloneArgs(regs *syscall.PtraceRegs) (flags uint64, parentTID, childTID uintptr) {
	if regs.Orig_rax != unix.SYS_CLONE {
		return 0, 0, 0
	}
	return regs.Rdi, uintptr(regs.Rdx), uintptr(regs.R10)
}

func tidBytes(tid simulation.VirtualPID) []byte {
	return binary.LittleEndian.AppendUint32(nil, uint32(tid))
}

// handleForkClone registers a new task at the forking task's PTRACE_EVENT_{FORK,VFORK,CLONE} stop, while the new task has yet to run.
func (s *supervisor) handleForkClone(ctx context.Context, parentHostPID int, proc *simulation.Process) {
	childHostPIDRaw, err := s.ptraceGetEventMsg(parentHostPID)
	if err != nil {
		slog.Error("PTRACE_GETEVENTMSG", "pid", parentHostPID, "err", err)
		s.ptraceSyscall(parentHostPID, 0) //nolint:errcheck
		return
	}
	childHostPID := int(childHostPIDRaw)

	// the event type does not carry the flags (a raw clone with SIGCHLD as its exit signal reports PTRACE_EVENT_FORK), so read them from the parent's registers
	var flags uint64
	var parentTID, childTID uintptr
	if regs, err := s.ptraceGetRegs(parentHostPID); err == nil {
		flags, parentTID, childTID = cloneArgs(regs)
	} else {
		slog.Error("PTRACE_GETREGS at fork", "pid", parentHostPID, "err", err)
	}

	ns := s.sim.RootPIDNS
	vid, err := ns.Assign(childHostPID)
	if err != nil {
		slog.Error("PID exhausted at fork", "err", err)
		s.ptraceSyscall(parentHostPID, 0) //nolint:errcheck
		return
	}

	// threads share the process's virtual PID but have their own virtual TID, and do not count as processes
	isThread := flags&unix.CLONE_THREAD != 0
	var child *simulation.Process
	if isThread {
		child = simulation.NewThreadEntry(childHostPID, proc, vid, flags)
		s.threads.Store(childHostPID, child)
	} else {
		child = simulation.NewChildProcess(childHostPID, proc, vid, flags)
		s.sim.AddProcess(childHostPID, child)
	}

	// the kernel stored host TIDs where the guest asked for the new task's: the parent's copy is already written, the child's is written before its first stop
	if flags&unix.CLONE_PARENT_SETTID != 0 {
		if err := s.writeMem(parentHostPID, parentTID, tidBytes(vid)); err != nil {
			slog.Debug("CLONE_PARENT_SETTID rewrite", "pid", parentHostPID, "err", err)
		}
	}
	if flags&unix.CLONE_CHILD_SETTID != 0 {
		child.Thread().ChildTID = childTID
	}

	s.pendingForkVirtualPID.Store(parentHostPID, vid)

	childEventCh := make(chan ptraceEvent, 1024)
	childDoneC := make(chan struct{})
	s.dispatchCh.Store(childHostPID, childEventCh)
	s.doneCh.Store(childHostPID, childDoneC)

	go s.runBPid(ctx, childHostPID, child)
	waits.claim(childHostPID, s) // after its channels exist: events may already be waiting

	// a process forked while the initial process was exiting must not outlive it
	if !isThread && s.initExited.Load() {
		s.killGuest(childHostPID)
	}

	// resume parent with PTRACE_SYSCALL to get the fork syscall-exit stop where we rewrite RAX to the virtual child ID
	s.ptraceSyscall(parentHostPID, 0) //nolint:errcheck
}

// adoptExecThread handles execve by a non-leader thread: the kernel destroys the other threads and gives the caller the leader's thread ID, so the caller's identity and its pending execve exit stop move to the leader's tracer state.
func (s *supervisor) adoptExecThread(leaderHostPID, formerHostTID int, leader *simulation.TracedThread) {
	if former, ok := s.threads.LoadAndDelete(formerHostTID); ok {
		s.sim.RemoveThread(former.(*simulation.Process))
	}
	if ch, ok := s.dispatchCh.Load(formerHostTID); ok {
		select {
		case ch.(chan ptraceEvent) <- ptraceEvent{}: // the zero event retires the goroutine: that thread ID is gone
		default:
		}
	}
	slog.Debug("execve by a non-leader thread", "pid", leaderHostPID, "formerTID", formerHostTID)
	waits.disown(formerHostTID)
	leader.AwaitingPassthroughExit = true
}

// handleExit retires an exited or killed task.  When the initial process goes, so does everything else, as when a real init dies; its status is the simulation's.
func (s *supervisor) handleExit(hostPID int, proc *simulation.Process, thread *simulation.TracedThread, exitCode int, sig syscall.Signal, rusage syscall.Rusage) {
	thread.SetExitRequested()
	if t, ok := s.threads.LoadAndDelete(hostPID); ok {
		s.sim.RemoveThread(t.(*simulation.Process))
		return
	}
	if proc.IsInit() {
		s.setStatus(exitCode, sig)
		s.initExited.Store(true)
		for _, p := range s.sim.Leaders() {
			if p != proc {
				s.killGuest(p.HostTGID())
			}
		}
	}
	s.sim.RemoveProcess(hostPID, proc, rusage)
	if s.initExited.Load() && s.sim.ProcessCount() == 0 {
		s.doneOnce.Do(func() { close(s.done) })
	}
}

// killGuest destroys a guest process.
func (s *supervisor) killGuest(hostPID int) {
	// ISOLATION: native SIGKILL from the supervisor.
	// Checked against: the isolation invariant -- only supervised processes are signalled.
	// Safe because: hostPID comes from the simulation's own process table.
	if err := syscall.Kill(hostPID, syscall.SIGKILL); err != nil && err != syscall.ESRCH {
		slog.Error("kill guest process", "pid", hostPID, "err", err)
	}
}

// injectSubreaper runs prctl(PR_SET_CHILD_SUBREAPER) in the initial process, in place of its first syscall, so that the kernel hands it the guest's orphans as it would a real init.  finishInjection then re-runs the displaced syscall.
func (s *supervisor) injectSubreaper(hostPID int, thread *simulation.TracedThread, regs *syscall.PtraceRegs) {
	saved := *regs
	regs.Orig_rax, regs.Rax = unix.SYS_PRCTL, unix.SYS_PRCTL
	regs.Rdi, regs.Rsi, regs.Rdx, regs.R10, regs.R8 = unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0
	// ISOLATION: native prctl in the initial guest process.
	// Checked against: the isolation invariant -- it changes only which supervised process adopts supervised orphans.
	// Safe because: the effect is confined to the initial process's own descendants.
	if err := s.ptraceSetRegs(hostPID, regs); err != nil {
		slog.Error("PTRACE_SETREGS for subreaper injection", "pid", hostPID, "err", err)
		s.wantSubreaper = false
	} else {
		s.displaced = &saved
	}
	thread.AwaitingPassthroughExit = true
	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
}

// finishInjection completes injectSubreaper at its exit stop: the guest's registers go back, rewound onto the syscall instruction.
func (s *supervisor) finishInjection(hostPID int) {
	if regs, err := s.ptraceGetRegs(hostPID); err == nil {
		if regs.Rax == 0 {
			s.sim.SetInitAdoptsOrphans()
		} else {
			slog.Warn("cannot make the initial process a child subreaper; orphans will not reach it", "errno", syscall.Errno(-int64(regs.Rax)))
		}
		restored := *s.displaced
		restored.Rax = restored.Orig_rax
		restored.Rip -= 2 // the length of the syscall instruction
		if err := s.ptraceSetRegs(hostPID, &restored); err != nil {
			slog.Error("PTRACE_SETREGS after subreaper injection", "pid", hostPID, "err", err)
		}
	}
	s.displaced = nil
	s.wantSubreaper = false
	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
}

// umaskMu serializes the changes startWithUmask makes to the process's umask, which other simulations in the same process may be making too.
var umaskMu sync.Mutex

// startWithUmask starts the guest with the umask simulacra itself was started with.  The supervisor's own umask is 0, so that a file it creates for the guest gets exactly the mode asked for, and a guest forked from it would inherit that and create files that anyone may write.  The umask belongs to the whole process, so it is the guest's only while the fork lasts, and the supervisor takes its 0 back afterwards.  A file the supervisor creates in another goroutine in that moment gets the guest's mask; none does today.  Phase 4's virtual umask, with every file creation made by the supervisor, makes this unnecessary.
func startWithUmask(cmd *exec.Cmd, mask int) error {
	umaskMu.Lock()
	defer umaskMu.Unlock()
	// ISOLATION: native umask of the supervisor process.
	// Checked against: the isolation invariant -- a umask is per-process and reaches nothing outside the process.
	// Safe because: it is put back to 0 before the lock is released, and the value set is the one simulacra itself was started with.
	unix.Umask(mask)
	defer unix.Umask(0)
	return cmd.Start()
}

// killRemainingGuests destroys every guest still alive when the supervisor stops, which is what PTRACE_O_EXITKILL is for, and lets go of them.  The first only fires when the tracer's OS thread exits, and Go does not always let it: a locked goroutine that ends on the process's main thread leaves that thread parked, still the tracer.  The second matters then: a task that dies while it is traced with PTRACE_O_TRACEEXIT stops at its exit event and stays there until its tracer continues or detaches it, which only the tracer's own thread can do, so without the detach the killed guest is wedged for good.  This runs on the tracer's thread.  A guest already gone is no error.
func (s *supervisor) killRemainingGuests() {
	var tasks []int
	for _, p := range s.sim.Leaders() {
		s.killGuest(p.HostTGID())
		tasks = append(tasks, p.HostTGID())
	}
	s.threads.Range(func(tid, _ any) bool {
		tasks = append(tasks, tid.(int))
		return true
	})
	detachKilled(tasks)
}

// detachKilled detaches tasks that were sent SIGKILL, retrying for a task that is not in a ptrace-stop yet (PTRACE_DETACH answers ESRCH until it is) until it has detached or is gone, but not for long.
func detachKilled(tasks []int) {
	deadline := time.Now().Add(2 * time.Second)
	for len(tasks) > 0 {
		rest := tasks[:0]
		for _, tid := range tasks {
			// ISOLATION: native PTRACE_DETACH of a supervised task, by the supervisor that traces it.
			// Checked against: the isolation invariant -- only tasks of the simulation are touched.
			// Safe because: the IDs come from the simulation's own tables, the task has been sent SIGKILL, and the call fails for a task this thread does not trace.
			if err := unix.PtraceDetach(tid); err != nil && !taskGone(tid) {
				rest = append(rest, tid)
			}
		}
		if tasks = rest; len(tasks) == 0 || time.Now().After(deadline) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// taskGone reports whether no live task has the ID: it is a zombie, or not there at all.
func taskGone(tid int) bool {
	// ISOLATION: read of the host's /proc for one task.
	// Checked against: the supervisor file access rule -- the path is built from the supervisor's own task table, not from guest input.
	// Safe because: nothing is modified, and nothing read reaches the guest.
	data, err := os.ReadFile("/proc/" + strconv.Itoa(tid) + "/stat")
	if err != nil {
		return true
	}
	// "pid (comm) state ...": comm may itself contain spaces and parentheses
	fields := strings.Fields(string(data[bytes.LastIndexByte(data, ')')+1:]))
	return len(fields) == 0 || fields[0] == "Z" || fields[0] == "X"
}
