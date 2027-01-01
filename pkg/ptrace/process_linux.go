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
func cloneArgs(regs *ptraceRegs) (flags uint64, parentTID, childTID uintptr) {
	if call, _ := regs.call(); call != unix.SYS_CLONE {
		return 0, 0, 0
	}
	return *regs.arg(0), uintptr(*regs.arg(2)), uintptr(*regs.arg(regs.cloneChildTIDArg()))
}

// tracedByUs reports whether the kernel says that a thread of this process traces the task hostTID, as every child of a traced task is from the moment it is made (TracerPid is the tracer's thread, which is a thread of this process if /proc/self/task has it).  It is true where that cannot be told (the task is gone, or /proc cannot be read), so that only a task known to be another's is refused.
func tracedByUs(hostTID int) bool {
	// ISOLATION: read of the host's /proc for one task.
	// Checked against: the supervisor file access rule -- the path is built from a task ID that a ptrace event gave.
	// Safe because: nothing is modified, and what is read, who traces the task, decides only whether the event is taken for a new task of the simulation.
	data, err := os.ReadFile("/proc/" + strconv.Itoa(hostTID) + "/status")
	if err != nil {
		return true
	}
	return tracerIsOurs(string(data))
}

// tracerIsOurs reports whether the status of a task, as /proc gives it, names a thread of this process as the task's tracer.  It is true where the status does not say who the tracer is, as it is for a task that cannot be told about, and false for one that has no tracer.
func tracerIsOurs(status string) bool {
	for line := range strings.Lines(status) {
		if rest, ok := strings.CutPrefix(line, "TracerPid:"); ok {
			tracer := strings.TrimSpace(rest)
			if _, err := strconv.Atoi(tracer); err != nil {
				return true
			}
			if tracer == "0" {
				return false
			}
			_, err := os.Stat("/proc/self/task/" + tracer)
			return err == nil
		}
	}
	return true
}

// isForkEvent reports whether event (the ptrace event of a stop, which is the high bits of its siginfo's code) is one that makes a task, whose message is that task's ID.
func isForkEvent(event int) bool {
	return event == unix.PTRACE_EVENT_FORK || event == unix.PTRACE_EVENT_VFORK || event == unix.PTRACE_EVENT_CLONE
}

func tidBytes(tid simulation.VirtualPID) []byte {
	return binary.LittleEndian.AppendUint32(nil, uint32(tid))
}

// handleForkClone registers a new task at the forking task's PTRACE_EVENT_{FORK,VFORK,CLONE} stop, while the new task has yet to run.
func (s *supervisor) handleForkClone(ctx context.Context, parentHostPID int, proc *simulation.Process, parent *simulation.TracedThread) {
	childHostPIDRaw, err := s.ptraceGetEventMsg(parentHostPID)
	if err != nil {
		slog.Error("PTRACE_GETEVENTMSG", "pid", parentHostPID, "err", err)
		s.adoptOrphans(parentHostPID)     // the thread was woken by a kill of its group, and the new thread is the group's too
		s.ptraceSyscall(parentHostPID, 0) //nolint:errcheck
		return
	}
	// the message is a child's only if the task is still at the event that made it, which is asked after the message was read, since a task does not go back to an event: one that is woken by a kill goes on to its exit event, whose message is its exit status (9, for a kill), and that is an ID that may be any task's, or none at all
	if info, err := s.ptraceGetSiginfo(parentHostPID); err != nil || !isForkEvent(int(info.Code)>>8) {
		slog.Debug("the stop of a fork event is no longer the task's", "pid", parentHostPID, "err", err)
		s.adoptOrphans(parentHostPID)
		s.ptraceSyscall(parentHostPID, 0) //nolint:errcheck
		return
	}
	childHostPID := int(childHostPIDRaw)
	if childHostPID <= 0 {
		// a task that no process is to be made for: it has no ID to be traced or waited for by, and the goroutine that would be made for it would never end, which would keep the simulation from ever being done
		slog.Error("fork event with no child", "pid", parentHostPID, "child", childHostPID)
		s.adoptOrphans(parentHostPID)     // the message is the exit status of a thread that was woken by a kill of its group, at its exit
		s.ptraceSyscall(parentHostPID, 0) //nolint:errcheck
		return
	}
	if _, doomed := s.orphans.Load(childHostPID); doomed {
		// a thread of a group that is being killed, which another event's failure took: it is on its way out, and there is nothing to make of it
		s.ptraceSyscall(parentHostPID, 0) //nolint:errcheck
		return
	}
	if !tracedByUs(childHostPID) {
		// the message of an event is the kernel's to keep for the task, and a task that is killed while it waits to be looked at (a thread that execs kills the others) reports another event, whose message this is: a task that is no child, which no event would ever end
		slog.Error("fork event names a task that this supervisor does not trace", "pid", parentHostPID, "child", childHostPID)
		s.ptraceSyscall(parentHostPID, 0) //nolint:errcheck
		return
	}

	// the event type does not carry the flags (a raw clone with SIGCHLD as its exit signal reports PTRACE_EVENT_FORK), so read them from the parent's registers
	var flags uint64
	var parentTID, childTID uintptr
	if regs, err := s.ptraceGetRegs(parentHostPID); err == nil {
		regs.abi = abi(parent.ABI)
		flags, parentTID, childTID = cloneArgs(regs)
		if parent.CloneNewUTS {
			flags |= unix.CLONE_NEWUTS
		}
	} else {
		slog.Error("PTRACE_GETREGS at fork", "pid", parentHostPID, "err", err)
	}

	ns := s.sim.RootPIDNS
	vid, err := ns.Assign(childHostPID)
	if err != nil { // coverage exception: the IDs of a namespace run out only after 2^31 of them are given, which no test of a run that ends could make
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
	s.sim.RetainFDs(child, proc)
	s.inheritArena(parentHostPID, childHostPID) // before the child can run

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
		thread := former.(*simulation.Process)
		leader.Exec = thread.Thread().Exec // the image is the leader's from here on
		releaseScratch(thread.Thread())
		s.detachArena(formerHostTID)
		s.sim.ReleaseFDs(thread)
		s.sim.RemoveThread(thread)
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

// handleExit retires an exited or killed task.  When the initial process goes, so does everything else, as when a real init dies; its status is the simulation's.  The report of the end was read before this runs, and the process was marked ended then (see [supervisor.dispatchStop]): until this has run, the tables still hold a process that its parent has been told is gone.
func (s *supervisor) handleExit(hostPID int, proc *simulation.Process, thread *simulation.TracedThread, exitCode int, sig syscall.Signal, rusage syscall.Rusage) {
	thread.SetExitRequested()
	releaseScratch(thread)
	s.detachArena(hostPID)
	s.sim.ReleaseFDs(proc)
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
	// Safe because: hostPID comes from the simulation's own process table, and is signalled only if the kernel says that this supervisor traces it.
	if err := signalTraced(hostPID, syscall.SIGKILL); err != nil && err != syscall.ESRCH { // coverage exception: a task that this supervisor traces is one that it may signal (a tracer without privilege does not give a traced program the set-user-ID bit, so the task has not changed user), and a task that is gone is ESRCH
		slog.Error("kill guest process", "pid", hostPID, "err", err)
	}
}

// signalTraced sends sig to the task hostPID if the kernel says that this supervisor traces it, and is ESRCH for one that it does not.  The IDs that it is given are those of the simulation's own tables, which is what makes a signal safe to send, and a table that holds a wrong one (an ID that the message of an event was once taken for) would otherwise signal a process of the host that is no guest's.
func signalTraced(hostPID int, sig syscall.Signal) error {
	if !tracedByUs(hostPID) {
		slog.Error("a task that this supervisor does not trace is not signalled", "pid", hostPID, "signal", sig)
		return syscall.ESRCH
	}
	// ISOLATION: native signal from the supervisor.
	// Checked against: the isolation invariant -- only supervised processes are signalled.
	// Safe because: the kernel has just said that this supervisor traces the task.
	return syscall.Kill(hostPID, sig)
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

// keepZombie has the PID namespace remember a process that has ended and that its parent has not reaped yet, which /proc lists until the parent does (see [simulation.PIDNamespace.KeepZombie]).  The kernel says whether it is one: a child that its parent ignores the end of is reaped as it ends, and is none.  It is asked when the report of the end is read (see [supervisor.dispatchStop]), and what the parent does after that, which the table of the children that it can wait for follows, drops it again.
func (s *supervisor) keepZombie(hostPID int, proc *simulation.Process) {
	if proc.PIDNamespace() == nil || proc.PIDNamespace().Identity() {
		return // the host's /proc is the guest's
	}
	// ISOLATION: native kill(pid, 0) existence probe.
	// Checked against: the isolation invariant -- signal 0 delivers nothing and modifies nothing.
	// Safe because: hostPID is the kernel's ID of a task that this supervisor traced and has just read the end of.
	if syscall.Kill(hostPID, 0) == nil {
		proc.PIDNamespace().KeepZombie(proc)
	}
}
