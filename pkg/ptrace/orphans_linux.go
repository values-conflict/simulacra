//go:build linux

// Tasks that nobody was told of: the new thread of a clone whose event was lost to a kill.

package ptrace

import (
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// taskStatus reads the thread group and the tracer of the host task tid from the kernel; ok is false for a task that has no status to read (gone, or not a task).
func taskStatus(tid int) (tgid, tracer int, ok bool) {
	// ISOLATION: read of the host's /proc for one task.
	// Checked against: the supervisor file access rule -- the path is built from a task ID that a ptrace event gave.
	// Safe because: nothing is modified, and what is read, which group the task is in and who traces it, decides only whether a task that no handler was told of is let go on to its end.
	data, err := os.ReadFile("/proc/" + strconv.Itoa(tid) + "/status")
	if err != nil {
		return 0, 0, false
	}
	var gotGroup, gotTracer bool
	for line := range strings.Lines(string(data)) {
		if rest, found := strings.CutPrefix(line, "Tgid:"); found {
			tgid, err = strconv.Atoi(strings.TrimSpace(rest))
			gotGroup = err == nil
		} else if rest, found := strings.CutPrefix(line, "TracerPid:"); found {
			tracer, err = strconv.Atoi(strings.TrimSpace(rest))
			gotTracer = err == nil
		}
	}
	return tgid, tracer, gotGroup && gotTracer
}

// strayAfter is how long a task can be waited for with no handler claiming it.  The event of its parent's clone claims it, and the watchdog takes an event that is not handled within a second to be a stall (it says so at the second check that finds it, so by two seconds at the most), so one that is still not claimed after longer than that has no event coming, and is not a task that is only waiting for a host that is slow.
const strayAfter = 3 * time.Second

// adoptStrays is for the clone event that never came: a thread that is killed right after it has made another does not stop for the event (the kernel does not stop a task that has a fatal signal pending), so there is no message to read and no error to hear of it by, and the new thread is a task that stops, and stops again at its exit, and that nothing has a record of.  It is the same task as [supervisor.adoptOrphans] has, found by its age instead of by its parent, and it is killed as well as let go on, since a new process of a fork that is lost is not in the group that is killed, and must not run where nothing supervises it.
func (s *supervisor) adoptStrays() {
	for _, tid := range waits.strays(strayAfter) {
		tgid, tracer, ok := taskStatus(tid)
		if !ok || tracer != s.tracerTID { // not ours, or gone
			continue
		}
		slog.Warn("a task that no clone event told of is being killed", "pid", tid)
		s.adopt(tid)
		// ISOLATION: native SIGKILL from the supervisor.
		// Checked against: the isolation invariant -- only supervised processes are signalled.
		// Safe because: the task is one that this supervisor traces, which the kernel says by its tracer, and that no handler of the simulation was told of.
		if err := unix.Tgkill(tgid, tid, unix.SIGKILL); err != nil && err != unix.ESRCH { // coverage exception: the task is one that this supervisor traces, which it may signal (see killGuest), and one that is gone is ESRCH
			slog.Error("kill a task that no clone event told of", "pid", tid, "err", err)
		}
	}
}

// adopt makes a task that no handler has a record of this supervisor's to let go on: its stops, those that came already and those to come, are resumed by [supervisor.reapOrphanStop] until it exits.
func (s *supervisor) adopt(tid int) {
	s.orphans.Store(tid, struct{}{})
	waits.claim(tid, s)
}

// adoptOrphans is for a thread whose clone event could not be read, because the kill of its group woke it out of the stop (the message of an event is the kernel's to keep for as long as the task is in it, and a thread that is woken goes on to its own exit, whose stop has the exit status for a message, or is not in a stop at all).  The thread that it made is in the group, the kill is on it too, and it reports its first stop and then its exit's to the supervisor, which has no record of it to resume it by: nothing would, it would stay in its exit for ever, and the group is not over until every thread of it is, which is a run that never ends.
//
// So the tasks of the group that this supervisor traces and has no record of are made the supervisor's to let go (see [supervisor.reapOrphanStop]).  That is all of them that there are: a group that is being killed makes no new thread (a clone fails once its caller has the kill pending), and those that were made have their parents' events to be read in turn, which fail as this one did.  A new process (a fork, not a thread) is not in the group and not killed by it; the guest's own init exiting is what ends those, as it does for any process made while it exits.
func (s *supervisor) adoptOrphans(parentTID int) {
	tgid, _, ok := taskStatus(parentTID)
	if !ok {
		return
	}
	// ISOLATION: read of the host's /proc for the tasks of one process.
	// Checked against: the supervisor file access rule -- the path is built from a task ID that a ptrace event gave.
	// Safe because: nothing is modified, and the names listed are only looked at as task IDs, each of them checked to be a task of ours.
	entries, err := os.ReadDir("/proc/" + strconv.Itoa(tgid) + "/task")
	if err != nil { // coverage exception (timing): the status of the process was read a moment ago, so its tasks are gone only if it was reaped in between
		return
	}
	for _, entry := range entries {
		tid, err := strconv.Atoi(entry.Name())
		if err != nil || tid == parentTID {
			continue
		}
		if _, known := s.dispatchCh.Load(tid); known {
			continue
		}
		if _, adopted := s.orphans.Load(tid); adopted { // coverage exception (timing): a thread that is adopted is adopted once, and the group has no second lost event to look for it again
			continue
		}
		if g, tracer, ok := taskStatus(tid); !ok || g != tgid || !tracedByUs(tid) || tracer == 0 {
			continue
		}
		slog.Debug("a new thread of a group that is being killed, whose clone event was lost, is let go on", "pid", tid, "parent", parentTID)
		s.adopt(tid)
	}
}

// reapOrphanStop lets a task that [supervisor.adoptOrphans] took go on, whatever it stopped for: it is dying.  It runs on T_ptrace, where the tracer's requests are made from.
func (s *supervisor) reapOrphanStop(ev stop) {
	if ev.wstatus.Exited() || ev.wstatus.Signaled() {
		s.orphans.Delete(ev.pid)
		return
	}
	if ev.wstatus.Stopped() {
		rawPtrace(unix.PTRACE_CONT, ev.pid, 0, 0) //nolint:errcheck // a task that is gone has nothing to resume
	}
}
