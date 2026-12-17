//go:build linux

// Job control: stopping a guest with SIGSTOP, SIGTSTP, SIGTTIN, or SIGTTOU, and continuing it with SIGCONT.

package ptrace

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// the signals whose default action stops the process, and SIGCONT, which continues it
const (
	sigStop = int(syscall.SIGSTOP)
	sigTstp = int(syscall.SIGTSTP)
	sigTtin = int(syscall.SIGTTIN)
	sigTtou = int(syscall.SIGTTOU)
	sigCont = int(syscall.SIGCONT)
)

func isStopSignal(sig int) bool {
	return sig == sigStop || sig == sigTstp || sig == sigTtin || sig == sigTtou
}

// jobControlPoll is how often a supervisor with a stopped guest looks for the SIGCONT that ends the stop.
const jobControlPoll = 20 * time.Millisecond

// inGroupStop reports whether the stop hostPID is in is the group-stop that follows the delivery of a stop signal.  Without PTRACE_SEIZE the kernel reports both with the same wait status, and only the signal-delivery-stop has a siginfo to read.
func (s *supervisor) inGroupStop(hostPID int) bool {
	_, err := s.ptraceGetSiginfo(hostPID)
	return err == syscall.EINVAL
}

// holdStopped leaves hostPID stopped, as a group-stop is meant to leave it.  Resuming a tracee that is in group-stop ends the stop for it, whatever the other tasks of its group do, so the supervisor must not: the parent has been told the process stopped, and it must stay so until SIGCONT.  The kernel does not wake a ptrace-stopped task for SIGCONT either (it only queues it), so the supervisor looks for the signal itself, in holdPoller.
func (s *supervisor) holdStopped(hostPID, tgid int) {
	s.heldMu.Lock()
	defer s.heldMu.Unlock()
	if s.held == nil {
		s.held = map[int]int{}
	}
	s.held[hostPID] = tgid
	if !s.heldPolling {
		s.heldPolling = true
		go s.holdPoller()
	}
}

// releaseHeld forgets a task that has gone.
func (s *supervisor) releaseHeld(hostPID int) {
	s.heldMu.Lock()
	defer s.heldMu.Unlock()
	delete(s.held, hostPID)
}

// holdPoller resumes the stopped tasks whose SIGCONT has arrived, until none is left.  A SIGCONT sent to a process is queued for it as a whole, and one sent to a thread for that thread alone; the first task to run takes the process-wide one off the queue, so every stopped task of the process is resumed together.
func (s *supervisor) holdPoller() {
	ticker := time.NewTicker(jobControlPoll)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
		case <-s.runnerDone:
			return
		}
		s.heldMu.Lock()
		if len(s.held) == 0 {
			s.heldPolling = false
			s.heldMu.Unlock()
			return
		}
		type task struct{ tid, tgid int }
		var tasks []task
		for tid, tgid := range s.held {
			tasks = append(tasks, task{tid, tgid})
		}
		s.heldMu.Unlock()

		wholeProcess := map[int]bool{}
		var resume []int
		for _, t := range tasks {
			own, shared := continuePending(t.tid)
			if shared {
				wholeProcess[t.tgid] = true
			}
			if own {
				resume = append(resume, t.tid)
			}
		}
		for _, t := range tasks {
			if wholeProcess[t.tgid] {
				resume = append(resume, t.tid)
			}
		}
		for _, tid := range resume {
			s.heldMu.Lock()
			_, still := s.held[tid]
			delete(s.held, tid)
			s.heldMu.Unlock()
			if still {
				s.ptraceSyscall(tid, 0) //nolint:errcheck // the task may have died while stopped
			}
		}
	}
}

// continuePending reports whether SIGCONT is queued for the task alone, and whether for its whole process, as the kernel shows in /proc/TID/status (SigPnd and ShdPnd).
func continuePending(tid int) (own, shared bool) {
	// ISOLATION: read of the host's /proc for one task.
	// Checked against: the supervisor file access rule -- the path is built from the supervisor's own task table, not from guest input.
	// Safe because: nothing is modified, and nothing read reaches the guest.
	data, err := os.ReadFile("/proc/" + strconv.Itoa(tid) + "/status")
	if err != nil {
		return false, false
	}
	const contBit = 1 << (sigCont - 1)
	for _, line := range strings.Split(string(data), "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok || (name != "SigPnd" && name != "ShdPnd") {
			continue
		}
		mask, err := strconv.ParseUint(strings.TrimSpace(value), 16, 64)
		if err != nil || mask&contBit == 0 {
			continue
		}
		if name == "SigPnd" {
			own = true
		} else {
			shared = true
		}
	}
	return own, shared
}
