//go:build linux

// Syscalls whose arguments name a task: virtual PIDs and TIDs become host IDs for the kernel to act on.

package ptrace

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// selectors are the "which" values of a priority syscall family.
type selectors struct{ process, group, user uintptr }

var (
	prioSelectors   = selectors{process: 0, group: 1, user: 2} // PRIO_{PROCESS,PGRP,USER}
	ioprioSelectors = selectors{process: 1, group: 2, user: 3} // IOPRIO_WHO_{PROCESS,PGRP,USER}
)

// handlePriority serves getpriority, setpriority, ioprio_get, and ioprio_set.  A single process is translated; group and user selectors are refused, because the host's groups and users reach processes outside the simulation.  Phases 4 (users) and 6 (groups) replace the refusal with selection over supervised processes.
func (s *supervisor) handlePriority(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs, which selectors) {
	switch uintptr(uint32(ctx.Args[0])) {
	case which.process:
		s.translatePIDs(ctx, regs, secondArg)
	case which.group, which.user:
		s.intercept(ctx.Thread, regs, negErrno(syscall.EPERM))
	}
	// anything else: the kernel rejects it
}

// pidArguments describes which arguments of one syscall are task IDs.
type pidArguments struct {
	index   []int
	applies func(args [6]uintptr) bool // nil = always
}

var (
	firstArg  = pidArguments{index: []int{0}}
	secondArg = pidArguments{index: []int{1}}
	thirdArg  = pidArguments{index: []int{2}}
	firstTwo  = pidArguments{index: []int{0, 1}}
)

// pidSyscalls lists the syscalls handled purely by translating their task ID arguments.
var pidSyscalls = map[uintptr]pidArguments{
	unix.SYS_TKILL:                 firstArg,
	unix.SYS_SETPGID:               firstTwo, // the group to join is the ID of its leader
	unix.SYS_TGKILL:                firstTwo,
	unix.SYS_RT_SIGQUEUEINFO:       firstArg,
	unix.SYS_RT_TGSIGQUEUEINFO:     firstTwo,
	unix.SYS_SCHED_SETPARAM:        firstArg,
	unix.SYS_SCHED_GETPARAM:        firstArg,
	unix.SYS_SCHED_SETSCHEDULER:    firstArg,
	unix.SYS_SCHED_GETSCHEDULER:    firstArg,
	unix.SYS_SCHED_SETATTR:         firstArg,
	unix.SYS_SCHED_GETATTR:         firstArg,
	unix.SYS_SCHED_RR_GET_INTERVAL: firstArg,
	unix.SYS_SCHED_SETAFFINITY:     firstArg,
	unix.SYS_SCHED_GETAFFINITY:     firstArg,
	unix.SYS_GET_ROBUST_LIST:       firstArg,
	unix.SYS_PIDFD_OPEN:            firstArg,
	unix.SYS_PROCESS_VM_READV:      firstArg,
	unix.SYS_PROCESS_VM_WRITEV:     firstArg,
	unix.SYS_KCMP:                  firstTwo,
	unix.SYS_MOVE_PAGES:            firstArg,
	unix.SYS_MIGRATE_PAGES:         firstArg,
	unix.SYS_PERF_EVENT_OPEN:       {index: []int{1}, applies: func(args [6]uintptr) bool { return args[4]&unix.PERF_FLAG_PID_CGROUP == 0 }},
	unix.SYS_PTRACE:                {index: []int{1}, applies: func(args [6]uintptr) bool { return args[0] != unix.PTRACE_TRACEME }},
}

// translatePIDs rewrites the task ID arguments of the current syscall, failing it ESRCH when one names no task in the simulation.  Zero ("the caller") and negative values are left for the kernel.
func (s *supervisor) translatePIDs(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs, which pidArguments) {
	if which.applies != nil && !which.applies(ctx.Args) {
		return
	}
	for _, i := range which.index {
		id := int32(ctx.Args[i])
		if id <= 0 {
			continue
		}
		hostID, ok := s.targetTask(simulation.VirtualPID(id))
		if !ok {
			s.intercept(ctx.Thread, regs, negErrno(syscall.ESRCH))
			return
		}
		// ISOLATION: native syscall naming a task by host ID.
		// Checked against: the isolation invariant -- no resource shared outside the supervised process tree is modified.
		// Safe because: only IDs of supervised tasks resolve (outside --pid=host, which asks for host IDs by design).
		setArg(ctx.Thread, regs, i, uint64(hostID))
	}
}

// targetTask translates the virtual ID of a task a syscall may act on: a live one, or a zombie still awaiting its parent's wait.
func (s *supervisor) targetTask(vid simulation.VirtualPID) (int, bool) {
	ns := s.sim.RootPIDNS
	hostID, ok := ns.HostTID(vid)
	if !ok || ns.Identity() {
		return hostID, ok
	}
	// an exited child can be reaped without a wait the supervisor sees (SIGCHLD ignored), after which the host may give its ID to a stranger: only a zombie whose parent is supervised is still ours
	if _, live := ns.Lookup(vid); !live && !s.isGuestZombie(hostID) {
		return 0, false
	}
	return hostID, true
}

// isGuestZombie reports whether hostPID is currently a zombie child of a supervised process.
func (s *supervisor) isGuestZombie(hostPID int) bool {
	// ISOLATION: read of the host's /proc for one PID.
	// Checked against: the supervisor file access rule -- the path is built from the supervisor's own PID table, not from guest input.
	// Safe because: nothing is modified, and nothing read reaches the guest.
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", hostPID))
	if err != nil {
		return false
	}
	// "pid (comm) state ppid ...": comm may itself contain spaces and parentheses
	fields := strings.Fields(string(data[bytes.LastIndexByte(data, ')')+1:]))
	if len(fields) < 2 || fields[0] != "Z" {
		return false
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return false
	}
	_, supervised := s.sim.LoadProcess(ppid)
	return supervised
}
