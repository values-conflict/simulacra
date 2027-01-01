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

// handlePriority serves getpriority, setpriority, ioprio_get, and ioprio_set.  A single process is translated; a user is selected over the supervised tasks whose real user it is (userPriority), and a group over the supervised tasks in it (groupPriority), because the host's users and groups reach processes outside the simulation.
func (s *supervisor) handlePriority(ctx *simulation.SyscallCtx, regs *ptraceRegs, which selectors) {
	switch uintptr(uint32(ctx.Args[0])) {
	case which.process:
		s.translatePIDs(ctx, regs, secondArg)
	case which.user:
		s.userPriority(ctx, regs, which == ioprioSelectors)
	case which.group:
		s.groupPriority(ctx, regs, which == ioprioSelectors)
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
func (s *supervisor) translatePIDs(ctx *simulation.SyscallCtx, regs *ptraceRegs, which pidArguments) {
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
	if err != nil { // coverage exception: the kernel writes the parent's ID there as a number
		return false
	}
	_, supervised := s.sim.LoadProcess(ppid)
	return supervised
}

// the I/O priority of a task, as one value: a class above bit 13, and data below it
const (
	ioprioClassShift = 13
	ioprioClassNone  = 0
	ioprioClassBE    = 2
	ioprioDefault    = ioprioClassBE<<ioprioClassShift | 4 // best effort, at the middle
)

// ioprioBest is the higher of two I/O priorities, as the kernel says: a task that has none is of the default, and of two classes the lower number is higher, except that none counts as best effort.
func ioprioBest(a, b uint16) uint16 {
	if a>>ioprioClassShift == ioprioClassNone {
		a = ioprioDefault
	}
	if b>>ioprioClassShift == ioprioClassNone {
		b = ioprioDefault
	}
	switch ac, bc := a>>ioprioClassShift, b>>ioprioClassShift; {
	case ac == bc:
		return min(a, b)
	case ac > bc:
		return b
	}
	return a
}

// userPriority serves the PRIO_USER and IOPRIO_WHO_USER forms of getpriority, setpriority, ioprio_get and ioprio_set: it makes the call, as the kernel does for every task of the user, for each supervised task whose real user is the one named (the caller's, for 0).  The host's own users are another matter, and reach processes of other simulations and of nobody's; the kernel is asked of the host IDs of the tasks only.
func (s *supervisor) userPriority(ctx *simulation.SyscallCtx, regs *ptraceRegs, io bool) {
	who := uint32(ctx.Args[1])
	if who == 0 {
		who = ctx.Process.Creds().Snapshot().RUID
	}
	var tasks []*simulation.Process
	for _, p := range ctx.Sim.RootPIDNS.Tasks() {
		if p.Creds().Snapshot().RUID == who {
			tasks = append(tasks, p)
		}
	}
	s.selectedPriority(ctx, regs, io, tasks)
}

// groupPriority serves the PRIO_PGRP and IOPRIO_WHO_PGRP forms: the call is made for each supervised task in the process group that the guest names (its own, for 0), which is a group of the host's that a supervised task leads, or the initial process's, and none is ESRCH.
func (s *supervisor) groupPriority(ctx *simulation.SyscallCtx, regs *ptraceRegs, io bool) {
	host, ok := 0, true
	if who := int32(ctx.Args[1]); who == 0 {
		var err error
		host, err = syscall.Getpgid(ctx.Process.HostTGID())
		ok = err == nil
	} else if who > 0 {
		host, ok = s.hostGroup(simulation.VirtualPID(who), true)
	} else {
		ok = false
	}
	var tasks []*simulation.Process
	if ok {
		for _, p := range ctx.Sim.RootPIDNS.Tasks() {
			if g, err := syscall.Getpgid(p.HostPID()); err == nil && g == host {
				tasks = append(tasks, p)
			}
		}
	}
	s.selectedPriority(ctx, regs, io, tasks)
}

// selectedPriority makes the priority call for each of the tasks, as the kernel does for each that a user or a group selects, and answers with what they say together: the highest priority for a query, and the first error for a change that no task took.
func (s *supervisor) selectedPriority(ctx *simulation.SyscallCtx, regs *ptraceRegs, io bool, tasks []*simulation.Process) {
	caller := ctx.Process.Creds().Snapshot()
	// ISOLATION: native syscall naming a task by host ID.
	// Checked against: the isolation invariant -- no resource shared outside the supervised process tree is modified.
	// Safe because: only the host IDs of tasks of this simulation are named, which the supervisor's table has.
	whoTask := uintptr(0) // PRIO_PROCESS
	if io {
		whoTask = 1 // IOPRIO_WHO_PROCESS
	}
	call := func(nr, tid, arg uintptr) (uintptr, syscall.Errno) {
		which := whoTask
		if nr == unix.SYS_GETPRIORITY || nr == unix.SYS_SETPRIORITY {
			which = 0
		}
		r, _, errno := syscall.Syscall(nr, which, tid, arg)
		return r, errno
	}
	var nr uintptr = unix.SYS_GETPRIORITY
	setting := false
	switch {
	case !io && ctx.Nr == unix.SYS_SETPRIORITY:
		nr, setting = unix.SYS_SETPRIORITY, true
	case io && ctx.Nr == unix.SYS_IOPRIO_GET:
		nr = unix.SYS_IOPRIO_GET
	case io:
		nr, setting = unix.SYS_IOPRIO_SET, true
	}
	var (
		errno syscall.Errno = syscall.ESRCH
		best  uintptr
		have  bool
	)
	for _, p := range tasks {
		tid := uintptr(p.HostPID())
		target := p.Creds().Snapshot()
		switch {
		case !setting:
			r, e := call(nr, tid, 0)
			if e != 0 {
				continue // gone since it was listed
			}
			if !have {
				best, have = r, true
			} else if io {
				best = uintptr(ioprioBest(uint16(best), uint16(r)))
			} else {
				best = max(best, r) // 20 - nice, so the highest priority is the greatest
			}
			errno = 0
		case io:
			if target.RUID != caller.EUID && target.RUID != caller.RUID && !caller.Capable(unix.CAP_SYS_NICE) {
				errno = syscall.EPERM
				continue
			}
			if _, e := call(nr, tid, ctx.Args[2]); e != 0 {
				errno = e
			} else if errno == syscall.ESRCH {
				errno = 0
			}
		default:
			nice := int(int32(ctx.Args[2]))
			nice = max(-20, min(19, nice))
			switch {
			case target.RUID != caller.EUID && target.EUID != caller.EUID && !caller.Capable(unix.CAP_SYS_NICE):
				errno = syscall.EPERM
			case !caller.Capable(unix.CAP_SYS_NICE) && !niceWithinLimit(nice, p.GetRlimit(unix.RLIMIT_NICE).Cur) && nice < niceOf(call, tid):
				errno = syscall.EACCES // a higher priority than the limit allows, to one that has not got it already
			default:
				if _, e := call(nr, tid, uintptr(nice)); e != 0 {
					errno = e
				} else if errno == syscall.ESRCH {
					errno = 0
				}
			}
		}
	}
	switch {
	case errno != 0:
		s.intercept(ctx.Thread, regs, negErrno(errno))
	case !setting:
		s.intercept(ctx.Thread, regs, uint64(best))
	default:
		s.intercept(ctx.Thread, regs, 0)
	}
}

// niceWithinLimit says whether RLIMIT_NICE, which is the number 20 - nice and not the nice value itself, lets a task that has no CAP_SYS_NICE have the nice value nice (-20 to 19), as the kernel's can_nice does: the two are compared as unsigned numbers, and a limit that is unlimited (every bit set) allows any.  A signed comparison, or one made in an int, took the unlimited limit for -1 and a limit of 2^31 or more, on a 32-bit build, for a negative one.
func niceWithinLimit(nice int, limit uint64) bool {
	return uint64(20-nice) <= limit
}

// niceOf is the nice value of the task tid, 20 for a task that is gone.
func niceOf(call func(nr, tid, arg uintptr) (uintptr, syscall.Errno), tid uintptr) int {
	r, errno := call(unix.SYS_GETPRIORITY, tid, 0)
	if errno != 0 {
		return 20
	}
	return 20 - int(r)
}
