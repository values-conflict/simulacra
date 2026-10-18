package simulation

import (
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// SigDFL and SigIgn are the Linux signal disposition constants.
const (
	SigDFL uintptr = 0
	SigIgn uintptr = 1
)

// fdKind discriminates how read/write/ioctl/poll are serviced. the iota order is ABI -- do not reorder without migrating persisted state
type fdKind int

const (
	fdKindReal      fdKind = iota // real kernel fd; pass through
	fdKindSynthetic               // /dev/null, /dev/zero, /dev/full, etc.
	fdKindNetlink                 // virtual netlink AF_UNIX socketpair
	fdKindFUSE                    // /dev/fuse SOCK_SEQPACKET pair
	fdKindTCPIP                   // gVisor TCP/UDP stack
	fdKindPath                    // O_PATH fd
	fdKindPidfd                   // pidfd_open() result
	fdKindFanotify                // fanotify_init() result
	fdKindEpoll                   // epoll_create() result
	fdKindInotify                 // inotify_init() result
	fdKindEventfd                 // eventfd()/eventfd2()
	fdKindTimerfd                 // timerfd_create()
	fdKindSignalfd                // signalfd()/signalfd4()
	fdKindMemfd                   // memfd_create()
	fdKindNamespace               // /proc/PID/ns/<type>
	fdKindPTY                     // PTY master fd
	fdKindUnknown                 // received via SCM_RIGHTS; passthrough
)

// fdEntry is one slot in a virtual FD table.  Additional fields (cloexec, virtualPath, socketID, etc.) are added in Phase 2-4.
type fdEntry struct {
	hostFD int
	kind   fdKind
}

// virtualFDTable is a shared, reference-counted table of virtual file descriptors.
type virtualFDTable struct {
	entries  map[VirtualFD]fdEntry
	refCount int
}

// newVirtualFDTable returns a table with refCount=1 and inherited fds 0/1/2.
func newVirtualFDTable() *virtualFDTable {
	t := &virtualFDTable{
		entries:  make(map[VirtualFD]fdEntry, 4),
		refCount: 1,
	}
	for _, fd := range []int{0, 1, 2} {
		t.entries[VirtualFD(fd)] = fdEntry{hostFD: fd, kind: fdKindReal}
	}
	return t
}

// SharedRlimits holds virtual resource limits shared across CLONE_THREAD.
type SharedRlimits struct {
	limits [16]unix.Rlimit
	mu     sync.RWMutex
}

// Init copies pre-raise rlimits as the initial virtual limits.
func (r *SharedRlimits) Init(preRaise [16]unix.Rlimit) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.limits = preRaise
}

// Get returns the rlimit for resource (0..15).
func (r *SharedRlimits) Get(resource int) unix.Rlimit {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.limits[resource]
}

// Set updates the rlimit for resource.
func (r *SharedRlimits) Set(resource int, rl unix.Rlimit) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.limits[resource] = rl
}

// SharedCreds holds virtual process credentials shared across CLONE_THREAD. Fields expanded in Phase 2 (getgroups/virtualGroups), Phase 4 (setuid family), and Phase 6 (capability virtualization).
type SharedCreds struct {
	VirtualRUID  uint32
	VirtualEUID  uint32
	VirtualSUID  uint32
	VirtualRGID  uint32
	VirtualEGID  uint32
	VirtualSGID  uint32
	VirtualFsUID uint32
	VirtualFsGID uint32
}

// PIDNamespace represents a virtual Linux PID namespace.
type PIDNamespace struct {
	VirtualNSInode uint64

	id      uint64
	procs   map[VirtualPID]*Process
	nextPID VirtualPID
	mu      sync.RWMutex
}

// newPIDNamespace creates a root PID namespace (nextPID starts at 1).
func newPIDNamespace(id uint64) *PIDNamespace {
	return &PIDNamespace{
		id:      id,
		procs:   make(map[VirtualPID]*Process),
		nextPID: 1,
	}
}

// AllocPID allocates the next virtual PID, returning an error at overflow.
func (ns *PIDNamespace) AllocPID() (VirtualPID, error) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	if ns.nextPID >= VirtualPID(math.MaxInt32) {
		return 0, errors.New("virtual PID space exhausted; too many forks")
	}
	pid := ns.nextPID
	ns.nextPID++
	return pid, nil
}

// Lookup returns the Process for a virtual PID in this namespace.
func (ns *PIDNamespace) Lookup(pid VirtualPID) (*Process, bool) {
	ns.mu.RLock()
	defer ns.mu.RUnlock()
	p, ok := ns.procs[pid]
	return p, ok
}

// register adds a process to this namespace under the given virtual PID.
func (ns *PIDNamespace) register(pid VirtualPID, proc *Process) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.procs[pid] = proc
}

// unregister removes a process from this namespace.
func (ns *PIDNamespace) unregister(pid VirtualPID) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	delete(ns.procs, pid)
}

// TracedThread holds per-guest-thread ptrace state for a B_pid goroutine. All bool/uint64 fields are accessed only by the owning B_pid goroutine.  WatchdogTs is read by the watchdog goroutine via atomic.
//
// Phase 1 uses PTRACE_SYSCALL for all resumes (never PTRACE_SYSEMU). Intercepted syscalls redirect ORIG_RAX to SYS_GETPID at entry, then rewrite RAX at the exit stop via HasPendingRaxRewrite/PendingRax.  See pkg/ptrace for the full rationale.
type TracedThread struct {
	BootstrapComplete       bool
	AwaitingPassthroughExit bool

	// HasPendingRaxRewrite causes handleSyscallExit to overwrite RAX with PendingRax.
	HasPendingRaxRewrite bool
	PendingRax           uint64

	// PendingWriteAddr/Data: written to guest memory at exit stop before RAX rewrite (used for prctl(PR_GET_PDEATHSIG), getrlimit, etc.).
	PendingWriteAddr uintptr
	PendingWriteData []byte

	exitRequested bool
	WatchdogTs    atomic.Int64
}

// SetExitRequested marks that B_pid should exit its loop.
func (t *TracedThread) SetExitRequested() { t.exitRequested = true }

// ExitRequested reports whether B_pid should stop.
func (t *TracedThread) ExitRequested() bool { return t.exitRequested }

// Process represents one guest thread in the supervisor's virtual process model.  Additional fields (namespaces, credentials, signal masks, cgroups) are added in later phases as the corresponding subsystems are implemented.
type Process struct {
	hostPID  int
	hostTGID int

	pidNS       *PIDNamespace
	virtualPIDs map[*PIDNamespace]VirtualPID
	virtualTID  VirtualPID

	rlimits *SharedRlimits
	creds   *SharedCreds
	fds     *virtualFDTable

	parent   *Process
	children []*Process

	thread *TracedThread

	pdeathsig syscall.Signal

	dumpable  int  // 0=not-dumpable, 1=dumpable, 2=dumpable-suid
	hasExeced bool // true after PTRACE_EVENT_EXEC fires

	childRusage syscall.Rusage // accumulated rusage from reaped children

	mu sync.RWMutex
}

// NewProcess creates the initial guest Process with the given virtual PID.
func NewProcess(hostPID, hostTGID int, vpid VirtualPID, ns *PIDNamespace, rlimits *SharedRlimits, creds *SharedCreds) *Process {
	p := &Process{
		hostPID:     hostPID,
		hostTGID:    hostTGID,
		pidNS:       ns,
		virtualPIDs: map[*PIDNamespace]VirtualPID{ns: vpid},
		virtualTID:  vpid,
		rlimits:     rlimits,
		creds:       creds,
		fds:         newVirtualFDTable(),
		thread:      &TracedThread{},
		dumpable:    1,
	}
	ns.register(vpid, p)
	return p
}

// NewChildProcess creates a forked/cloned child process.
func NewChildProcess(hostPID int, parent *Process, vpid VirtualPID) *Process {
	ns := parent.pidNS
	p := &Process{
		hostPID:     hostPID,
		hostTGID:    hostPID,
		pidNS:       ns,
		virtualPIDs: map[*PIDNamespace]VirtualPID{ns: vpid},
		virtualTID:  vpid,
		rlimits:     parent.rlimits,
		creds:       parent.creds,
		fds:         newVirtualFDTable(),
		thread:      &TracedThread{},
		parent:      parent,
		dumpable:    parent.dumpable,
	}
	ns.register(vpid, p)
	parent.mu.Lock()
	parent.children = append(parent.children, p)
	parent.mu.Unlock()
	return p
}

// HostPID returns this thread's kernel TID.
func (p *Process) HostPID() int { return p.hostPID }

// HostTGID returns this thread's kernel TGID.
func (p *Process) HostTGID() int { return p.hostTGID }

// VirtualPID returns this process's virtual PID in its home namespace.
func (p *Process) VirtualPID() VirtualPID { return p.virtualPIDs[p.pidNS] }

// VirtualTID returns this thread's virtual TID.
func (p *Process) VirtualTID() VirtualPID { return p.virtualTID }

// VirtualPPID returns the virtual PID of the parent (or 0 if none).
func (p *Process) VirtualPPID() VirtualPID {
	if p.parent == nil {
		return 0
	}
	ppid, ok := p.parent.virtualPIDs[p.pidNS]
	if !ok {
		return 0
	}
	return ppid
}

// Thread returns the TracedThread for this process.
func (p *Process) Thread() *TracedThread { return p.thread }

// Pdeathsig returns the signal to deliver when the virtual parent exits.
func (p *Process) Pdeathsig() syscall.Signal {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.pdeathsig
}

// SetPdeathsig sets the pdeathsig value.
func (p *Process) SetPdeathsig(sig syscall.Signal) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pdeathsig = sig
}

// Dumpable returns the dumpable state.
func (p *Process) Dumpable() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.dumpable
}

// SetDumpable updates the dumpable state.
func (p *Process) SetDumpable(v int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dumpable = v
}

// SetHasExeced marks that this process has called execve.
func (p *Process) SetHasExeced(v bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hasExeced = v
}

// GetRlimit returns the virtual rlimit for resource.
func (p *Process) GetRlimit(resource int) unix.Rlimit {
	if p.rlimits == nil {
		return unix.Rlimit{}
	}
	return p.rlimits.Get(resource)
}

// SetRlimit updates the virtual rlimit for resource.
func (p *Process) SetRlimit(resource int, rl unix.Rlimit) {
	if p.rlimits != nil {
		p.rlimits.Set(resource, rl)
	}
}

// SigHandler returns SigDFL for all signals in Phase 1. Phase 6 adds rt_sigaction interception to track guest-installed handlers.
func (p *Process) SigHandler(_ int) uintptr { return SigDFL }

// ParentHostTGID returns the parent's host TGID, or 0 if there is no parent.
func (p *Process) ParentHostTGID() int {
	if p.parent == nil {
		return 0
	}
	return p.parent.hostTGID
}

// NewThreadEntry creates a Process entry for a CLONE_THREAD sibling.  The thread shares the leader's virtual state and does not consume a virtual PID. Its parent is nil so that exits do not trigger SIGCHLD synthesis.
func NewThreadEntry(hostPID int, leader *Process) *Process {
	return &Process{
		hostPID:     hostPID,
		hostTGID:    leader.hostTGID,
		pidNS:       leader.pidNS,
		virtualPIDs: leader.virtualPIDs,
		virtualTID:  leader.VirtualPID(),
		rlimits:     leader.rlimits,
		creds:       leader.creds,
		fds:         leader.fds,
		thread:      &TracedThread{},
		dumpable:    leader.dumpable,
		// parent is nil: thread exits do not synthesize SIGCHLD.
	}
}

// Children returns a snapshot of the direct child processes.
func (p *Process) Children() []*Process {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]*Process, len(p.children))
	copy(out, p.children)
	return out
}
