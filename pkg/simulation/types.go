package simulation

import (
	"errors"
	"maps"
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

// share returns t itself with its reference count raised (CLONE_FILES).
func (t *virtualFDTable) share() *virtualFDTable {
	t.refCount++
	return t
}

// clone returns an independent copy of the table (fork, or clone without CLONE_FILES).
func (t *virtualFDTable) clone() *virtualFDTable {
	return &virtualFDTable{entries: maps.Clone(t.entries), refCount: 1}
}

// guest clone(2) flags the process model acts on: Linux ABI values, whatever the host
const (
	cloneFiles  = 0x00000400 // CLONE_FILES
	cloneParent = 0x00008000 // CLONE_PARENT
)

// inheritFDs applies the kernel's fd-table inheritance rule, which depends on CLONE_FILES alone (independent of CLONE_THREAD).
func inheritFDs(parent *virtualFDTable, cloneFlags uint64) *virtualFDTable {
	if cloneFlags&cloneFiles != 0 {
		return parent.share()
	}
	return parent.clone()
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

// clone returns an independent copy of the limits (a new thread group).
func (r *SharedRlimits) clone() *SharedRlimits {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return &SharedRlimits{limits: r.limits}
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

// clone returns an independent copy of the credentials (a new thread group).
func (c *SharedCreds) clone() *SharedCreds {
	if c == nil {
		return nil
	}
	out := *c // a reference-typed field added to SharedCreds needs its own copy here
	return &out
}

// PIDNamespace represents a virtual Linux PID namespace.
type PIDNamespace struct {
	VirtualNSInode uint64

	id      uint64
	procs   map[VirtualPID]*Process
	nextPID VirtualPID
	mu      sync.RWMutex

	identity bool // --pid=host: virtual and host IDs coincide

	// every task ever registered, host TID to virtual ID: outlives procs, so that late signals still translate
	seen map[int]VirtualPID

	// forked children the guest may still wait for, in both directions -- outlives procs, because a zombie leaves procs before its parent reaps it
	waitByHost    map[int]waitableChild
	waitByVirtual map[VirtualPID]int
}

// newPIDNamespace creates a root PID namespace (nextPID starts at 1).
func newPIDNamespace(id uint64) *PIDNamespace {
	return &PIDNamespace{
		id:            id,
		procs:         make(map[VirtualPID]*Process),
		nextPID:       1,
		seen:          make(map[int]VirtualPID),
		waitByHost:    make(map[int]waitableChild),
		waitByVirtual: make(map[VirtualPID]int),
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
	ns.seen[proc.hostPID] = pid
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

	// PendingWait is set while a wait4 or waitid passthrough is in flight (nil otherwise).
	PendingWait *PendingWait

	// SavedArgs and SavedMem hold the guest's original argument registers and memory where the supervisor rewrote them for the duration of one syscall.
	SavedArgs []SavedArg
	SavedMem  []SavedMem

	// PendingSiginfo is the guest siginfo_t that an rt_sigtimedwait in flight will fill in (zero otherwise).
	PendingSiginfo uintptr

	// PendingPID is set while a syscall that reports a task ID somewhere the supervisor must translate is in flight (nil otherwise).
	PendingPID *PendingPID

	// PendingRecv lists the guest msghdr addresses of a receive in flight, whose credential messages are translated at the exit stop.
	PendingRecv []uintptr

	// PendingUnshare holds the flags of an unshare in flight, to be mirrored if the kernel carries it out (zero otherwise).
	PendingUnshare uint64

	// ChildTID, when set, is the CLONE_CHILD_SETTID word to overwrite with the virtual TID at this new task's first stop.
	ChildTID uintptr

	exitRequested bool
	WatchdogTs    atomic.Int64
}

// SetExitRequested marks that B_pid should exit its loop.
func (t *TracedThread) SetExitRequested() { t.exitRequested = true }

// ExitRequested reports whether B_pid should stop.
func (t *TracedThread) ExitRequested() bool { return t.exitRequested }

// PendingPID locates a task ID the kernel is about to report: at Addr in guest memory, or in the return value when Addr is zero.  Group says it is a process group or session ID, which the kernel reports as the ID of the leader: one that is no supervised task (the group the supervisor itself started in) reads as the initial process's, as in a container, whose init leads its own group, instead of as zero.
type PendingPID struct {
	Addr  uintptr
	Group bool
}

// SavedArg is one syscall argument register as the guest set it.
type SavedArg struct {
	Index int // 0-5
	Value uint64
}

// SavedMem is a span of guest memory as the guest wrote it.
type SavedMem struct {
	Addr uintptr
	Data []byte
}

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

	leader   *Process // thread group leader; nil when this is the leader
	parent   *Process // leaders only; changes when the parent exits (guarded by mu)
	children []*Process

	thread *TracedThread

	isInit    bool // the initial guest process (leaders only)
	subreaper bool // guest-set PR_SET_CHILD_SUBREAPER (leaders only)

	// virtual sender of each signal the supervisor delivers on a guest's behalf, by signal number (leaders only)
	senders map[int]VirtualPID

	pdeathsig syscall.Signal

	dumpable  int  // 0=not-dumpable, 1=dumpable, 2=dumpable-suid
	hasExeced bool // true after PTRACE_EVENT_EXEC fires

	childRusage syscall.Rusage // accumulated rusage from reaped children

	mu sync.RWMutex
}

// VirtualEUID is the effective user ID the process presents.
func (p *Process) VirtualEUID() uint32 { return p.creds.VirtualEUID }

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
		isInit:      true,
	}
	ns.register(vpid, p)
	return p
}

// NewChildProcess creates a forked or cloned child process (a new thread group).  forker is the task that called; cloneFlags are the guest's clone(2) flags, or zero for fork and vfork.  The child gets its own copy of the credentials and resource limits; the fd table is shared only under CLONE_FILES.
func NewChildProcess(hostPID int, forker *Process, vpid VirtualPID, cloneFlags uint64) *Process {
	parent := forker.Leader()
	if cloneFlags&cloneParent != 0 {
		if grandparent := parent.Parent(); grandparent != nil {
			parent = grandparent
		}
	}
	ns := forker.pidNS
	p := &Process{
		hostPID:     hostPID,
		hostTGID:    hostPID,
		pidNS:       ns,
		virtualPIDs: map[*PIDNamespace]VirtualPID{ns: vpid},
		virtualTID:  vpid,
		rlimits:     forker.rlimits.clone(),
		creds:       forker.creds.clone(),
		fds:         inheritFDs(forker.fds, cloneFlags),
		thread:      &TracedThread{},
		parent:      parent,
		dumpable:    forker.Dumpable(),
	}
	ns.register(vpid, p)
	ns.addWaitable(hostPID, vpid, parent.hostTGID)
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

// Leader returns the thread group leader: p itself unless p is a CLONE_THREAD sibling.
func (p *Process) Leader() *Process {
	if p.leader != nil {
		return p.leader
	}
	return p
}

// Parent returns the parent of p's process (nil if none).
func (p *Process) Parent() *Process {
	l := p.Leader()
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.parent
}

// VirtualPPID returns the virtual PID of the parent (or 0 if none).
func (p *Process) VirtualPPID() VirtualPID {
	parent := p.Parent()
	if parent == nil {
		return 0
	}
	return parent.virtualPIDs[p.pidNS]
}

// IsInit reports whether p belongs to the initial guest process.
func (p *Process) IsInit() bool { return p.Leader().isInit }

// Subreaper reports whether the guest declared p's process a child subreaper.
func (p *Process) Subreaper() bool {
	l := p.Leader()
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.subreaper
}

// SetSubreaper records PR_SET_CHILD_SUBREAPER for p's process.
func (p *Process) SetSubreaper(v bool) {
	l := p.Leader()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.subreaper = v
}

// QueueSender records which virtual PID is sending sig, ahead of the supervisor delivering it to p's process on that sender's behalf.
func (p *Process) QueueSender(sig int, sender VirtualPID) {
	l := p.Leader()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.senders == nil {
		l.senders = make(map[int]VirtualPID)
	}
	l.senders[sig] = sender
}

// TakeSender consumes the sender recorded for sig (zero if none).
func (p *Process) TakeSender(sig int) VirtualPID {
	l := p.Leader()
	l.mu.Lock()
	defer l.mu.Unlock()
	sender := l.senders[sig]
	delete(l.senders, sig)
	return sender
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

// Dumpable returns the dumpable state (process-wide).
func (p *Process) Dumpable() int {
	l := p.Leader()
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.dumpable
}

// SetDumpable updates the dumpable state.
func (p *Process) SetDumpable(v int) {
	l := p.Leader()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dumpable = v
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

// NewThreadEntry creates a Process entry for a CLONE_THREAD sibling with its own virtual TID.  It shares the thread group's process-wide state; the fd table is shared only under CLONE_FILES.
func NewThreadEntry(hostPID int, sibling *Process, vtid VirtualPID, cloneFlags uint64) *Process {
	leader := sibling.Leader()
	p := &Process{
		hostPID:     hostPID,
		hostTGID:    leader.hostTGID,
		pidNS:       leader.pidNS,
		virtualPIDs: leader.virtualPIDs,
		virtualTID:  vtid,
		leader:      leader,
		rlimits:     leader.rlimits,
		creds:       leader.creds,
		fds:         inheritFDs(sibling.fds, cloneFlags),
		thread:      &TracedThread{},
	}
	p.pidNS.register(vtid, p)
	return p
}

// Children returns a snapshot of the direct child processes.
func (p *Process) Children() []*Process {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]*Process, len(p.children))
	copy(out, p.children)
	return out
}
