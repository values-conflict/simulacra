package simulation

import (
	"errors"
	"maps"
	"math"
	"slices"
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

// FDKind discriminates how read/write/ioctl/poll are serviced. the iota order is ABI -- do not reorder without migrating persisted state
type FDKind int

const (
	fdKindReal      FDKind = iota // real kernel fd; pass through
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

// FDEntry is one slot in a virtual FD table.  VFSPath is the guest virtual path the open resolved to (empty for inherited 0/1/2 and phase-3+ synthetic fds with no VFS path); DirCursorKey indexes a Simulation dir-cursor when the directory needs a merged or synthetic getdents64 view (0 = pure passthrough).
type FDEntry struct {
	HostFD       int
	Kind         FDKind
	VFSPath      string
	DirCursorKey uint64
	// Hold is the supervisor's hold on the file of an in-memory tree that the descriptor is of, when it is one: the descriptor the guest holds is of the tree's anonymous file, which it writes through, and the tree is asked for the size it has grown to.
	Hold *MemHold
	// PathOnly is that the descriptor was opened with O_PATH, which names a file and is no handle to read, write or change it: the calls that change a file through a descriptor are EBADF for it.
	PathOnly bool
	// Signalfd is that the descriptor was made by signalfd, whose reads report the host's IDs of the tasks that sent the signals.
	Signalfd bool
	// UTS is the UTS namespace that the descriptor names, when it is one opened from /proc/PID/ns/uts, which setns takes it to join.
	UTS *UTSNamespace
}

// NewPassthroughFDEntry constructs the fd-table entry for a passthrough open (VirtualFD == guest kernel fd): the VFS-resolved path for fstat re-resolution and, when the directory needs a merged or synthetic listing, its cursor key.
func NewPassthroughFDEntry(fd VirtualFD, vfsPath string, dirCursorKey uint64) FDEntry {
	return FDEntry{HostFD: int(fd), Kind: fdKindReal, VFSPath: vfsPath, DirCursorKey: dirCursorKey}
}

// virtualFDTable is a shared, reference-counted table of virtual file descriptors.  Shared across CLONE_FILES (fork/CLONE_THREAD); all mutations take mu.
type virtualFDTable struct {
	mu       sync.Mutex
	entries  map[VirtualFD]FDEntry
	refCount int
}

// newVirtualFDTable returns a table with refCount=1 and inherited fds 0/1/2.
func newVirtualFDTable() *virtualFDTable {
	t := &virtualFDTable{
		entries:  make(map[VirtualFD]FDEntry, 4),
		refCount: 1,
	}
	for _, fd := range []int{0, 1, 2} {
		t.entries[VirtualFD(fd)] = FDEntry{HostFD: fd, Kind: fdKindReal}
	}
	return t
}

// share returns t itself with its reference count raised (CLONE_FILES).
func (t *virtualFDTable) share() *virtualFDTable {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.refCount++
	return t
}

// clone returns an independent copy of the table (fork, or clone without CLONE_FILES).
func (t *virtualFDTable) clone() *virtualFDTable {
	t.mu.Lock()
	defer t.mu.Unlock()
	return &virtualFDTable{entries: maps.Clone(t.entries), refCount: 1}
}

// holds returns the hold of every entry that has one, once for each entry.
func (t *virtualFDTable) holds() []*MemHold {
	t.mu.Lock()
	defer t.mu.Unlock()
	var holds []*MemHold
	for _, e := range t.entries {
		if e.Hold != nil {
			holds = append(holds, e.Hold)
		}
	}
	return holds
}

// cursorKeys returns the listing cursor of every entry that has one.
func (t *virtualFDTable) cursorKeys() []uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	var keys []uint64
	for _, e := range t.entries {
		if e.DirCursorKey != 0 {
			keys = append(keys, e.DirCursorKey)
		}
	}
	return keys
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

// Get returns the entry for fd.
func (t *virtualFDTable) Get(fd VirtualFD) (FDEntry, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.entries[fd]
	return e, ok
}

// Set stores entry under fd (replacing any existing entry).
func (t *virtualFDTable) Set(fd VirtualFD, e FDEntry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entries[fd] = e
}

// Delete removes fd from the table.
func (t *virtualFDTable) Delete(fd VirtualFD) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, fd)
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

// SharedCreds holds virtual process credentials shared across CLONE_THREAD. Fields expanded in Phase 2 (getgroups/virtualGroups), Phase 4 (setuid family), and Phase 6 (capability virtualization).  The threads of a process change and read them at once (a Go program's setuid is made by every thread), so the fields are read through [SharedCreds.Snapshot] and changed by the methods of creds.go, which hold mu.
type SharedCreds struct {
	mu sync.Mutex

	VirtualRUID  uint32
	VirtualEUID  uint32
	VirtualSUID  uint32
	VirtualRGID  uint32
	VirtualEGID  uint32
	VirtualSGID  uint32
	VirtualFsUID uint32
	VirtualFsGID uint32

	// VirtualGroups is the supplementary group set (getgroups), kept sorted as the kernel keeps it.  Seeded from Config.SupplementaryGroups at simulation start, and changed by setgroups.
	VirtualGroups []uint32

	// VirtualCaps are the capability sets, which the process's threads share as they share the identity (libcap makes a change in every thread of a process, and the kernel's own is a thread's).  Seeded from [CapabilitiesFor] at simulation start, and changed by capset and prctl.
	VirtualCaps Capabilities

	// VirtualSecurebits are the bits that change what the kernel does with the sets (the SECBIT_ flags), and VirtualNoNewPrivs is the flag that an exec does not give a process more than it has.  Both are kept over a fork, and a process that has set the second cannot unset it.
	VirtualSecurebits uint32
	VirtualNoNewPrivs bool
}

// clone returns an independent copy of the credentials (a new thread group).
func (c *SharedCreds) clone() *SharedCreds {
	if c == nil {
		return nil
	}
	s := c.Snapshot()
	return &SharedCreds{
		VirtualRUID: s.RUID, VirtualEUID: s.EUID, VirtualSUID: s.SUID, VirtualFsUID: s.FsUID,
		VirtualRGID: s.RGID, VirtualEGID: s.EGID, VirtualSGID: s.SGID, VirtualFsGID: s.FsGID,
		VirtualGroups: s.Groups, // a reference-typed field added to SharedCreds needs its own copy here
		VirtualCaps:   s.Caps,

		VirtualSecurebits: s.Securebits,
		VirtualNoNewPrivs: s.NoNewPrivs,
	}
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

	// the processes that have ended and are still there for their parents to reap, by their virtual IDs: what /proc lists as the kernel does, which is no longer a process of procs
	zombies map[VirtualPID]*Process
}

// newPIDNamespace creates a root PID namespace (nextPID starts at 1).
func newPIDNamespace(id uint64) *PIDNamespace {
	return &PIDNamespace{
		VirtualNSInode: nextNSInode(),
		id:             id,
		procs:          make(map[VirtualPID]*Process),
		nextPID:        1,
		seen:           make(map[int]VirtualPID),
		waitByHost:     make(map[int]waitableChild),
		waitByVirtual:  make(map[VirtualPID]int),
		zombies:        make(map[VirtualPID]*Process),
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

// Tasks returns the tasks (threads, and the processes they are of) that are in this namespace now, in the order of their IDs.
func (ns *PIDNamespace) Tasks() []*Process {
	ns.mu.RLock()
	ids := make([]VirtualPID, 0, len(ns.procs))
	for id := range ns.procs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := make([]*Process, len(ids))
	for i, id := range ids {
		out[i] = ns.procs[id]
	}
	ns.mu.RUnlock()
	return out
}

// Range calls f for each task that is in this namespace now, in no order, until it returns false.  The tasks are those of the moment it was called, and f holds nothing of the namespace.
func (ns *PIDNamespace) Range(f func(*Process) bool) {
	ns.mu.RLock()
	tasks := make([]*Process, 0, len(ns.procs))
	for _, p := range ns.procs {
		tasks = append(tasks, p)
	}
	ns.mu.RUnlock()
	for _, p := range tasks {
		if !f(p) {
			return
		}
	}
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

// pendingWrite is one (addr, data) guest-memory write staged for the syscall exit stop.
type pendingWrite struct {
	Addr uintptr
	Data []byte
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

	// PendingWrites: written to guest memory at the exit stop before the RAX rewrite (prctl(PR_GET_PDEATHSIG), getrlimit, getresuid, stat out-params, ...).  Written at the exit stop -- not the entry stop -- so a failed write surfaces as EFAULT in the return value, not a silently-lost out-param.
	PendingWrites []pendingWrite

	// ScratchRelease frees the scratch memory holding a path substituted into the syscall in flight (nil otherwise).
	ScratchRelease func()

	// PendingOpen: when PendingOpenRecord is set, a successful exit-stop RAX (>= 0) records a passthrough VirtualFD in the process fd table.  VFSPath is the resolved guest virtual path (fstat re-resolution source); DirCursor marks a merged/synthetic directory cursor.
	PendingOpenRecord    bool
	PendingOpenHold      *MemHold // the hold on the file being opened, if it is one of an in-memory tree: the descriptor's once the open is done, and let go of if it fails
	PendingOpenVFSPath   string
	PendingOpenDirCursor uint64
	PendingOpenPathOnly  bool // the open is one with O_PATH

	// PendingDup: a dup(2) in flight -- the kernel picks the destination fd; on a successful exit stop the source entry is copied to RAX (refcounting its cursor).  dup2/dup3 set the destination at entry and need no pending state.
	PendingDupSrc   VirtualFD
	PendingDupIsNew bool

	// SavedNumberReg is what the register the syscall instruction takes the number from held, where the supervisor changed it to run a redirected call again by rewinding the task (an arm register: x86's is the kernel's own copy); HasSavedNumberReg is false when there is nothing to put back.
	SavedNumberReg    uint64
	HasSavedNumberReg bool

	// MemSync is the file of an in-memory tree that the syscall in flight may change the size of through a descriptor, which is asked what size it is when the syscall is done (nil if there is none).
	MemSyncHold *MemHold

	// Exec describes the image of the execve in flight; consumed at PTRACE_EVENT_EXEC.
	Exec PendingExec

	// ExecRetry is the execve to run again, with the emulator of another architecture, if the kernel answers ENOEXEC for the program it is first asked to run (nil if there is none).
	ExecRetry *ExecRetry
	// ProgramFD is the descriptor the guest was handed to run a program of a tree from, while the execve that uses it is in flight (nil if there is none): it is closed by the exec that succeeds, and by the supervisor when the exec fails, which would leave it in the guest's table.
	ProgramFD *ProgramDescriptor
	// ReplayEntry is set when the entry stop that comes next is a syscall the supervisor has dealt with already, run again after calls it injected, or a retry of it: it is not the guest's own to be looked at again.
	ReplayEntry bool
	// SavedSigmask is the set of signals the task blocked before the supervisor blocked them all, which it does from the time it sets the registers of a task to run a syscall of its own by rewinding it, to the entry stop of the syscall that is run again (SigmaskSaved is false when the mask is the task's own).  A signal is taken as the task returns to user mode, between those two, and a handler that ran there would make syscalls the supervisor takes for its own call's, and put the registers back by a sigreturn: the signal waits, in the kernel, until the mask is the task's again.
	SavedSigmask uint64
	SigmaskSaved bool

	// PendingWait is set while a wait4 or waitid passthrough is in flight (nil otherwise).
	PendingWait *PendingWait

	// SavedArgs and SavedMem hold the guest's original argument registers and memory where the supervisor rewrote them for the duration of one syscall.
	SavedArgs []SavedArg
	SavedMem  []SavedMem
	// RestartArg is the guest's own value of an argument the kernel will run an interrupted call again with, when the supervisor rewrote one that shares its register with the result (arm64's x0): the exit stop cannot put it back, but the signal stop the restart goes through can.  HasRestartArg is false when there is none.
	RestartArg    SavedArg
	HasRestartArg bool
	// CompatRobustList is the head of the robust list a 32-bit task registered, which the kernel keeps apart from a native one (its `get_robust_list` reports only that), so the supervisor takes it from the call that registered it; zero when none.  The new image of an exec has none.
	CompatRobustList uintptr
	// ABI is the ABI the thread's syscall in flight entered by: a value only the ptrace backend knows the meaning of, kept for the registers it reads at the stops between that entry and its exit, which say nothing of it themselves.
	ABI uint8
	// SavedNr is the guest's syscall number, where the supervisor has the kernel run another for the duration of one (zero otherwise).
	SavedNr uint64

	// OnExit is run with the result of the syscall in flight when it is done, once: what the supervisor has to take back if the kernel does not do what it was set up for (nil if there is none).
	OnExit func(result int64)

	// PendingSentOne is the guest's sendmmsg vector, while a sendmsg of its first entry stands in for it (zero otherwise).
	PendingSentOne uintptr

	// PendingSiginfo is the guest siginfo_t that an rt_sigtimedwait in flight will fill in (zero otherwise).
	PendingSiginfo uintptr

	// PendingPID is set while a syscall that reports a task ID somewhere the supervisor must translate is in flight (nil otherwise).
	PendingPID *PendingPID

	// PendingRecv lists the guest msghdr addresses of a receive in flight, whose credential messages are translated at the exit stop.
	PendingRecv []uintptr

	// PendingOpenUTS is the UTS namespace that the open in flight is of, when it is of /proc/PID/ns/uts: the descriptor that it makes names it.
	PendingOpenUTS *UTSNamespace

	// PendingUnshare holds the flags of an unshare in flight, to be mirrored if the kernel carries it out (zero otherwise).
	PendingUnshare uint64

	// CloneNewUTS is set while a clone that asked for a UTS namespace is in flight: the kernel is not given the flag, so the event of the new task's creation, which reads the flags from the registers, adds it back.
	CloneNewUTS bool

	// ChildTID, when set, is the CLONE_CHILD_SETTID word to overwrite with the virtual TID at this new task's first stop.
	ChildTID uintptr

	exitRequested bool
	WatchdogTs    atomic.Int64
}

// SetExitRequested marks that B_pid should exit its loop.
func (t *TracedThread) SetExitRequested() { t.exitRequested = true }

// ClearPendingOpenState drops the record of an open in flight.
func (t *TracedThread) ClearPendingOpenState() {
	t.PendingOpenRecord = false
	t.PendingOpenVFSPath = ""
	t.PendingOpenDirCursor = 0
	t.PendingOpenPathOnly = false
	t.PendingOpenUTS = nil
	t.PendingOpenHold.Release()
	t.PendingOpenHold = nil
}

// StageWrite queues one (addr, data) guest-memory write for the syscall exit stop.
func (t *TracedThread) StageWrite(addr uintptr, data []byte) {
	t.PendingWrites = append(t.PendingWrites, pendingWrite{Addr: addr, Data: data})
}

// ExitRequested reports whether B_pid should stop.
func (t *TracedThread) ExitRequested() bool { return t.exitRequested }

// PendingPID locates a task ID the kernel is about to report: at Addr in guest memory, or in the return value when Addr is zero.  Group says it is a process group or session ID, which the kernel reports as the ID of the leader: one that is no supervised task (the group the supervisor itself started in) reads as the initial process's, as in a container, whose init leads its own group, instead of as zero.
type PendingPID struct {
	Addr  uintptr
	Group bool
	// Owner says that the ID is the owner of a descriptor's signals, which is a group where the structure at TypeAddr (an f_owner_ex) says it is one.
	Owner    bool
	TypeAddr uintptr
}

// PendingExec is what the supervisor must know of the image an execve will run.
type PendingExec struct {
	Path string // the program's virtual path, for the SUID/SGID transition ("" if it has none)
	Exe  string // what the process's link to its executable must lead to, where the host's would be wrong in the guest's view ("" otherwise)
	Comm string // the task name the guest path implies, where the kernel will have taken a different one ("" otherwise)
}

// ExecRetry is an execve to run in place of one the kernel refused (ENOEXEC) for a program that no registered emulator takes: the emulator, with its arguments, put in guest-visible scratch memory ahead of time, so that running it again is only a matter of pointing the call's arguments at them.
type ExecRetry struct {
	PathArg int     // the argument that holds the program's path: 0 for execve, 1 for execveat
	Path    uintptr // the emulator's path, as the kernel is to find it
	Argv    uintptr // its argument vector
	Exec    PendingExec
}

// ProgramDescriptor is a descriptor of the guest's that the supervisor made for it to run a program from, and the file it is a description of (the device and inode that tell it from another file that has taken its number).
type ProgramDescriptor struct {
	FD       int32
	Dev, Ino uint64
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

	fs  *fsContext // shared under CLONE_FS (guarded by mu)
	exe string     // see PendingExec.Exe (leaders only)

	uts *UTSNamespace // the task's own, as the kernel's is: shared with its parent's unless CLONE_NEWUTS or unshare made another (guarded by mu); [Simulation.AddProcess] gives the initial process the root

	// the file the process runs, by the device and inode the guest sees it with, for ETXTBSY (leaders only)
	exeDev, exeIno uint64
	exeFile        bool
	ended          bool        // the host kernel has reported its end, which is before it is retired (leaders only)
	threadEnded    atomic.Bool // the same for a thread: the kernel has begun to end it (threads only)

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
		fs:          &fsContext{},
		thread:      &TracedThread{},
		dumpable:    1,
		isInit:      true,
	}
	ns.register(vpid, p)
	return p
}

// NewChildProcess creates a forked or cloned child process (a new thread group).  forker is the task that called; cloneFlags are the guest's clone(2) flags, or zero for fork and vfork.  The child gets its own copy of the credentials and resource limits; the fd table is shared only under CLONE_FILES, and the working directory only under CLONE_FS.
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
		fs:          inheritFS(forker, cloneFlags),
		exe:         forker.Exe(),
		uts:         inheritUTS(forker, cloneFlags),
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

// Creds returns this process's virtual credential set (shared across CLONE_THREAD).
func (p *Process) Creds() *SharedCreds { return p.creds }

// VirtualGroups returns a copy of the supplementary group list.
func (p *Process) VirtualGroups() []uint32 { return p.creds.Groups() }

// GetFD returns the fd table entry for a guest fd.
func (p *Process) GetFD(fd VirtualFD) (FDEntry, bool) { return p.fds.Get(fd) }

// SetFD stores an fd table entry.
func (p *Process) SetFD(fd VirtualFD, e FDEntry) { p.fds.Set(fd, e) }

// DeleteFD removes an fd from the table (close).
func (p *Process) DeleteFD(fd VirtualFD) { p.fds.Delete(fd) }

// Exe returns what the process's link to its executable must lead to in the guest's view ("" where the host's link is right).
func (p *Process) Exe() string {
	l := p.Leader()
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.exe
}

// ExeFile is the device and inode (as the guest sees them) of the file that the process runs, which no one may open for writing while it does; ok is false if it has none, as it is for a process that has ended.
func (p *Process) ExeFile() (dev, ino uint64, ok bool) {
	l := p.Leader()
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.exeDev, l.exeIno, l.exeFile && !l.ended
}

// MarkEnded records that the host kernel has reported the end of p's process: it runs no file from then on, though it stays in the tables until its goroutine has retired it (see [Simulation.RemoveProcess]), and its parent, which the kernel wakes at that report, may ask about it in between.  A lookup in the tables that is answered from them alone, as the kernel would answer for a process that is gone, is to treat it as gone ([Process.Ended]).  For a thread it is the thread that ends, at its exit event, which the kernel reaches before it wakes whoever joins the thread, and the process goes on.
func (p *Process) MarkEnded() {
	if p.leader != nil {
		p.threadEnded.Store(true)
		return
	}
	l := p.Leader()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ended = true
}

// Ended reports whether the end of p's process has been reported by the host kernel, which is before the process is retired from the tables.
func (p *Process) Ended() bool {
	if p.threadEnded.Load() {
		return true
	}
	l := p.Leader()
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.ended
}

// SetExeFile records [Process.ExeFile] for p's process; ok is false for none.
func (p *Process) SetExeFile(dev, ino uint64, ok bool) {
	l := p.Leader()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.exeDev, l.exeIno, l.exeFile = dev, ino, ok
}

// SetExe records [Process.Exe] for p's process.
func (p *Process) SetExe(v string) {
	l := p.Leader()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.exe = v
}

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

// NewThreadEntry creates a Process entry for a CLONE_THREAD sibling with its own virtual TID.  It shares the thread group's process-wide state; the fd table is shared only under CLONE_FILES, and the working directory only under CLONE_FS.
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
		fs:          inheritFS(sibling, cloneFlags),
		uts:         inheritUTS(sibling, cloneFlags),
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
