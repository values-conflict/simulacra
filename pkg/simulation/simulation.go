// Package simulation defines the Simulation type and the virtual kernel state it
// manages: PID namespaces, mount namespaces, network, cgroups, and time.
// All goroutines servicing guest syscalls hold a *Simulation.
package simulation

import (
	"context"
	"syscall"
)

// VirtualPID is a PID as seen by processes inside a virtual PID namespace.
// The same real process has a different VirtualPID in each ancestor namespace.
// Typed as int32 to match Linux pid_t.
type VirtualPID int32

// VirtualFD is a file descriptor number as seen by a guest process.
// Distinct from the real host fd number.
type VirtualFD int

// KernelVersion represents a Linux kernel version for virtual kernel feature gating.
// Used exclusively for the virtual kernel presented to guests -- not for host
// capability detection.
type KernelVersion struct{ Major, Minor, Patch int }

// AtLeast reports whether v is at least o.
func (v KernelVersion) AtLeast(o KernelVersion) bool {
	if v.Major != o.Major {
		return v.Major > o.Major
	}
	if v.Minor != o.Minor {
		return v.Minor > o.Minor
	}
	return v.Patch >= o.Patch
}

// Before reports whether v is strictly before o.
func (v KernelVersion) Before(o KernelVersion) bool { return !v.AtLeast(o) }

// CgroupMode selects the cgroup hierarchy presented to guests.
type CgroupMode int

const (
	// CgroupV2 presents CGROUP2_SUPER_MAGIC (default).
	CgroupV2 CgroupMode = iota
	// CgroupV1 presents TMPFS_MAGIC for /sys/fs/cgroup.
	CgroupV1
	// CgroupHybrid presents cgroupv1 controllers with a cgroupv2 unified subtree.
	CgroupHybrid
	// CgroupVirtual is an internal runtime fallback when the supervisor cannot write
	// host cgroup.subtree_control (EPERM). Not user-selectable via WithCgroupMode;
	// NewSimulation returns an error if a caller supplies it.
	CgroupVirtual
)

// TimeMode governs clock_settime semantics and virtual CLOCK_REALTIME behaviour.
type TimeMode int

const (
	// TimeModeRunning advances the virtual clock at real rate (default).
	TimeModeRunning TimeMode = iota
	// TimeModePaused starts the virtual clock fixed but allows guest mutation.
	TimeModePaused
	// TimeModeStopped freezes the virtual clock; guest clock_settime returns EPERM.
	TimeModeStopped
)

// AbstractSocketPolicy controls how abstract Unix socket names are handled.
type AbstractSocketPolicy int

const (
	// AbstractSocketIsolateLog mangles socket names per-Simulation and logs (default).
	AbstractSocketIsolateLog AbstractSocketPolicy = iota
	// AbstractSocketAllow passes socket names through unchanged.
	AbstractSocketAllow
	// AbstractSocketLog passes through and logs.
	AbstractSocketLog
	// AbstractSocketIsolate mangles names per-Simulation without logging.
	AbstractSocketIsolate
	// AbstractSocketDeny returns EACCES without logging.
	AbstractSocketDeny
	// AbstractSocketDenyLog returns EACCES and logs the attempt (audit mode).
	AbstractSocketDenyLog
)

// UnknownSyscallPolicy controls how syscalls without an explicit handler are handled.
type UnknownSyscallPolicy int

const (
	// UnknownSyscallEnosysLog logs the syscall and returns ENOSYS (default).
	UnknownSyscallEnosysLog UnknownSyscallPolicy = iota
	// UnknownSyscallPassthroughLog logs and passes through to the real kernel.
	UnknownSyscallPassthroughLog
	// UnknownSyscallEnosys returns ENOSYS without logging.
	UnknownSyscallEnosys
	// UnknownSyscallPassthrough passes through silently.
	UnknownSyscallPassthrough
)

// ResidualMode controls per-mount Residual inode metadata tracking.
type ResidualMode int

const (
	// ResidualModeOn enables Residual tracking, following mount writability (default).
	ResidualModeOn ResidualMode = iota
	// ResidualModeOff disables Residual tracking for this mount.
	ResidualModeOff
	// ResidualModeRO forces a read-only Residual regardless of mount mode.
	ResidualModeRO
)

// Action is the default handling policy for a syscall not explicitly serviced.
type Action int

const (
	// ActionPassthrough passes the syscall to the real kernel.
	ActionPassthrough Action = iota
	// ActionLogPassthrough passes through and logs (default).
	ActionLogPassthrough
	// ActionENOSYS returns ENOSYS.
	ActionENOSYS
)

// --- stub types for namespaces and internal structures ---
// Full implementations are distributed to sub-packages beginning in Phase 1.

// PIDNamespace is the virtual PID namespace for one process group.
type PIDNamespace struct{}

// MountNamespace holds the virtual mount table for one mount namespace.
type MountNamespace struct{}

// NetworkNamespace holds the virtual network state for one network namespace.
type NetworkNamespace struct{}

// UTSNamespace holds the per-namespace hostname and domainname.
type UTSNamespace struct{}

// IPCNamespace holds virtual SysV IPC and POSIX message queue state.
type IPCNamespace struct{}

// CgroupNamespace determines the root of the cgroup hierarchy visible to a process.
type CgroupNamespace struct{}

// TimeNamespace holds CLOCK_MONOTONIC/BOOTTIME offset and virtual CLOCK_REALTIME state.
type TimeNamespace struct{}

// CgroupNode is a node in the virtual cgroup hierarchy tree.
type CgroupNode struct{}

// Process represents one guest process in the supervisor's virtual process model.
type Process struct{}

// PluginRegistry holds all registered capability handlers (built-in and external).
type PluginRegistry struct{}

// GapLogger records unhandled syscalls, unrecognised modules, and other gaps.
// All entries are emitted regardless of --log-level.
type GapLogger struct{}

// RemoveProcess clears all deduplication state for virtualPID on process exit.
// Must be called before removing the Process entry from Simulation.Processes.
func (g *GapLogger) RemoveProcess(_ VirtualPID) {}

// tracedThread holds per-guest-thread ptrace state for a B_pid goroutine.
type tracedThread struct{}

// Simulation holds the complete virtual kernel state for one guest environment --
// a reference to the Matrix (1999): "there is no spoon." None of the kernel
// interfaces visible to guest processes are real; they are all served here.
//
// In single-invocation mode this is an in-process pointer. Daemon mode (future)
// backs it via a socket, enabling docker exec against a persistent supervisor.
type Simulation struct {
	// Identity -- used for abstract socket mangling and cgroup naming.
	ID string

	// RootUTSNS is the root UTS namespace for this Simulation.
	RootUTSNS *UTSNamespace

	// RootPIDNS is the root virtual PID namespace.
	// nil means --pid=host passthrough (no virtual PID namespace).
	RootPIDNS *PIDNamespace

	// Processes maps host PID to Process.
	Processes map[int]*Process

	// LoadedModules tracks modules loaded via finit_module.
	LoadedModules map[string]struct{}

	// RootMountNS is the root virtual mount namespace.
	RootMountNS *MountNamespace

	// RootNetNS is the root virtual network namespace.
	RootNetNS *NetworkNamespace

	// RootIPCNS is the root virtual IPC namespace.
	RootIPCNS *IPCNamespace

	// RootCgroupNS is the root virtual cgroup namespace.
	RootCgroupNS *CgroupNamespace

	// CgroupRoot is the root node of the virtual cgroup hierarchy tree.
	CgroupRoot *CgroupNode

	// CgroupMode is the runtime cgroup mode; may be overridden to CgroupVirtual
	// if the supervisor cannot write host cgroup.subtree_control.
	CgroupMode CgroupMode

	// requestedCgroupMode is the user-requested mode, never changed after init.
	// Use this (not CgroupMode) for presentation decisions when CgroupMode has
	// been overridden to CgroupVirtual.
	requestedCgroupMode CgroupMode

	// CgroupWritable is true when /sys/fs/cgroup is read-write. When true, cgroup
	// mkdir/rmdir and cgroup.procs writes are propagated to the real host hierarchy.
	CgroupWritable bool

	// RootTimeNS is the root virtual time namespace.
	RootTimeNS *TimeNamespace

	// TimeMode governs virtual CLOCK_REALTIME behaviour. Read-only after init.
	TimeMode TimeMode

	// timeModeExplicit is true when WithTimeMode was called explicitly.
	// When false, NewSimulation applies the default based on the TimeSpec type.
	timeModeExplicit bool

	// VirtualUID and VirtualGID are the fake UID/GID presented to guest processes.
	VirtualUID uint32
	VirtualGID uint32

	// KernelVer is the virtual kernel version returned by uname. Read-only after init.
	KernelVer KernelVersion

	// UnameMachine is the machine field in uname responses. Read-only after init.
	// An empty string at construction time resolves to the host machine.
	UnameMachine string

	// Hostname and Domainname are config-time initial values used only by
	// NewSimulation to seed RootUTSNS. Do not read after construction.
	Hostname   string
	Domainname string

	// Plugins is the plugin registry. Read-only after init.
	Plugins *PluginRegistry

	// GapLog records unhandled syscalls and other gaps for operator review.
	GapLog *GapLogger
}

// NewSimulation creates a new Simulation configured by opts.
func NewSimulation(opts ...SimulationOption) (*Simulation, error) {
	sim := &Simulation{
		Processes:     make(map[int]*Process),
		LoadedModules: make(map[string]struct{}),
	}
	for _, opt := range opts {
		opt(sim)
	}
	return sim, nil
}

// RunResult is returned by Simulation.Run and runtime.Run in tests.
type RunResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// SyscallCtx carries the context for one guest syscall interception.
// Handlers read arguments from ctx, service the syscall, and write the return value.
// To pass the syscall to the real kernel, set Passthrough = true before returning.
type SyscallCtx struct {
	Ctx        context.Context
	Sim        *Simulation
	Thread     *tracedThread
	HostPID    int
	VirtualPID VirtualPID
	Nr         uintptr
	Args       [6]uintptr
	// Passthrough, when true, causes the dispatcher to resume with PTRACE_SYSCALL
	// rather than PTRACE_SYSEMU, letting the kernel execute the syscall.
	// Handlers must not call SetReturn when setting Passthrough.
	Passthrough bool
	SetReturn   func(ret uintptr, errno syscall.Errno)
	ReadMem     func(addr uintptr, buf []byte) error
	WriteMem    func(addr uintptr, buf []byte) error
}
