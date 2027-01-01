// Package simulation defines the Simulation type and the virtual kernel state it manages: PID namespaces, mount namespaces, network, cgroups, and time.  All goroutines servicing guest syscalls hold a *Simulation.
package simulation

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/vfs"
)

// VirtualPID is a PID as seen by processes inside a virtual PID namespace. The same real process has a different VirtualPID in each ancestor namespace.  Typed as int32 to match Linux pid_t.
type VirtualPID int32

// InitVirtualPID is the virtual PID of the initial process.
const InitVirtualPID VirtualPID = 1

// VirtualFD is a file descriptor number as seen by a guest process.  Distinct from the real host fd number.
type VirtualFD int

// KernelVersion represents a Linux kernel version for virtual kernel feature gating.  Used exclusively for the virtual kernel presented to guests -- not for host capability detection.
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
	// CgroupVirtual is an internal runtime fallback when the supervisor cannot write host cgroup.subtree_control (EPERM).  Not user-selectable; [NewSimulation] returns an error if [Config.CgroupMode] is [CgroupVirtual].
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
	// UnknownSyscallPassthroughLog logs and passes through to the real kernel (default).
	UnknownSyscallPassthroughLog UnknownSyscallPolicy = iota
	// UnknownSyscallEnosysLog logs the syscall and returns ENOSYS.
	UnknownSyscallEnosysLog
	// UnknownSyscallEnosys returns ENOSYS without logging.
	UnknownSyscallEnosys
	// UnknownSyscallPassthrough passes through silently.
	UnknownSyscallPassthrough
)

// MemAccessBackend selects how the supervisor reads/writes guest process memory (register values are always set via PTRACE_SETREGS -- this only governs bulk data transfer).
type MemAccessBackend int

const (
	// MemAccessAuto probes once, lazily, whether process_vm_readv/writev actually work on this host and uses them if so; falls back to /proc/PID/mem otherwise (default).  The fallback decision is logged once at info level; see [MemAccessProcfs] for the explicit, silent equivalent.
	MemAccessAuto MemAccessBackend = iota
	// MemAccessProcessVM forces process_vm_readv/writev.  NewSimulation does not validate host support for this (that would require a live syscall probe at construction time); an unsupported host surfaces failures at first use instead of at startup.
	MemAccessProcessVM
	// MemAccessProcfs forces the /proc/PID/mem fallback, bypassing process_vm_readv/writev entirely regardless of host support.  Useful for regression-testing the fallback path on a host where the fast path also works.  Unlike the automatic fallback under [MemAccessAuto], this explicit choice is not logged.
	MemAccessProcfs
)

// ResidualMode controls per-mount Residual inode metadata tracking.
type ResidualMode int

const (
	// ResidualModeDefault applies the type-appropriate default (zero value): bind mounts use ResidualModeOn; tmpfs mounts use ResidualModeOff.
	ResidualModeDefault ResidualMode = iota
	// ResidualModeOn enables Residual tracking, following mount writability.
	ResidualModeOn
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

// MountNamespace holds the virtual mount table for one mount namespace.  Full implementation in Phase 2.
type MountNamespace struct{}

// NetworkNamespace holds the virtual network state for one network namespace.  Full implementation in Phase 8.
type NetworkNamespace struct{}

// IPCNamespace holds virtual SysV IPC and POSIX message queue state.  Full implementation in Phase 9.
type IPCNamespace struct{}

// CgroupNamespace determines the root of the cgroup hierarchy visible to a process.  Full implementation in Phase 7.
type CgroupNamespace struct{}

// TimeNamespace holds CLOCK_MONOTONIC/BOOTTIME offset and virtual CLOCK_REALTIME state.  Full implementation in Phase 6.
type TimeNamespace struct{}

// CgroupNode is a node in the virtual cgroup hierarchy tree.  Full implementation in Phase 7.
type CgroupNode struct{}

// PluginRegistry holds all registered capability handlers (built-in and external).  Full implementation in Phase 11.
type PluginRegistry struct{}

// GapLogger records unhandled syscalls, unrecognised modules, and other gaps.  All entries are emitted regardless of --log-level.
type GapLogger struct{}

// Simulation holds the complete virtual kernel state for one guest environment -- a reference to the Matrix (1999): "there is no spoon." None of the kernel interfaces visible to guest processes are real; they are all served here.
//
// In single-invocation mode this is an in-process pointer.  Daemon mode (future) backs it via a socket, enabling docker exec against a persistent supervisor.
type Simulation struct {
	// Identity -- used for abstract socket mangling and cgroup naming.
	ID string

	// RootUTSNS is the root UTS namespace for this Simulation.
	RootUTSNS *UTSNamespace

	// RootPIDNS is the root PID namespace; an identity namespace under --pid=host.
	RootPIDNS *PIDNamespace

	// Processes maps host PID to Process. Protected by mu.
	Processes map[int]*Process

	// LoadedModules tracks modules loaded via finit_module.
	LoadedModules map[string]struct{}

	// VFS is the virtual filesystem: the mount table, overlay layers, Residuals, and the synthetic /dev.
	VFS *vfs.VirtualFS

	// Caps is what the supervisor has of the host's capabilities.
	Caps RuntimeCaps

	// dirCursors holds merged/synthetic directory cursors (key = cursor uint64, value = *dirCursor).
	dirCursors sync.Map

	// nextDirCursorKey allocates dir-cursor keys.
	nextDirCursorKey atomic.Uint64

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

	// CgroupMode is the runtime cgroup mode; may be overridden to CgroupVirtual if the supervisor cannot write host cgroup.subtree_control.
	CgroupMode CgroupMode

	// requestedCgroupMode is the user-requested mode, never changed after init.
	requestedCgroupMode CgroupMode

	// CgroupWritable is true when /sys/fs/cgroup is read-write.
	CgroupWritable bool

	// RootTimeNS is the root virtual time namespace.
	RootTimeNS *TimeNamespace

	// TimeMode governs virtual CLOCK_REALTIME behaviour.  Read-only after init.
	TimeMode TimeMode

	// VirtualUID and VirtualGID are the virtual UID/GID presented to guest processes.
	VirtualUID uint32
	VirtualGID uint32

	// SupplementaryGroups is the virtual supplementary group set (getgroups).
	SupplementaryGroups []uint32

	// KernelVer is the virtual kernel version returned by uname. Read-only after init.
	KernelVer KernelVersion

	// InitialCaps are the capabilities of the initial guest process, as [Config.CapAdd] and [Config.CapDrop] and the virtual identity made them. Read-only after init.
	InitialCaps Capabilities

	// NoNewPrivileges is [Config.NoNewPrivileges]. Read-only after init.
	NoNewPrivileges bool

	// UnameMachine is the machine field in uname responses. Read-only after init. An empty string leaves what the kernel says (Config.UnameMachine).
	UnameMachine string

	// UnknownSyscall is the policy for syscalls without an explicit handler.
	UnknownSyscall UnknownSyscallPolicy

	// Plugins is the plugin registry. Read-only after init.
	Plugins *PluginRegistry

	// MemAccessBackend selects how the supervisor reads/writes guest process memory. Read-only after init.
	MemAccessBackend MemAccessBackend

	// Ulimits are the initial guest resource limits (Config.Ulimits). Read-only after init.
	Ulimits []UlimitEntry

	// Signals carries the signals to proxy to the initial guest process (Config.Signals). Read-only after init.
	Signals <-chan os.Signal

	// init is the initial guest process; initAdoptsOrphans is set once it is the host kernel's child subreaper. Protected by mu.
	init              *Process
	initAdoptsOrphans bool

	// GapLog records unhandled syscalls and other gaps for operator review.
	GapLog *GapLogger

	// Environ is the base guest process environment.  Nil means no environment (not inherit); callers that want to inherit set this to os.Environ().
	Environ []string

	// Workdir is the guest's initial working directory as a VIRTUAL path (Config.Workdir, the --workdir flag).  Empty means the host working directory is used as-is.
	Workdir string

	// Mounts is the declared mount table (Config.Mounts), retained for host-path reverse-lookups such as the initial cwd mapping.
	Mounts []MountSpec

	// nextNSID is an atomic counter for virtual namespace inode numbers.
	nextNSID atomic.Uint64

	// mu protects Processes and any state modified at fork/exit time. Lock order: mu → per-Process mu.
	mu sync.RWMutex
}

// NewSimulation creates a new [Simulation] configured by cfg.  It validates cfg fully, including config consistency and host-path checks; [supervisor.Runtime.Run] performs all irreversible resource acquisition (ptrace setup, kernel object allocation, process launch).
func NewSimulation(cfg Config) (*Simulation, error) {
	if cfg.CgroupMode == CgroupVirtual {
		return nil, &invalidOptionError{msg: "CgroupVirtual is not user-selectable; use CgroupV2"}
	}
	for _, u := range cfg.Ulimits {
		if err := u.validate(); err != nil {
			return nil, &invalidOptionError{msg: err.Error()}
		}
	}
	for _, name := range []struct{ what, value string }{{"hostname", cfg.Hostname}, {"domain name", cfg.Domainname}, {"uname machine", cfg.UnameMachine}} {
		if len(name.value) > UTSNameMax || strings.IndexByte(name.value, 0) >= 0 {
			return nil, &invalidOptionError{msg: fmt.Sprintf("the %s must be at most %d bytes, with no NUL: %q", name.what, UTSNameMax, name.value)}
		}
	}
	initialCaps, err := CapabilitiesFor(cfg.VirtualUID == 0, cfg.CapAdd, cfg.CapDrop)
	if err != nil {
		return nil, &invalidOptionError{msg: err.Error()}
	}
	caps := runtimeCaps(cfg)
	vfs, err := buildVFS(cfg, caps, osBackendHost())
	if err != nil {
		return nil, err
	}
	sim := &Simulation{
		VFS:                 vfs,
		Caps:                caps,
		Processes:           make(map[int]*Process),
		LoadedModules:       make(map[string]struct{}),
		GapLog:              &GapLogger{},
		VirtualUID:          cfg.VirtualUID,
		VirtualGID:          cfg.VirtualGID,
		SupplementaryGroups: cfg.SupplementaryGroups,
		CgroupMode:          cfg.CgroupMode,
		requestedCgroupMode: cfg.CgroupMode,
		KernelVer:           cfg.KernelVer,
		UnameMachine:        cfg.UnameMachine,
		InitialCaps:         initialCaps,
		NoNewPrivileges:     cfg.NoNewPrivileges,
		UnknownSyscall:      cfg.UnknownSyscall,
		TimeMode:            cfg.TimeMode,
		Plugins:             cfg.Plugins,
		MemAccessBackend:    cfg.MemAccessBackend,
		Environ:             cfg.Environ,
		Ulimits:             cfg.Ulimits,
		Signals:             cfg.Signals,
		Workdir:             cfg.Workdir,
		Mounts:              cfg.Mounts,
	}
	sim.RootUTSNS = newUTSNamespace(nil)
	sim.RootUTSNS.SetHostname(cfg.Hostname)
	sim.RootUTSNS.SetDomainname(cfg.Domainname)
	sim.nextNSID.Store(1)
	sim.RootPIDNS = newPIDNamespace(sim.nextNSID.Add(1))
	sim.RootPIDNS.identity = cfg.PIDHost
	return sim, nil
}

// Close releases the Simulation's VFS (all layer backends).
func (s *Simulation) Close() {
	if s.VFS != nil {
		if err := s.VFS.Close(); err != nil { // coverage exception: closing a layer never fails today, as pkg/vfs says where it closes them
			slog.Warn("closing the layers failed", "err", err)
		}
	}
}

type invalidOptionError struct{ msg string }

func (e *invalidOptionError) Error() string { return e.msg }

// RunResult is returned by Simulation.Run and runtime.Run in tests.
type RunResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
	// Signal is the signal that killed the initial guest process (zero if it exited); ExitCode is then 128+Signal.
	Signal syscall.Signal
}

// SyscallCtx carries the context for one guest syscall interception. Handlers set Thread.HasPendingRaxRewrite + Thread.PendingRax to override the return value; leave those clear for pure passthrough.  Set Unknown for syscalls that nothing handles or classifies, whatever then becomes of them.
type SyscallCtx struct {
	Ctx        context.Context
	Sim        *Simulation
	Process    *Process
	Thread     *TracedThread
	HostPID    int
	VirtualPID VirtualPID
	Nr         uintptr
	Args       [6]uintptr
	// Unknown, when true, means the syscall is neither handled nor explicitly classified.  The dispatcher logs it per UnknownSyscall policy, whether that policy passes it through or refuses it.
	Unknown  bool
	ReadMem  func(addr uintptr, buf []byte) error
	WriteMem func(addr uintptr, buf []byte) error
}
