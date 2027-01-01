package simulation

import "os"

// Config holds all construction-time settings for a [Simulation].  Pass to [NewSimulation]; the zero value produces a simulation with sensible defaults.
type Config struct {
	// ForceCaps, if it is not nil, is what the supervisor is taken to have of the host's capabilities, in place of what the host says: for tests of what is done where the supervisor has one, and where it does not.
	ForceCaps *RuntimeCaps

	// TmpfsBackend is what each type=tmpfs mount that the supervisor makes is kept in: the zero value, [TmpfsBackendAuto], is the first of the kernel's own tmpfs (`mount`), a directory on the host's (`directory`), and the in-memory tree (`builtin`) that the host allows and that can hold what the mount asks for ([TmpfsBackendEnv] picks one for every mount that this leaves to auto).  A backend that is asked for and is not there is an error from [NewSimulation].  A tmpfs that a guest mounts is the tree.
	TmpfsBackend TmpfsBackend

	// TmpfsDirs are the directories that a tmpfs mount's backing is looked for in (the first that is a tmpfs, and that programs run from, is used for a directory; the first that takes one is used for a real mount), in place of $TMPDIR and /tmp, which they are when this is empty ([TmpfsDirsEnv] has them in the environment).
	TmpfsDirs []string

	// InMemory adds a position-independent writable tmpfs as the topmost dst=/ overlay layer.  At most one InMemory layer is permitted per simulation; [NewSimulation] returns an error if it is set more than once.
	InMemory bool

	// ReadOnly sets the default mount access mode.  When true, mounts without an explicit [MountSpec.ReadOnly] value are read-only.  The zero value (false) makes mounts writable by default.
	ReadOnly bool

	// Mounts is the ordered list of filesystem mounts applied at simulation start.  Declaration order is the overlay stack order within each destination: earlier entries are lower layers.  Use [BindMount] and [TmpfsMount] to construct entries, and [Config.AddOverlay] for the common case of layering a host path over the root.
	Mounts []MountSpec

	// VirtualUID and VirtualGID are the virtual UID and GID presented to guest processes.  The zero value (0/0) presents as root.
	VirtualUID uint32
	VirtualGID uint32

	// SupplementaryGroups is the list of supplementary GIDs presented to guest processes.  The zero value is an empty list (no supplementary groups).  Full implementation in Phase 2.
	SupplementaryGroups []uint32

	// CgroupMode sets the cgroup hierarchy presented to guests.  The zero value is [CgroupV2].  [CgroupVirtual] is not user-selectable and causes [NewSimulation] to return an error.
	CgroupMode CgroupMode

	// KernelVer is the virtual kernel version returned by uname.  The zero value causes [NewSimulation] to auto-detect from the host kernel.
	KernelVer KernelVersion

	// Hostname and Domainname are the initial values seeded into the root UTS namespace at [NewSimulation] time.  Empty string inherits from the host for Hostname (the host's own name as it is when the guest asks, not as it was at the start) and defaults to "(none)" for Domainname (not the host NIS domain).  Each is at most [UTSNameMax] bytes, with no NUL.
	Hostname   string
	Domainname string

	// CapAdd and CapDrop are the capabilities (names, as `--cap-add` and `--cap-drop` take them: with or without CAP_, in either case, and ALL for every one) that the initial process has more or less of than a default one, which is every capability for virtual root and none, with a full bounding set, for any other user.  They are errors if a name is not a capability, if one is in both, or if one is given with ALL for the same flag, which says it already.
	CapAdd  []string
	CapDrop []string

	// NoNewPrivileges makes the initial process, and every process that it makes, one that an exec gives no more than it has: the set-user-ID and set-group-ID bits of a file change nothing, and the capabilities of the new image are within the old.
	NoNewPrivileges bool

	// UnameMachine is the machine field in uname responses.  An empty string leaves what the kernel says of the guest, which is the host's machine, or the 32-bit one that a 32-bit program of a 64-bit ARM host is given (`armv8l`).  At most [UTSNameMax] bytes, with no NUL.
	UnameMachine string

	// UnknownSyscall sets the policy for syscalls without an explicit handler.  The zero value is [UnknownSyscallPassthroughLog].
	UnknownSyscall UnknownSyscallPolicy

	// PIDHost configures host-passthrough PID namespace (--pid=host).  When true, RootPIDNS is an identity namespace: virtual and host PIDs coincide and no PID is translated.
	PIDHost bool

	// Environ is the base guest process environment.  The zero value (nil) produces an empty environment -- the guest does not inherit the supervisor's environment.  The CLI layer sets Environ = os.Environ() unless --env-clear is given.
	Environ []string

	// AbstractSockets sets the policy for abstract Unix socket names.  The zero value is [AbstractSocketIsolateLog].  Full implementation in Phase 8.
	AbstractSockets AbstractSocketPolicy

	// Time sets the virtual CLOCK_REALTIME epoch as an RFC3339 absolute time or a relative offset (eg "+1h", "-30m").  An empty string uses the real wall clock.  Full implementation in Phase 6.
	Time string

	// TimeMode sets the time virtualisation mode.  The zero value is [TimeModeRunning].
	TimeMode TimeMode

	// Plugins is the plugin registry for the simulation.  Nil means no plugins are registered.
	Plugins *PluginRegistry

	// MemAccessBackend selects how the supervisor reads/writes guest process memory.  The zero value is [MemAccessAuto].
	MemAccessBackend MemAccessBackend

	// Ulimits are initial resource limits for the guest, overriding those inherited from the supervisor's environment.
	Ulimits []UlimitEntry

	// Signals, when set, carries signals the embedding process has received, which are proxied to the initial guest process while the simulation runs.  Keyboard and window signals that the controlling terminal has already sent that process itself are not repeated.  The zero value proxies none.
	Signals <-chan os.Signal

	// Workdir is the guest's initial working directory as a VIRTUAL path (the --workdir flag).  The empty string (default) leaves the host working directory in place.  Resolved through the VFS at exec time; a path that does not resolve is kept as named, with a warning, and getcwd answers ENOENT as it does for a directory that was removed.
	Workdir string

	// TODO ExtraOptions -- escape hatch for plugin-contributed construction-time options; no concrete use case yet
}

// AddOverlay appends a bind-mount overlay of the host path at dst=/ to c.Mounts, equivalent to the --overlay CLI flag.
func (c *Config) AddOverlay(path string) {
	c.Mounts = append(c.Mounts, BindMount(path, "/").AsOverlay())
}

// MountSpec is a user-facing filesystem mount specification.  Use [BindMount] or [TmpfsMount] to construct a MountSpec and the fluent methods [MountSpec.AsOverlay], [MountSpec.RO], and [MountSpec.RW] to set options.  Full VFS enforcement in Phase 2-4.
type MountSpec struct {
	// Type is the mount type: "bind", "tmpfs", or a registered plugin name.
	Type string

	// Source is the host path for bind mounts and overlay lower layers.  Empty for tmpfs.
	Source string

	// Destination is the virtual path in the guest filesystem.
	Destination string

	// ReadOnly, when non-nil, overrides the [Config.ReadOnly] default for this mount.  Nil defers to Config.ReadOnly; &true enforces read-only; &false enforces read-write regardless of Config.ReadOnly.
	ReadOnly *bool

	// Overlay, when true, layers this mount on top of what already exists at Destination.  When false, this mount replaces the VFS subtree at Destination entirely.
	Overlay bool

	// Residual controls per-mount Residual inode metadata tracking.  The zero value [ResidualModeDefault] applies the type-appropriate default (bind→on, tmpfs→off).  Full implementation in Phase 2-4.
	Residual ResidualMode

	// NoSUID, NoExec, NoDev, NoAtime, NoDirAtime, and Relatime are the standard Linux mount flags.  All default to false (permissive).  The first three are enforced on every mount type; the access time options are for tmpfs mounts (phase 3), and a bind mount that asks for one is refused.
	NoSUID     bool
	NoExec     bool
	NoDev      bool
	NoAtime    bool
	NoDirAtime bool
	Relatime   bool

	// Size, Mode, UID, and GID are the options of a tmpfs mount.  Size is the most bytes its regular files may hold together (`size=`; zero for no limit).  Mode is the permissions of its root directory (`mode=`; nil for 01777, as the kernel's tmpfs has it), and UID and GID its owner (`uid=` and `gid=`; nil for root).  They are for type=tmpfs and refused on any other type.
	Size int64
	// Inodes is the most files it may have (`nr_inodes=`; zero for no limit, which is half the host's memory in pages in what it reports).
	Inodes   int64
	Mode     *uint32
	UID, GID *uint32
	// Mpol and Huge are the memory policy and the huge page policy of a tmpfs (`mpol=`, `huge=`), which only the kernel's own tmpfs can hold: a mount that has either is an error where the supervisor cannot mount one.
	Mpol, Huge string

	// Extra holds plugin-specific options not consumed by the supervisor.  Bare flags from --mount (eg ",foo") map to {"foo": ""}; key=value options map to {"key": "value"}.  Ignored for type=bind and type=tmpfs.
	Extra map[string]string
}

// BindMount returns a [MountSpec] for a bind mount from host path src to guest path dst.
func BindMount(src, dst string) MountSpec {
	return MountSpec{Type: "bind", Source: src, Destination: dst}
}

// TmpfsMount returns a [MountSpec] for a tmpfs at the guest path dst.
func TmpfsMount(dst string) MountSpec {
	return MountSpec{Type: "tmpfs", Destination: dst}
}

// WithSize returns a copy of m with the tmpfs size limit set to n bytes.
func (m MountSpec) WithSize(n int64) MountSpec { m.Size = n; return m }

// WithInodes returns a copy of m with the tmpfs limit of files set to n.
func (m MountSpec) WithInodes(n int64) MountSpec { m.Inodes = n; return m }

// WithMode returns a copy of m with the tmpfs root directory's permissions set to mode.
func (m MountSpec) WithMode(mode uint32) MountSpec { m.Mode = &mode; return m }

// WithOwner returns a copy of m with the tmpfs root directory's owner set to uid and gid.
func (m MountSpec) WithOwner(uid, gid uint32) MountSpec { m.UID, m.GID = &uid, &gid; return m }

// AsOverlay returns a copy of m with Overlay set to true.
func (m MountSpec) AsOverlay() MountSpec { m.Overlay = true; return m }

// RO returns a copy of m with ReadOnly set to &true, overriding the [Config.ReadOnly] default for this mount.
func (m MountSpec) RO() MountSpec { v := true; m.ReadOnly = &v; return m }

// RW returns a copy of m with ReadOnly set to &false, overriding the [Config.ReadOnly] default for this mount.
func (m MountSpec) RW() MountSpec { v := false; m.ReadOnly = &v; return m }
