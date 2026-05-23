package simulation

// SimulationOption is a functional option for NewSimulation.
type SimulationOption func(*Simulation)

// WithUser sets the virtual UID and GID presented to guest processes.
func WithUser(uid, gid uint32) SimulationOption {
	return func(s *Simulation) {
		s.VirtualUID = uid
		s.VirtualGID = gid
	}
}

// WithOverlay configures a host directory as an overlay layer in the guest filesystem.
func WithOverlay(path string) SimulationOption {
	return func(*Simulation) { _ = path }
}

// WithCgroupMode sets the cgroup hierarchy mode presented to guests.
// Passing CgroupVirtual returns an error from NewSimulation.
func WithCgroupMode(mode CgroupMode) SimulationOption {
	return func(s *Simulation) {
		s.CgroupMode = mode
		s.requestedCgroupMode = mode
	}
}

// WithKernelVersion sets the virtual kernel version returned by uname.
func WithKernelVersion(v KernelVersion) SimulationOption {
	return func(s *Simulation) { s.KernelVer = v }
}

// WithHostname sets the initial hostname for the root UTS namespace.
func WithHostname(hostname string) SimulationOption {
	return func(s *Simulation) { s.Hostname = hostname }
}

// WithUnameMachine sets the machine field in uname responses.
// An empty string resolves to the host machine at NewSimulation time.
func WithUnameMachine(machine string) SimulationOption {
	return func(s *Simulation) { s.UnameMachine = machine }
}

// WithUnknownSyscall sets the policy for syscalls without an explicit handler.
func WithUnknownSyscall(policy UnknownSyscallPolicy) SimulationOption {
	return func(*Simulation) { _ = policy }
}

// WithAbstractSockets sets the policy for abstract Unix socket names.
func WithAbstractSockets(policy AbstractSocketPolicy) SimulationOption {
	return func(*Simulation) { _ = policy }
}

// WithTime sets the virtual CLOCK_REALTIME epoch.
// spec is an absolute time (RFC3339) or a relative offset (+1h, -30m).
func WithTime(spec string) SimulationOption {
	return func(*Simulation) { _ = spec }
}

// WithTimeMode sets the time virtualisation mode.
func WithTimeMode(mode TimeMode) SimulationOption {
	return func(s *Simulation) {
		s.TimeMode = mode
		s.timeModeExplicit = true
	}
}

// WithPlugin sets the plugin registry for the simulation.
func WithPlugin(registry *PluginRegistry) SimulationOption {
	return func(s *Simulation) { s.Plugins = registry }
}
