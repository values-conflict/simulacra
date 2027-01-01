package simulation

import "syscall"

// AddProcess registers a process in Simulation.Processes.  Protected by mu.
func (s *Simulation) AddProcess(hostPID int, proc *Process) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Processes[hostPID] = proc
	if proc.isInit {
		s.init = proc
	}
	proc.mu.Lock()
	defer proc.mu.Unlock()
	if proc.uts == nil { // the initial process: the others were made with their parents' namespaces
		proc.uts = s.RootUTSNS
	}
}

// LoadProcess returns the Process for hostPID.
func (s *Simulation) LoadProcess(hostPID int) (*Process, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.Processes[hostPID]
	return p, ok
}

// Leaders returns a snapshot of the live processes (thread group leaders).
func (s *Simulation) Leaders() []*Process {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Process, 0, len(s.Processes))
	for _, p := range s.Processes {
		out = append(out, p)
	}
	return out
}

// SetInitAdoptsOrphans records that the initial process has been made the host kernel's child subreaper, so the virtual process tree should hand it orphans too.
func (s *Simulation) SetInitAdoptsOrphans() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initAdoptsOrphans = true
}

// reaperFor returns the process that inherits proc's children: the nearest ancestor the guest declared a child subreaper, else the initial process when it adopts orphans, else nil.  Callers hold s.mu.
func (s *Simulation) reaperFor(proc *Process) *Process {
	if proc == s.init {
		return nil
	}
	for a := proc.Parent(); a != nil; a = a.Parent() {
		if a.Subreaper() {
			return a
		}
	}
	if s.initAdoptsOrphans {
		return s.init
	}
	return nil
}

// RemoveProcess removes a process on exit, reparents its children, and accumulates rusage on the parent.
func (s *Simulation) RemoveProcess(hostPID int, proc *Process, rusage syscall.Rusage) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.Processes, hostPID)
	reaper := s.reaperFor(proc)
	reaperTGID := 0
	if reaper != nil {
		reaperTGID = reaper.hostTGID
	}

	proc.mu.Lock()
	children := proc.children
	proc.children = nil
	parent := proc.parent
	proc.mu.Unlock()
	for _, child := range children {
		child.mu.Lock()
		child.parent = reaper
		child.mu.Unlock()
	}
	if reaper != nil {
		reaper.mu.Lock()
		reaper.children = append(reaper.children, children...)
		reaper.mu.Unlock()
	}

	if proc.pidNS != nil {
		proc.pidNS.unregister(proc.VirtualPID())
		proc.pidNS.moveWaitableChildren(proc.hostTGID, reaperTGID)
		proc.pidNS.reparentZombies(proc, reaper)
	}

	if parent != nil {
		parent.mu.Lock()
		accRusage(&parent.childRusage, rusage)
		parent.children = removeProcess(parent.children, proc)
		parent.mu.Unlock()
	}
}

// Unshare mirrors an unshare(2) the kernel carried out: p stops sharing the state flags name, which are the clone(2) ones.
func (s *Simulation) Unshare(p *Process, flags uint64) {
	if flags&cloneFiles != 0 {
		s.UnshareFDs(p)
	}
	if flags&cloneFS != 0 {
		p.unshareFS()
	}
	if flags&cloneNewUTS != 0 {
		p.unshareUTS()
	}
}

// RemoveThread releases the virtual TID of an exited CLONE_THREAD sibling.
func (s *Simulation) RemoveThread(thread *Process) {
	thread.pidNS.unregister(thread.virtualTID)
}

// ProcessCount returns the number of live guest processes.
func (s *Simulation) ProcessCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.Processes)
}

// LookupByVirtualTID returns the task (process or thread) whose virtual TID is tid, or nil.
func (s *Simulation) LookupByVirtualTID(tid VirtualPID) *Process {
	p, ok := s.RootPIDNS.Lookup(tid)
	if ok {
		return p
	}
	return nil
}

func accRusage(dst *syscall.Rusage, src syscall.Rusage) {
	dst.Utime.Sec += src.Utime.Sec
	dst.Utime.Usec += src.Utime.Usec
	dst.Stime.Sec += src.Stime.Sec
	dst.Stime.Usec += src.Stime.Usec
	dst.Maxrss += src.Maxrss
	dst.Minflt += src.Minflt
	dst.Majflt += src.Majflt
	dst.Inblock += src.Inblock
	dst.Oublock += src.Oublock
	dst.Nvcsw += src.Nvcsw
	dst.Nivcsw += src.Nivcsw
}

func removeProcess(children []*Process, p *Process) []*Process {
	for i, c := range children {
		if c == p {
			return append(children[:i], children[i+1:]...)
		}
	}
	return children
}
