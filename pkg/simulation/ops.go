package simulation

import "syscall"

// AddProcess registers a process in Simulation.Processes.  Protected by mu.
func (s *Simulation) AddProcess(hostPID int, proc *Process) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Processes[hostPID] = proc
}

// LoadProcess returns the Process for hostPID.
func (s *Simulation) LoadProcess(hostPID int) (*Process, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.Processes[hostPID]
	return p, ok
}

// RemoveProcess removes a process on exit, reparents its children, and accumulates rusage on the parent.
func (s *Simulation) RemoveProcess(hostPID int, proc *Process, rusage syscall.Rusage) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.Processes, hostPID)
	if proc.pidNS != nil {
		proc.pidNS.unregister(proc.VirtualPID())
	}

	if proc.parent != nil {
		proc.parent.mu.Lock()
		accRusage(&proc.parent.childRusage, rusage)
		proc.parent.children = removeProcess(proc.parent.children, proc)
		proc.parent.mu.Unlock()
	}
}

// ProcessCount returns the number of live guest processes.
func (s *Simulation) ProcessCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.Processes)
}

// LookupByVirtualTID returns the Process whose virtualTID equals tid.  For Phase 1 (single-threaded guests), virtualTID == virtualPID.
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
