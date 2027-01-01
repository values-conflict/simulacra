package simulation

import "slices"

// PendingWait is the state a wait4 or waitid passthrough carries from its syscall-entry stop to its exit stop.
type PendingWait struct {
	// Nr is the syscall number (wait4 or waitid).
	Nr uintptr
	// InfoAddr is the guest address of waitid's siginfo_t (zero for wait4, or when the guest passed NULL).
	InfoAddr uintptr
}

// waitableChild is one forked child that has not been reaped yet.
type waitableChild struct {
	vpid       VirtualPID
	parentTGID int // host TGID of the thread group allowed to reap it
}

// addWaitable records a new child.  A reused host PID replaces whatever stale entry held it.
func (ns *PIDNamespace) addWaitable(hostPID int, vpid VirtualPID, parentTGID int) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	if old, ok := ns.waitByHost[hostPID]; ok {
		delete(ns.waitByVirtual, old.vpid)
		delete(ns.zombies, old.vpid)
	}
	ns.waitByHost[hostPID] = waitableChild{vpid: vpid, parentTGID: parentTGID}
	ns.waitByVirtual[vpid] = hostPID
}

// WaitableHostPID translates a virtual PID naming a not-yet-reaped child into its host PID.
func (ns *PIDNamespace) WaitableHostPID(vpid VirtualPID) (int, bool) {
	ns.mu.RLock()
	defer ns.mu.RUnlock()
	hostPID, ok := ns.waitByVirtual[vpid]
	return hostPID, ok
}

// WaitableVirtualPID translates the host PID of a not-yet-reaped child into its virtual PID.
func (ns *PIDNamespace) WaitableVirtualPID(hostPID int) (VirtualPID, bool) {
	ns.mu.RLock()
	defer ns.mu.RUnlock()
	c, ok := ns.waitByHost[hostPID]
	return c.vpid, ok
}

// Reaped forgets a child once its parent has reaped it.
func (ns *PIDNamespace) Reaped(hostPID int) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	if c, ok := ns.waitByHost[hostPID]; ok {
		delete(ns.waitByVirtual, c.vpid)
		delete(ns.zombies, c.vpid)
		delete(ns.waitByHost, hostPID)
	}
}

// moveWaitableChildren hands every child of an exiting thread group to the thread group that adopts them (zombies included).  With no adopter (newTGID zero) they are forgotten: no guest can reap them afterwards.
func (ns *PIDNamespace) moveWaitableChildren(oldTGID, newTGID int) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	for hostPID, c := range ns.waitByHost {
		if c.parentTGID != oldTGID {
			continue
		}
		if newTGID == 0 {
			delete(ns.waitByVirtual, c.vpid)
			delete(ns.zombies, c.vpid)
			delete(ns.waitByHost, hostPID)
			continue
		}
		c.parentTGID = newTGID
		ns.waitByHost[hostPID] = c
	}
}

// KeepZombie notes that p, a process that has ended and left the tables, is still there for its parent to reap, so that /proc has it as the kernel does until then.  A process that the guest has reaped already, or that no guest can reap (its parent is gone and no one adopted it), is not kept; a kept one is forgotten when the guest reaps it, and when its ID goes to another child.
func (ns *PIDNamespace) KeepZombie(p *Process) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	if _, ok := ns.waitByVirtual[p.VirtualPID()]; ok {
		ns.zombies[p.VirtualPID()] = p
	}
}

// Zombie is the process that the virtual ID names, if it has ended and its parent has not reaped it.
func (ns *PIDNamespace) Zombie(vpid VirtualPID) (*Process, bool) {
	ns.mu.RLock()
	defer ns.mu.RUnlock()
	p, ok := ns.zombies[vpid]
	return p, ok
}

// Zombies lists the processes that have ended and that their parents have not reaped, in the order of their IDs.
func (ns *PIDNamespace) Zombies() []*Process {
	ns.mu.RLock()
	out := make([]*Process, 0, len(ns.zombies))
	for _, p := range ns.zombies {
		out = append(out, p)
	}
	ns.mu.RUnlock()
	slices.SortFunc(out, func(a, b *Process) int { return int(a.VirtualPID()) - int(b.VirtualPID()) })
	return out
}

// reparentZombies gives the processes that have ended and are not reaped, of a process that is going, to the one that adopts its children: a zombie is no child that the process has in its list any more, and its parent is the process that adopts it as any other child's is.
func (ns *PIDNamespace) reparentZombies(from, to *Process) {
	for _, z := range ns.Zombies() {
		z.mu.Lock()
		if z.parent == from {
			z.parent = to
		}
		z.mu.Unlock()
	}
}
