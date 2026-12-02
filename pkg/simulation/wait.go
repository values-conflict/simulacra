package simulation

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
			delete(ns.waitByHost, hostPID)
			continue
		}
		c.parentTGID = newTGID
		ns.waitByHost[hostPID] = c
	}
}
