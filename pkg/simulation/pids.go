package simulation

// Identity reports whether virtual and host IDs coincide (--pid=host).  Handlers translate unconditionally; the identity namespace is what makes that correct there.
func (ns *PIDNamespace) Identity() bool { return ns.identity }

// Assign returns the virtual ID for a new task whose kernel thread ID is hostTID: the next free virtual PID, or hostTID itself in an identity namespace.
func (ns *PIDNamespace) Assign(hostTID int) (VirtualPID, error) {
	if ns.identity {
		return VirtualPID(hostTID), nil
	}
	return ns.AllocPID()
}

// HostTID translates the virtual ID of a live task, or of an exited child still awaiting its parent's wait, into a host thread ID.  An identity namespace translates any positive ID, supervised or not.
func (ns *PIDNamespace) HostTID(vid VirtualPID) (int, bool) {
	if ns.identity {
		return int(vid), vid > 0
	}
	if p, ok := ns.Lookup(vid); ok {
		return p.hostPID, true
	}
	return ns.WaitableHostPID(vid)
}

// VirtualID translates a host thread ID into its virtual ID.  Tasks that have exited remain translatable (until the host reuses the ID), because their signals can arrive late.
func (ns *PIDNamespace) VirtualID(hostTID int) (VirtualPID, bool) {
	if ns.identity {
		return VirtualPID(hostTID), hostTID > 0
	}
	ns.mu.RLock()
	defer ns.mu.RUnlock()
	vid, ok := ns.seen[hostTID]
	return vid, ok
}
