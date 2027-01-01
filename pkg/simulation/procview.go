package simulation

import (
	"github.com/values-conflict/simulacra/pkg/proc"
	"github.com/values-conflict/simulacra/pkg/vfs"
)

// PIDNamespace is the PID namespace the task is in.
func (p *Process) PIDNamespace() *PIDNamespace { return p.pidNS }

// ProcView is the /proc of the task's PID namespace: the tasks in it, by the IDs the guest has for them.  It is nil where the guest's IDs are the host's (--pid=host), and the host's /proc is its own.
func (p *Process) ProcView() vfs.ProcView {
	if p.pidNS == nil || p.pidNS.identity {
		return nil
	}
	return procView{p.pidNS}
}

// procView is the tasks of one PID namespace as its /proc lists them.
type procView struct{ ns *PIDNamespace }

// Task is the task the virtual ID names, if it is in the namespace and has not ended.
func (v procView) Task(id int) (vfs.ProcTask, bool) {
	p, ok := v.ns.Lookup(VirtualPID(id))
	if !ok || p.Ended() {
		return vfs.ProcTask{}, false
	}
	c := p.Creds().Snapshot()
	return vfs.ProcTask{ID: id, Group: int(p.Leader().VirtualPID()), Host: p.hostPID, UID: c.EUID, GID: c.EGID}, true
}

// Groups lists the thread groups of the namespace by the ID of their leaders.
func (v procView) Groups() []int {
	var ids []int
	for _, p := range v.ns.Tasks() { // in the order of the IDs
		if p.leader == nil && !p.Ended() {
			ids = append(ids, int(p.virtualTID))
		}
	}
	return ids
}

// Threads lists the threads of the thread group, leader included, by their IDs.
func (v procView) Threads(group int) []int {
	var ids []int
	for _, p := range v.ns.Tasks() {
		if int(p.Leader().VirtualPID()) == group && !p.Ended() {
			ids = append(ids, int(p.virtualTID))
		}
	}
	return ids
}

// ProcTask is what the files of /proc say of the task that the supervisor knows the guest's values of: its IDs in the namespace, its identity and its capabilities.  The process group and session, which the kernel keeps, and whether the reader is the task, are for the caller to fill in.
func (p *Process) ProcTask() proc.Task {
	c := p.creds.Snapshot()
	return proc.Task{
		ID:         int(p.virtualTID),
		Group:      int(p.Leader().VirtualPID()),
		Parent:     int(p.VirtualPPID()),
		UID:        [4]uint32{c.RUID, c.EUID, c.SUID, c.FsUID},
		GID:        [4]uint32{c.RGID, c.EGID, c.SGID, c.FsGID},
		Groups:     c.Groups,
		Caps:       proc.Caps{Inheritable: uint64(c.Caps.Inheritable), Permitted: uint64(c.Caps.Permitted), Effective: uint64(c.Caps.Effective), Bounding: uint64(c.Caps.Bounding), Ambient: uint64(c.Caps.Ambient)},
		NoNewPrivs: c.NoNewPrivs,
	}
}
