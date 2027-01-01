package simulation

import (
	"slices"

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

// ProcessOrZombie is the process that the virtual ID names, if it is in the namespace: one that runs, or one that has ended and is still there for its parent to reap.  The second is the second result.
func (ns *PIDNamespace) ProcessOrZombie(vpid VirtualPID) (p *Process, zombie, ok bool) {
	if p, ok := ns.Lookup(vpid); ok && !p.Ended() {
		return p, false, true
	}
	p, ok = ns.Zombie(vpid)
	return p, ok, ok
}

// Task is the task the virtual ID names, if it is in the namespace and has not ended, or has ended and its parent has not reaped it.
func (v procView) Task(id int) (vfs.ProcTask, bool) {
	p, zombie, ok := v.ns.ProcessOrZombie(VirtualPID(id))
	if !ok {
		return vfs.ProcTask{}, false
	}
	c := p.Creds().Snapshot()
	return vfs.ProcTask{ID: id, Group: int(p.Leader().VirtualPID()), Host: p.hostPID, UID: c.EUID, GID: c.EGID, Zombie: zombie}, true
}

// Groups lists the thread groups of the namespace by the ID of their leaders.
func (v procView) Groups() []int {
	var ids []int
	for _, p := range v.ns.Tasks() { // in the order of the IDs
		if p.leader == nil && !p.Ended() {
			ids = append(ids, int(p.virtualTID))
		}
	}
	for _, p := range v.ns.Zombies() { // which no longer run, and are listed where their IDs are
		ids = append(ids, int(p.virtualTID))
	}
	slices.Sort(ids)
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

// Link is where the task's link of that name leads: the program it runs, its working directory as it sees it from its root, and its root.
func (v procView) Link(id int, name string) string {
	p, ok := v.ns.Lookup(VirtualPID(id))
	if !ok {
		return ""
	}
	switch name {
	case "exe":
		return p.Exe()
	case "cwd":
		return SeenFromRoot(p.Root(), p.CWD())
	case "root":
		return "/"
	}
	return ""
}

// NS is the number that the namespace of the task has in its link of that name (/proc/PID/ns/uts, pid and pid_for_children), and zero for a namespace that is the host's, which the host's link says.
func (v procView) NS(id int, name string) uint64 {
	p, ok := v.ns.Lookup(VirtualPID(id))
	if !ok {
		return 0
	}
	switch name {
	case "uts":
		return p.UTS().Inode()
	case "pid", "pid_for_children":
		return v.ns.VirtualNSInode
	}
	return 0
}

// FD is the path that the task's descriptor was opened by.
func (v procView) FD(id, fd int) string {
	p, ok := v.ns.Lookup(VirtualPID(id))
	if !ok {
		return ""
	}
	e, ok := p.GetFD(VirtualFD(int32(fd)))
	if !ok {
		return ""
	}
	return e.VFSPath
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
