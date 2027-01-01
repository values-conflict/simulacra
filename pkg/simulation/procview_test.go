package simulation

import (
	"os"
	"slices"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/vfs"
)

// procTree is a PID namespace of two processes with a thread each: the initial one (ID 1, host 100) and a thread of it (2, host 101), and a child (3, host 102) and a thread of that (4, host 103).
func procTree(t *testing.T) (init, thread, child, childThread *Process) {
	t.Helper()
	_, init = newTestParent(t)
	thread = NewThreadEntry(101, init, 2, 0)
	child = NewChildProcess(102, init, 3, 0)
	childThread = NewThreadEntry(103, child, 4, 0)
	return init, thread, child, childThread
}

// The view of a PID namespace lists its thread groups by their leaders' IDs, each group's threads, and names a task by the ID it has there, with the identity that owns what the kernel has of it.
func TestProcViewListsTheNamespace(t *testing.T) {
	init, thread, child, _ := procTree(t)
	view := init.ProcView()
	if view == nil {
		t.Fatal("a task of a PID namespace has no view of it")
	}
	if got := view.Groups(); !slices.Equal(got, []int{1, 3}) {
		t.Errorf("groups = %v, want the two leaders", got)
	}
	if got := view.Threads(1); !slices.Equal(got, []int{1, 2}) {
		t.Errorf("threads of 1 = %v", got)
	}
	if got := view.Threads(3); !slices.Equal(got, []int{3, 4}) {
		t.Errorf("threads of 3 = %v", got)
	}
	if got := view.Threads(2); got != nil {
		t.Errorf("threads of 2 = %v: a thread leads no group", got)
	}
	want := vfs.ProcTask{ID: 2, Group: 1, Host: 101, UID: 1000}
	if got, ok := view.Task(2); !ok || got != want {
		t.Errorf("task 2 = %+v, %v, want %+v", got, ok, want)
	}
	if _, ok := view.Task(99); ok {
		t.Error("a task that the namespace does not have is in it")
	}
	if thread.PIDNamespace() != init.PIDNamespace() || child.PIDNamespace() != init.PIDNamespace() {
		t.Error("the tasks of one tree are in different namespaces")
	}

	// a process that has ended, and its threads with it, is gone from its directory, though the tables have it until its goroutine retires it
	child.MarkEnded()
	if got := view.Groups(); !slices.Equal(got, []int{1}) {
		t.Errorf("groups after the end of 3 = %v", got)
	}
	for _, id := range []int{3, 4} {
		if _, ok := view.Task(id); ok {
			t.Errorf("task %d, of a process that has ended, is in the view", id)
		}
	}
	if got := view.Threads(3); got != nil {
		t.Errorf("threads of 3 after its end = %v", got)
	}
}

// Under --pid=host the IDs are the host's, and there is no view to translate by.
func TestProcViewIsNoneUnderPIDHost(t *testing.T) {
	sim, err := NewSimulation(Config{ReadOnly: true, PIDHost: true})
	if err != nil {
		t.Fatal(err)
	}
	p := NewProcess(100, 100, 100, sim.RootPIDNS, &SharedRlimits{}, &SharedCreds{})
	if p.ProcView() != nil {
		t.Error("a task of the identity namespace has a view of it")
	}
	if (&Process{}).ProcView() != nil {
		t.Error("a task with no namespace has a view of it")
	}
}

// What the files of /proc say of a task is what the supervisor has of it: its IDs in the namespace, its parent's, its identity, its capabilities.
func TestProcTaskHasTheGuestsValues(t *testing.T) {
	init, _, child, childThread := procTree(t)
	child.creds.VirtualRUID, child.creds.VirtualEUID, child.creds.VirtualSUID, child.creds.VirtualFsUID = 1, 2, 3, 4
	child.creds.VirtualRGID, child.creds.VirtualEGID, child.creds.VirtualSGID, child.creds.VirtualFsGID = 5, 6, 7, 8
	child.creds.VirtualGroups = []uint32{9, 10}
	child.creds.VirtualCaps = Capabilities{Effective: 1, Permitted: 3, Inheritable: 4, Bounding: 7, Ambient: 8}
	child.creds.VirtualNoNewPrivs = true

	task := childThread.ProcTask()
	if task.ID != 4 || task.Group != 3 || task.Parent != 1 {
		t.Errorf("IDs = %d in %d of %d, want 4 in 3 of 1", task.ID, task.Group, task.Parent)
	}
	if task.UID != [4]uint32{1, 2, 3, 4} || task.GID != [4]uint32{5, 6, 7, 8} || !slices.Equal(task.Groups, []uint32{9, 10}) {
		t.Errorf("identity = %v %v %v", task.UID, task.GID, task.Groups)
	}
	if c := task.Caps; c.Effective != 1 || c.Permitted != 3 || c.Inheritable != 4 || c.Bounding != 7 || c.Ambient != 8 || !task.NoNewPrivs {
		t.Errorf("capabilities = %+v, no new privileges %v", c, task.NoNewPrivs)
	}
	if got := init.ProcTask(); got.Parent != 0 || got.ID != 1 || got.Group != 1 {
		t.Errorf("the initial process = %+v, want no parent: its own is the supervisor, which the namespace does not have", got)
	}
}

// The simulation's /proc is the host's, served by the supervisor: it is in the mount table whether or not the user made it, and is the user's own where the user made one of something else.
func TestProcIsAMountOfTheHostsUnlessTheUserMadeOne(t *testing.T) {
	v, err := BuildVFS(asHost(Config{}))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close() //nolint:errcheck
	if m := v.MountForPath("/proc/self/status"); m == nil || m.Target != "/proc" || m.FSType != vfs.FSTypeProc {
		t.Errorf("mount of /proc = %+v, want the supervisor's", m)
	}

	v3, err := BuildVFS(asHost(Config{Mounts: []MountSpec{BindMount("/proc", "/proc").RO()}}))
	if err != nil {
		t.Fatal(err)
	}
	defer v3.Close() //nolint:errcheck
	if m := v3.MountForPath("/proc/x"); m == nil || m.FSType != vfs.FSTypeProc || m.Layers[0].Writable {
		t.Errorf("mount of the host's /proc that the user made = %+v, want the supervisor's kind, read-only as it was made", m)
	}
}

// A thread that has ended is gone from its group without the process being, and a process that has ended takes its threads with it.
func TestProcViewLosesAThreadWhenItEnds(t *testing.T) {
	init, thread, _, _ := procTree(t)
	view := init.ProcView()
	thread.MarkEnded()
	if !thread.Ended() || init.Ended() {
		t.Errorf("ended: thread %v, process %v, want the thread alone", thread.Ended(), init.Ended())
	}
	if _, ok := view.Task(2); ok {
		t.Error("the thread that has ended is in the view")
	}
	if got := view.Threads(1); !slices.Equal(got, []int{1}) {
		t.Errorf("threads of 1 = %v, want the leader alone", got)
	}
	if got := view.Groups(); !slices.Equal(got, []int{1, 3}) {
		t.Errorf("groups = %v: the process goes on", got)
	}
	if _, ok := view.Task(1); !ok {
		t.Error("the process that a thread of it left is gone")
	}
}

// The host's /proc is a mount with a read-only mount below it for each of the directories that a container's /proc has read-only, wherever the host's /proc is mounted; a /proc that the user made of something else has none.
func TestProcHasTheReadOnlyMountsOfAContainer(t *testing.T) {
	v, err := BuildVFS(asHost(Config{Mounts: []MountSpec{BindMount("/proc", "/elsewhere/proc").RO()}}))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close() //nolint:errcheck
	for _, base := range []string{"/proc", "/elsewhere/proc"} {
		if m := v.MountForPath(base + "/self/status"); m == nil || m.Target != base || m.ProcBelow != "" || m.FSType != vfs.FSTypeProc {
			t.Errorf("mount of %s/self = %+v, want the host's /proc there", base, m)
		}
		for _, name := range vfs.ProcReadOnly {
			if _, err := os.Stat("/proc/" + name); err != nil {
				continue
			}
			m := v.MountForPath(base + "/" + name + "/inside")
			if m == nil || m.Target != base+"/"+name || m.ProcBelow != "/"+name || m.FSType != vfs.FSTypeProc || !m.ReadOnly || m.WritableIndex() >= 0 {
				t.Errorf("mount of %s/%s = %+v, want a read-only mount of its own", base, name, m)
			}
		}
	}

}

// The user's own mounts at /proc and below it are theirs: a directory at /proc is the whole of it (and has none of the supervisor's read-only mounts below it, which are for the host's /proc), a tmpfs or a directory below it is an ordinary mount, and one at a directory that would have a read-only mount of the supervisor's instead of it is the user's and not the supervisor's, while its neighbours have theirs.
func TestMountsAtAndBelowProcAreTheUsers(t *testing.T) {
	dir := t.TempDir()

	v, err := BuildVFS(asHost(Config{Mounts: []MountSpec{BindMount(dir, "/proc")}}))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close() //nolint:errcheck
	if m := v.MountForPath("/proc/sys/kernel"); m == nil || m.Target != "/proc" || m.FSType != vfs.FSTypeBind {
		t.Errorf("mount of /proc that the user made = %+v, want theirs alone", m)
	}

	below, err := BuildVFS(asHost(Config{Mounts: []MountSpec{TmpfsMount("/proc/acpi"), BindMount(dir, "/proc/extra"), BindMount(dir, "/proc/sys").RW()}}))
	if err != nil {
		t.Fatal(err)
	}
	defer below.Close() //nolint:errcheck
	if m := below.MountForPath("/proc/acpi/x"); m == nil || m.Target != "/proc/acpi" || m.FSType != vfs.FSTypeTmpfs {
		t.Errorf("tmpfs at /proc/acpi = %+v", m)
	}
	if m := below.MountForPath("/proc/extra/x"); m == nil || m.Target != "/proc/extra" || m.FSType != vfs.FSTypeBind {
		t.Errorf("directory at /proc/extra = %+v", m)
	}
	if m := below.MountForPath("/proc/sys/kernel/hostname"); m == nil || m.Target != "/proc/sys" || m.FSType != vfs.FSTypeBind || m.ProcBelow != "" || m.WritableIndex() < 0 {
		t.Errorf("directory of the user's at /proc/sys = %+v, want theirs and not the supervisor's read-only one", m)
	}
	for _, name := range []string{"irq", "bus", "fs"} {
		if _, err := os.Stat("/proc/" + name); err != nil {
			continue
		}
		if m := below.MountForPath("/proc/" + name + "/x"); m == nil || m.FSType != vfs.FSTypeProc || !m.ReadOnly {
			t.Errorf("/proc/%s = %+v, want the supervisor's read-only mount: the user's mounts are elsewhere", name, m)
		}
	}
	if m := below.MountForPath("/proc/self/status"); m == nil || m.Target != "/proc" || m.FSType != vfs.FSTypeProc {
		t.Errorf("/proc with mounts below it = %+v, want the host's, served", m)
	}

	// deeper than a directory of the supervisor's is the user's, and the rest of it is still the supervisor's
	deeper, err := BuildVFS(asHost(Config{Mounts: []MountSpec{TmpfsMount("/proc/sys/kernel")}}))
	if err != nil {
		t.Fatal(err)
	}
	defer deeper.Close() //nolint:errcheck
	if m := deeper.MountForPath("/proc/sys/kernel/hostname"); m == nil || m.Target != "/proc/sys/kernel" || m.FSType != vfs.FSTypeTmpfs {
		t.Errorf("tmpfs at /proc/sys/kernel = %+v", m)
	}
	if m := deeper.MountForPath("/proc/sys/vm"); m == nil || m.Target != "/proc/sys" || m.FSType != vfs.FSTypeProc || !m.ReadOnly {
		t.Errorf("/proc/sys beside it = %+v, want the supervisor's read-only mount", m)
	}

	// the host's /proc wherever it is bound is treated as the supervisor's own
	for _, at := range []string{"/proc", "/elsewhere/proc"} {
		w, err := BuildVFS(asHost(Config{Mounts: []MountSpec{BindMount("/proc", at).RO()}}))
		if err != nil {
			t.Errorf("host /proc at %s: %v", at, err)
			continue
		}
		if m := w.MountForPath(at + "/self/status"); m == nil || m.FSType != vfs.FSTypeProc {
			t.Errorf("host /proc at %s = %+v, want it served", at, m)
		}
		w.Close() //nolint:errcheck
	}
}

// A task's links lead where the task sees them (the program it runs, its working directory as seen from its root, its root), and its descriptors are named by the paths that they were opened by; what the view has no name for is empty, and the host's link is right.
func TestProcViewLinksAndDescriptors(t *testing.T) {
	init, _, child, _ := procTree(t)
	view := init.ProcView()
	init.exe = "/bin/init"
	init.SetCWD("/work/dir")
	NewThreadEntry(300, init, 5, cloneFS) // made after the directory was set, and sharing it
	child.SetRoot("/work")
	child.SetCWD("/work/inside")
	for _, tc := range []struct {
		id         int
		name, want string
	}{
		{1, "exe", "/bin/init"}, {1, "cwd", "/work/dir"}, {1, "root", "/"},
		{2, "exe", "/bin/init"}, {5, "cwd", "/work/dir"}, // a thread of it: the process's program, and the working directory that it shares
		{3, "cwd", "/inside"}, {3, "exe", ""}, {3, "root", "/"},
		{1, "fd", ""}, {99, "exe", ""},
	} {
		if got := view.Link(tc.id, tc.name); got != tc.want {
			t.Errorf("link %s of %d = %q, want %q", tc.name, tc.id, got, tc.want)
		}
	}
	init.SetFD(7, NewPassthroughFDEntry(7, "/etc/passwd", 0))
	init.SetFD(8, NewPassthroughFDEntry(8, "", 0))
	for _, tc := range []struct {
		id, fd int
		want   string
	}{{1, 7, "/etc/passwd"}, {1, 8, ""}, {1, 9, ""}, {99, 7, ""}} {
		if got := view.FD(tc.id, tc.fd); got != tc.want {
			t.Errorf("descriptor %d of %d = %q, want %q", tc.fd, tc.id, got, tc.want)
		}
	}
}

// A path as a task whose root is another directory sees it: from the root, as the root itself, or as unreachable where it is not under it.
func TestSeenFromRoot(t *testing.T) {
	for _, tc := range []struct{ root, path, want string }{
		{"/", "/a/b", "/a/b"}, {"/x", "/x", "/"}, {"/x", "/x/a", "/a"}, {"/x", "/xy", "(unreachable)/xy"}, {"/x", "/", "(unreachable)/"},
	} {
		if got := SeenFromRoot(tc.root, tc.path); got != tc.want {
			t.Errorf("SeenFromRoot(%q, %q) = %q, want %q", tc.root, tc.path, got, tc.want)
		}
	}
}

// Each namespace has a number of its own, the UTS namespace of a task is the one that it was put in, and the view says the numbers of the two kinds that the guest has and none for the rest.
func TestNamespaceNumbers(t *testing.T) {
	init, _, child, _ := procTree(t)
	view := init.ProcView()
	first := view.NS(1, "uts")
	if first == 0 || first < firstNSInode {
		t.Fatalf("uts number = %d, want one of the range the kernel's are in", first)
	}
	if got := view.NS(3, "uts"); got != first { // a child shares its parent's until it makes its own
		t.Errorf("a child's uts number = %d, want its parent's %d", got, first)
	}
	child.unshareUTS()
	second := view.NS(3, "uts")
	if second == 0 || second == first || view.NS(1, "uts") != first {
		t.Errorf("uts numbers after an unshare = %d and %d, want two that differ", first, second)
	}
	pid := view.NS(1, "pid")
	if pid == 0 || pid == first || view.NS(3, "pid") != pid || view.NS(1, "pid_for_children") != pid || pid != init.PIDNamespace().VirtualNSInode {
		t.Errorf("pid numbers = %d, %d, %d, want one for the namespace", pid, view.NS(3, "pid"), view.NS(1, "pid_for_children"))
	}
	for _, name := range []string{"mnt", "net", "ipc", "user", "cgroup", "time", "nothing"} {
		if got := view.NS(1, name); got != 0 {
			t.Errorf("number of %s = %d, want none: it is the host's", name, got)
		}
	}
	if got := view.NS(99, "uts"); got != 0 {
		t.Errorf("number of a task that is not there = %d", got)
	}
	// joining a namespace puts the task in it, and no other
	init.SetUTS(child.UTS())
	if view.NS(1, "uts") != second || view.NS(3, "uts") != second {
		t.Errorf("after the join, uts numbers = %d and %d, want both %d", view.NS(1, "uts"), view.NS(3, "uts"), second)
	}
	if view.NS(2, "uts") != first { // the thread of it that did not
		t.Errorf("a thread that did not join has %d, want %d", view.NS(2, "uts"), first)
	}
}

// A process that has ended and that its parent has not reaped is a task of the view still, as the kernel has a directory for it: it is listed and named, with the mark that it is a zombie, and it is gone when its parent reaps it, when there is no one to, and when its number goes to another child.  One that is not told to be kept is not there.  A zombie whose parent goes first is the child of whoever adopts its parent's children.
func TestProcViewHasZombies(t *testing.T) {
	sim, init := newTestParent(t)
	sim.SetInitAdoptsOrphans()
	ns := sim.RootPIDNS
	view := init.ProcView()
	end := func(hostPID int, p *Process) {
		t.Helper()
		p.MarkEnded()
		sim.RemoveProcess(hostPID, p, syscall.Rusage{})
	}

	child := NewChildProcess(200, init, 2, 0)
	sim.AddProcess(200, child)
	grandchild := NewChildProcess(300, child, 3, 0)
	sim.AddProcess(300, grandchild)
	end(300, grandchild)
	if _, ok := view.Task(3); ok {
		t.Error("an ended process that nothing kept is in the view")
	}
	ns.KeepZombie(grandchild)
	want := vfs.ProcTask{ID: 3, Group: 3, Host: 300, UID: 1000, Zombie: true}
	if got, ok := view.Task(3); !ok || got != want {
		t.Errorf("task 3 = %+v, %v, want %+v", got, ok, want)
	}
	if got := grandchild.VirtualPPID(); got != 2 {
		t.Fatalf("the parent of the zombie = %d, want 2", got)
	}

	// its parent goes first, and ends too: the zombie is the child of the process that adopts its parent's children, and the parent is a zombie of its own
	end(200, child)
	ns.KeepZombie(child)
	if got := grandchild.VirtualPPID(); got != 1 {
		t.Errorf("the parent of the zombie after its parent ended = %d, want 1", got)
	}
	if got := view.Groups(); !slices.Equal(got, []int{1, 2, 3}) {
		t.Errorf("groups = %v, want the running one and the two zombies", got)
	}
	if got := view.Threads(2); got != nil {
		t.Errorf("threads of a zombie = %v: none of them runs", got)
	}
	if p, zombie, ok := ns.ProcessOrZombie(2); !ok || !zombie || p != child {
		t.Errorf("ProcessOrZombie(2) = %p, %v, %v, want the zombie", p, zombie, ok)
	}
	if p, zombie, ok := ns.ProcessOrZombie(1); !ok || zombie || p != init {
		t.Errorf("ProcessOrZombie(1) = %p, %v, %v, want the running one", p, zombie, ok)
	}
	if _, _, ok := ns.ProcessOrZombie(9); ok {
		t.Error("ProcessOrZombie names a process that there is not")
	}

	// reaped, it is gone
	ns.Reaped(200)
	if _, ok := view.Task(2); ok {
		t.Error("a zombie that its parent reaped is in the view")
	}
	if _, ok := view.Task(3); !ok {
		t.Error("the other zombie went with it")
	}
	ns.Reaped(300)
	if got := view.Groups(); !slices.Equal(got, []int{1}) {
		t.Errorf("groups after both were reaped = %v", got)
	}

	// one that the guest cannot reap any more is not kept, and is dropped where it is left with no parent or its number is given again
	orphan := NewChildProcess(400, init, 4, 0)
	sim.AddProcess(400, orphan)
	end(400, orphan)
	ns.KeepZombie(orphan)
	ns.moveWaitableChildren(init.hostTGID, 0)
	if _, ok := view.Task(4); ok {
		t.Error("a zombie that no one can reap is in the view")
	}
	ns.KeepZombie(orphan)
	if _, ok := ns.Zombie(4); ok {
		t.Error("a process that no one can reap was kept")
	}
	other := NewChildProcess(500, init, 5, 0)
	sim.AddProcess(500, other)
	end(500, other)
	ns.KeepZombie(other)
	ns.addWaitable(500, 6, init.hostTGID) // the host gave 500 to another child
	if _, ok := ns.Zombie(5); ok {
		t.Error("a zombie whose host ID went to another child is in the view")
	}
}
