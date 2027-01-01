//go:build linux

package ptrace

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/proc"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// The file of a task is made from the host's file of the task, as the guest that reads it sees it, and is not there for a task that the namespace does not have, one that has ended (its number is in the tables until it is retired), or a host file that is gone.
func TestProcFileData(t *testing.T) {
	sim, parent := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	ctx := socksCtx(sim, parent, 0)
	file := func(name string, id int, path string) *vfs.ProcFile {
		return &vfs.ProcFile{Name: name, Path: path, Task: vfs.ProcTask{ID: id}}
	}
	self := int(parent.VirtualTID())
	status := fmt.Sprintf("/proc/%d/status", os.Getpid())

	data, errno := s.procFileData(ctx, file("status", self, status))
	if errno != 0 || !strings.Contains(string(data), fmt.Sprintf("\nPid:\t%d\n", self)) {
		t.Errorf("status = %d, %q, want the guest's ID", errno, data)
	}
	data, errno = s.procFileData(ctx, file("stat", self, fmt.Sprintf("/proc/%d/stat", os.Getpid())))
	if errno != 0 || !strings.HasPrefix(string(data), fmt.Sprintf("%d (", self)) {
		t.Errorf("stat = %d, %q, want it to begin with the guest's ID", errno, data)
	}

	if _, errno := s.procFileData(ctx, file("status", 4242, status)); errno != syscall.ENOENT {
		t.Errorf("status of a task that is not in the namespace = %d, want ENOENT", errno)
	}
	if _, errno := s.procFileData(ctx, file("status", self, "/proc/0/status")); errno != syscall.ENOENT {
		t.Errorf("status with no file of the host's = %d, want ENOENT", errno)
	}

	vpid, _ := sim.RootPIDNS.Assign(socksGone(t))
	child := simulation.NewChildProcess(socksGone(t), parent, vpid, 0)
	sim.AddProcess(child.HostPID(), child)
	if _, errno := s.procFileData(ctx, file("status", int(vpid), status)); errno != 0 {
		t.Errorf("status of a child that is there = %d", errno)
	}
	child.MarkEnded()
	if _, errno := s.procFileData(ctx, file("status", int(vpid), status)); errno != syscall.ENOENT {
		t.Errorf("status of a child that has ended = %d, want ENOENT", errno)
	}
}

// A group or session that the host names is the guest's number for it where a supervised task leads it, the initial process where none does, and none where the host has none.
func TestVirtualGroup(t *testing.T) {
	sim, parent := newTestProc(t, os.Getpid())
	ns := sim.RootPIDNS
	if got := virtualGroup(ns, parent.HostPID()); got != int(parent.VirtualPID()) {
		t.Errorf("a group that a task leads = %d, want its virtual ID %d", got, parent.VirtualPID())
	}
	if got := virtualGroup(ns, socksGone(t)); got != int(simulation.InitVirtualPID) {
		t.Errorf("a group that no task leads = %d, want the initial process's", got)
	}
	for _, none := range []int{0, -1} {
		if got := virtualGroup(ns, none); got != 0 {
			t.Errorf("virtualGroup(%d) = %d, want 0", none, got)
		}
	}
}

// The VFS names the files of the system that the supervisor writes, and each has a generator: what it makes is the guest's, and the names of its UTS namespace are those of the reader's own.
func TestSystemFilesAreMade(t *testing.T) {
	for _, name := range vfs.ProcSystemFiles() {
		if systemFiles[name] == nil {
			t.Errorf("/proc/%s is the supervisor's and has no generator", name)
		}
	}
	if len(systemFiles) != len(vfs.ProcSystemFiles()) {
		t.Errorf("%d generators for %d files", len(systemFiles), len(vfs.ProcSystemFiles()))
	}
	sim, parent := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	ctx := socksCtx(sim, parent, 0)
	parent.UTS().SetHostname("spoon")
	parent.UTS().SetDomainname("matrix")
	for name, want := range map[string]string{
		"sys/kernel/hostname": "spoon\n", "sys/kernel/domainname": "matrix\n", "cmdline": "BOOT_IMAGE=/vmlinuz\n",
	} {
		if got, errno := s.procFileData(ctx, &vfs.ProcFile{Name: name, System: true}); errno != 0 || string(got) != want {
			t.Errorf("%s = %q, %d, want %q", name, got, errno, want)
		}
	}
	if got, errno := s.procFileData(ctx, &vfs.ProcFile{Name: "filesystems", System: true}); errno != 0 || !strings.Contains(string(got), "nodev\ttmpfs\n") {
		t.Errorf("filesystems = %q, %d", got, errno)
	}
}

// The mounts of a task are those of the simulation, each after the one it is on, with the parent of each the mount whose point is the longest above its own, the flags the mounts have, and the types that the filesystems are: what the host has mounted that the simulation has not is no part of them.
func TestMountTable(t *testing.T) {
	sim, err := simulation.NewSimulation(simulation.Config{ReadOnly: true, Mounts: []simulation.MountSpec{simulation.TmpfsMount("/mnt").WithMode(0o755)}})
	if err != nil {
		t.Fatal(err)
	}
	defer sim.Close()
	task := simulation.NewProcess(os.Getpid(), os.Getpid(), 1, sim.RootPIDNS, &simulation.SharedRlimits{}, &simulation.SharedCreds{})
	s := &supervisor{sim: sim}
	table := s.mountTable(sim, task)

	byPoint := map[string]int{}
	seen := map[int]bool{0: true}
	for i, m := range table {
		byPoint[m.Point] = i
		if !seen[m.Parent] {
			t.Errorf("%s is listed before the mount %d that it is on", m.Point, m.Parent)
		}
		seen[m.ID] = true
		if m.Dev == "" || m.Root != "/" || m.FSType == "" || m.Source == "" {
			t.Errorf("%+v is not a whole mount", m)
		}
	}
	point := func(p string) proc.Mount {
		i, ok := byPoint[p]
		if !ok {
			t.Fatalf("no mount at %s in %+v", p, table)
		}
		return table[i]
	}
	if root := point("/"); root.Parent != 0 {
		t.Errorf("the root is on mount %d, want none", root.Parent)
	}
	if got, want := point("/dev/shm").Parent, point("/dev").ID; got != want {
		t.Errorf("/dev/shm is on %d, want /dev's %d", got, want)
	}
	if got, want := point("/proc/sys").Parent, point("/proc").ID; got != want {
		t.Errorf("/proc/sys is on %d, want /proc's %d", got, want)
	}
	if m := point("/mnt"); m.FSType != "tmpfs" || m.Source != "tmpfs" || m.Parent != point("/").ID {
		t.Errorf("/mnt = %+v, want a tmpfs on the root", m)
	}
	if m := point("/proc/sys"); m.FSType != "proc" || !m.ReadOnly || !m.NoSUID || !m.NoDev || !m.NoExec {
		t.Errorf("/proc/sys = %+v, want a read-only proc mount that allows nothing", m)
	}
	if m := point("/dev"); m.FSType != "devtmpfs" || m.ReadOnly {
		t.Errorf("/dev = %+v, want a devtmpfs that is written", m)
	}
	if _, listed := byPoint["/sys"]; listed {
		t.Error("/sys, which the host has mounted and the simulation has not, is listed")
	}

	// a task whose root is below the others' points sees only what is under it, from it
	under := simulation.NewProcess(os.Getpid()+1, os.Getpid()+1, 2, sim.RootPIDNS, &simulation.SharedRlimits{}, &simulation.SharedCreds{})
	under.SetRoot("/proc")
	var seenFromProc []string
	for _, m := range s.mountTable(sim, under) {
		seenFromProc = append(seenFromProc, m.Point)
	}
	if !slices.Contains(seenFromProc, "/") || !slices.Contains(seenFromProc, "/sys") || slices.Contains(seenFromProc, "/mnt") || slices.Contains(seenFromProc, "/dev") {
		t.Errorf("mounts seen from /proc = %v, want the root and /sys of it only", seenFromProc)
	}
}

// A filesystem of the host is named by its magic number, and one that is not known is unknown.
func TestMountNames(t *testing.T) {
	sim, err := simulation.NewSimulation(simulation.Config{ReadOnly: true, InMemory: true})
	if err != nil {
		t.Fatal(err)
	}
	defer sim.Close()
	for _, m := range sim.VFS.Mounts() {
		if m.Target != "/" {
			continue
		}
		if fsType, source := mountNames(m); fsType != "overlay" || source != "overlay" {
			t.Errorf("a root of an in-memory layer over the host's = %s from %s, want an overlay", fsType, source)
		}
	}
	plain, err := simulation.NewSimulation(simulation.Config{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	for _, m := range plain.VFS.Mounts() {
		if m.Target != "/" {
			continue
		}
		want := "unknown"
		var st unix.Statfs_t
		if unix.Statfs("/", &st) == nil && filesystemTypes[uint64(uint32(st.Type))] != "" {
			want = filesystemTypes[uint64(uint32(st.Type))]
		}
		if fsType, source := mountNames(m); fsType != want || source != "none" {
			t.Errorf("the host's root = %s from %s, want %s from nowhere in particular", fsType, source, want)
		}
	}
	if len(filesystemTypes) == 0 || filesystemTypes[0xEF53] != "ext4" {
		t.Error("the table of filesystem types does not name ext4")
	}
	// a filesystem that the table does not know is unknown, and not a guess
	known := filesystemTypes
	filesystemTypes = map[uint64]string{}
	defer func() { filesystemTypes = known }()
	for _, m := range plain.VFS.Mounts() {
		if m.Target == "/" {
			if fsType, source := mountNames(m); fsType != "unknown" || source != "none" {
				t.Errorf("a filesystem that is not in the table = %s from %s, want unknown", fsType, source)
			}
		}
	}
}

// A terminal that a process holds, by its master or by its slave, is one that /dev/pts has for the guests; the host's others, which this test process holds none of, are not; and one that is let go of is not, so that its number, which the host may give to another process, is not left open.
func TestPtySlaves(t *testing.T) {
	sim, _ := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	before := len(s.ptySlaves())

	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skip("no pseudo-terminals:", err)
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Skip("cannot number a pseudo-terminal:", err)
	}
	find := func(number int) (vfs.PtySlave, bool) {
		for _, slave := range s.ptySlaves() {
			if slave.N == number {
				return slave, true
			}
		}
		return vfs.PtySlave{}, false
	}
	slave, ok := find(n)
	if !ok || slave.GID != 5 || slave.UID != 0 { // the process is a root, as newTestProc has it
		t.Fatalf("the terminal of a master that is held = %+v, %v, want it, owned by the holder's user and the tty group", slave, ok)
	}
	if got := len(s.ptySlaves()); got != before+1 {
		t.Errorf("slaves listed = %d, want %d", got, before+1)
	}

	// each descriptor of it says whose it is: the master by what the kernel says of it, the slave by its name
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Skip("cannot unlock:", err)
	}
	opened, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skip("cannot open the slave:", err)
	}
	for name, file := range map[string]*os.File{"master": master, "slave": opened} {
		if got, ok := terminalOf(os.Getpid(), strconv.Itoa(int(file.Fd()))); !ok || got != n {
			t.Errorf("the %s of terminal %d is terminal %d, %v", name, n, got, ok)
		}
	}
	// a terminal whose master is gone is on its way to being given to another process, and is not one to open
	master.Close()
	if _, ok := find(n); ok {
		t.Errorf("terminal %d, whose master is closed, is listed", n)
	}
	if got, ok := terminalOf(os.Getpid(), strconv.Itoa(int(opened.Fd()))); ok {
		t.Errorf("the slave of a terminal whose master is closed is terminal %d", got)
	}
	opened.Close()
	// what is no terminal, or is not a number of one, is none
	if _, ok := terminalOf(os.Getpid(), "0"); ok && os.Getenv("NOT_A_TERMINAL") != "" {
		t.Error("a standard descriptor is not a terminal here")
	}
	for _, fd := range []string{"no-such-fd", "", "-1"} {
		if n, ok := terminalOf(os.Getpid(), fd); ok {
			t.Errorf("descriptor %q is terminal %d", fd, n)
		}
	}
}

// A file that a task has mapped is named as the guest sees it: where a layer holds it, the guest's path; the program that was given to it in a file of memory, its own path, which is not a deleted file to it; and what is none of the guest's, as it was.
func TestMapPath(t *testing.T) {
	dir := t.TempDir()
	sim, err := simulation.NewSimulation(simulation.Config{ReadOnly: true, Mounts: []simulation.MountSpec{simulation.BindMount(dir, "/")}})
	if err != nil {
		t.Fatal(err)
	}
	defer sim.Close()
	task := simulation.NewProcess(os.Getpid(), os.Getpid(), 1, sim.RootPIDNS, &simulation.SharedRlimits{}, &simulation.SharedCreds{})
	s := &supervisor{sim: sim}
	name := s.mapPath(task)
	if got := name(dir + "/lib/libc.so"); got != "/lib/libc.so" {
		t.Errorf("a file of the root = %q", got)
	}
	if got := name("/memfd:simulacra-program (deleted)"); got != "/memfd:simulacra-program (deleted)" {
		t.Errorf("the program in memory, of a task that has none to say = %q, want it as it was", got)
	}
	task.SetExe("/bin/prog")
	for _, in := range []string{"/memfd:simulacra-program (deleted)", "/memfd:simulacra-program"} {
		if got := name(in); got != "/bin/prog" {
			t.Errorf("%s = %q, want the program's own path", in, got)
		}
	}
	for _, in := range []string{"/memfd:simulacra (deleted)", "/nowhere/else"} {
		if got := name(in); got != in {
			t.Errorf("%s = %q, want it as it was: it is none of the guest's", in, got)
		}
	}
}

// The cgroup of a task is at the root of the one hierarchy, whatever the host's says, and is made without reading the host's file.
func TestCgroupOfATask(t *testing.T) {
	sim, parent := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	ctx := socksCtx(sim, parent, 0)
	f := &vfs.ProcFile{Name: "cgroup", Path: "/proc/0/cgroup", Task: vfs.ProcTask{ID: int(parent.VirtualTID())}} // a path that the host has no file at
	if got, errno := s.procFileData(ctx, f); errno != 0 || string(got) != "0::/\n" {
		t.Errorf("cgroup = %q, %d, want the root of the unified hierarchy", got, errno)
	}
}

// A process whose end has been read is a zombie of /proc from that moment, if the kernel still has it, and is none if the kernel does not: the parent that the report woke may look at /proc before the goroutine of the task has retired it, and must find what the kernel would have shown, and not a gap.
func TestReadingTheEndOfAProcessKeepsItAsAZombie(t *testing.T) {
	sim, parent := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	ns := sim.RootPIDNS
	end := func(hostPID int) simulation.VirtualPID {
		t.Helper()
		vpid, _ := ns.Assign(hostPID)
		child := simulation.NewChildProcess(hostPID, parent, vpid, 0)
		sim.AddProcess(hostPID, child)
		if p, zombie, ok := ns.ProcessOrZombie(vpid); !ok || zombie || p != child {
			t.Fatalf("a child that runs = %v, zombie %v, in the view %v", p, zombie, ok)
		}
		s.dispatchStop(stop{pid: hostPID, wstatus: syscall.WaitStatus(0)}) // its goroutine has not seen the report: it is not for any of them here
		return vpid
	}

	kept := end(socksLive(t))
	if p, zombie, ok := ns.ProcessOrZombie(kept); !ok || !zombie || p.VirtualPID() != kept {
		t.Errorf("a process that the kernel has, when its end is read = %v, zombie %v, in the view %v, want a zombie", p, zombie, ok)
	}
	gone := end(socksGone(t))
	if p, zombie, ok := ns.ProcessOrZombie(gone); ok {
		t.Errorf("a process that the kernel no longer has, when its end is read = %v, zombie %v: it is not in /proc", p, zombie)
	}
}
