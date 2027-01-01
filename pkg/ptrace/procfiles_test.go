//go:build linux

package ptrace

import (
	"fmt"
	"os"
	"slices"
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
