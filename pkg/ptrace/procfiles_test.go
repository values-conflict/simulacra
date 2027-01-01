//go:build linux

package ptrace

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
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
