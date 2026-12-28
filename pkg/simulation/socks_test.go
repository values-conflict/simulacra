package simulation

import (
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// socksSimulation is a simulation that has an initial process, which is the host ID that the test says.
func socksSimulation(t *testing.T, hostPID int) (*Simulation, *Process) {
	t.Helper()
	sim, err := NewSimulation(Config{ReadOnly: true, SupplementaryGroups: []uint32{5, 6}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sim.Close)
	creds := &SharedCreds{}
	creds.VirtualGroups = []uint32{5, 6}
	proc := NewProcess(hostPID, hostPID, 1, sim.RootPIDNS, &SharedRlimits{}, creds)
	sim.AddProcess(hostPID, proc)
	return sim, proc
}

func TestSocksKernelVersionOrder(t *testing.T) {
	v := KernelVersion{6, 8, 4}
	for _, tt := range []struct {
		other   KernelVersion
		atLeast bool
	}{
		{KernelVersion{6, 8, 4}, true},
		{KernelVersion{6, 8, 3}, true},
		{KernelVersion{6, 8, 5}, false},
		{KernelVersion{6, 7, 99}, true},
		{KernelVersion{6, 9, 0}, false},
		{KernelVersion{5, 99, 99}, true},
		{KernelVersion{7, 0, 0}, false},
	} {
		if got := v.AtLeast(tt.other); got != tt.atLeast {
			t.Errorf("%v.AtLeast(%v) = %t, want %t", v, tt.other, got, tt.atLeast)
		}
		if got := v.Before(tt.other); got == tt.atLeast {
			t.Errorf("%v.Before(%v) = %t, want %t", v, tt.other, got, !tt.atLeast)
		}
	}
}

func TestSocksNewSimulationRefusesWhatNoGuestMayAskFor(t *testing.T) {
	_, err := NewSimulation(Config{ReadOnly: true, CgroupMode: CgroupVirtual})
	if err == nil || !strings.Contains(err.Error(), "CgroupVirtual") {
		t.Errorf("a cgroup mode that is the supervisor's own to choose: %v", err)
	}
	_, err = NewSimulation(Config{ReadOnly: true, Ulimits: []UlimitEntry{{Resource: RLIMIT_NOFILE, Soft: 5, Hard: 3}}})
	if err == nil || !strings.Contains(err.Error(), "soft limit exceeds hard limit") {
		t.Errorf("a soft limit above the hard one: %v", err)
	}
	_, err = NewSimulation(Config{ReadOnly: true, Ulimits: []UlimitEntry{{Resource: 99, Soft: 1, Hard: 1}}})
	if err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Errorf("a resource that is none: %v", err)
	}
}

func TestSocksUlimitNamesAndErrors(t *testing.T) {
	if got := UlimitResource(99).String(); got != "unknown(99)" {
		t.Errorf("String of a resource that is none = %q", got)
	}
	if got := UlimitResource(-1).String(); got != "unknown(-1)" {
		t.Errorf("String of a negative resource = %q", got)
	}
	if _, err := ParseUlimit("nofile=1:many"); err == nil || !strings.Contains(err.Error(), "neither a non-negative integer nor -1") {
		t.Errorf("a hard limit that is no number: %v", err)
	}
}

func TestSocksRlimitsOfNoProcess(t *testing.T) {
	var shared *SharedRlimits
	if shared.clone() != nil {
		t.Error("the limits of no one were cloned into some")
	}
	p := &Process{}
	if got := p.GetRlimit(unix.RLIMIT_NOFILE); got != (unix.Rlimit{}) {
		t.Errorf("GetRlimit of a process with none = %+v", got)
	}
	p.SetRlimit(unix.RLIMIT_NOFILE, unix.Rlimit{Cur: 1, Max: 2}) // is no one's to keep
	if got := p.GetRlimit(unix.RLIMIT_NOFILE); got != (unix.Rlimit{}) {
		t.Errorf("a limit was kept for a process that has none: %+v", got)
	}
}

func TestSocksVirtualPIDsRunOut(t *testing.T) {
	ns := newPIDNamespace(1)
	ns.nextPID = VirtualPID(math.MaxInt32)
	if pid, err := ns.AllocPID(); err == nil {
		t.Errorf("AllocPID past the last number = %d, nil", pid)
	}
}

func TestSocksTheTasksOfAProcess(t *testing.T) {
	sim, init := socksSimulation(t, 100)
	if got := init.VirtualGroups(); !slices.Equal(got, []uint32{5, 6}) {
		t.Errorf("VirtualGroups = %v, want the groups the credentials have", got)
	}
	first := NewChildProcess(101, init, 2, 0)
	second := NewChildProcess(102, init, 3, 0)
	sim.AddProcess(101, first)
	sim.AddProcess(102, second)
	children := init.Children()
	if len(children) != 2 || children[0] != first || children[1] != second {
		t.Errorf("Children = %v, want the two that were made", children)
	}
	children[0] = nil // a copy, which is not the process's own list
	if got := init.Children(); got[0] != first {
		t.Error("Children gave the list that the process keeps")
	}
	if got := sim.LookupByVirtualTID(2); got != first {
		t.Errorf("LookupByVirtualTID(2) = %v, want the first child", got)
	}
	if got := sim.LookupByVirtualTID(99); got != nil {
		t.Errorf("LookupByVirtualTID(99) = %v, want none", got)
	}

	// a child that CLONE_PARENT makes is a sibling of the one that made it: the parent's own parent has it, where there is one
	sibling := NewChildProcess(103, first, 4, cloneParent)
	if sibling.Parent() != init {
		t.Errorf("the parent of a child made with CLONE_PARENT is %v, want the grandparent", sibling.Parent())
	}
	again := NewChildProcess(104, init, 5, cloneParent)
	if again.Parent() != init {
		t.Errorf("the parent of the first process's child made with CLONE_PARENT is %v, want the process itself, which has no parent", again.Parent())
	}

	// a process that its parent does not list is not taken from the list
	list := []*Process{first}
	if got := removeProcess(list, second); len(got) != 1 || got[0] != first {
		t.Errorf("removeProcess of one that is not there = %v", got)
	}
	sim.RemoveProcess(102, second, syscall.Rusage{})
	second.mu.Lock()
	second.parent = first // which does not list it
	second.mu.Unlock()
	sim.RemoveProcess(102, second, syscall.Rusage{})
}

// A descriptor that is copied keeps its listing cursor, and one whose cursor is gone has none to keep; a table that is no longer shared holds a reference of its own on each cursor.
func TestSocksCursorsOfCopiedDescriptors(t *testing.T) {
	sim, p := socksSimulation(t, 100)
	key := sim.AllocateDirCursor([]vfs.DirEntry{{Name: "a", Ino: 1, Mode: 0o100644}})
	p.SetFD(7, NewPassthroughFDEntry(7, "/d", key))
	sim.CopyFD(p, 7, 8)
	if e, _ := p.GetFD(8); e.DirCursorKey != key {
		t.Errorf("the copy has cursor %d, want %d", e.DirCursorKey, key)
	}
	// the two descriptors have a reference each, and one is let go
	sim.ReleaseDirCursor(key)
	sim.ReleaseDirCursor(key)
	sim.ReleaseDirCursor(key)
	if sim.DirCursorFor(key) != nil {
		t.Fatal("the cursor is there after every reference was let go")
	}
	sim.CopyFD(p, 7, 9)
	if e, _ := p.GetFD(9); e.DirCursorKey != 0 {
		t.Errorf("a copy of a descriptor whose cursor has gone has cursor %d, want none", e.DirCursorKey)
	}

	// CLONE_FILES, and then unshared: the new table takes its own reference
	live := sim.AllocateDirCursor([]vfs.DirEntry{{Name: "b", Ino: 2, Mode: 0o100644}})
	p.SetFD(10, NewPassthroughFDEntry(10, "/e", live))
	thread := NewThreadEntry(101, p, 2, cloneFiles)
	sim.UnshareFDs(thread)
	sim.ReleaseDirCursor(live) // the table that is p's
	if sim.DirCursorFor(live) == nil {
		t.Error("the cursor went with the one reference that p's table let go, though the unshared table has one")
	}
	sim.ReleaseDirCursor(live)
	if sim.DirCursorFor(live) != nil {
		t.Error("the cursor stayed after both tables let go")
	}
}

func TestSocksDirCursorSeekAndReference(t *testing.T) {
	sim, _ := socksSimulation(t, 100)
	entries := []vfs.DirEntry{{Name: "a", Ino: 1, Mode: 0o100644}, {Name: "b", Ino: 2, Mode: 0o100644}}
	key := sim.AllocateDirCursor(entries)
	c := sim.DirCursorFor(key)
	if !c.Pending() {
		t.Error("a cursor that has not been read has nothing pending")
	}
	if pos, ok := c.Reposition(0, 1); !ok || pos != 0 { // telldir
		t.Errorf("Reposition(0, SEEK_CUR) = %d, %t, want 0, true", pos, ok)
	}
	if _, ok := c.Reposition(1, 1); ok {
		t.Error("a relative seek of the cursor was taken")
	}
	if _, ok := c.Reposition(0, 2); ok {
		t.Error("a seek from the end of the cursor was taken")
	}
	if pos, ok := c.Reposition(5, 0); !ok || pos != math.MaxInt32 { // past the end is the end
		t.Errorf("Reposition(5, SEEK_SET) = %d, %t, want the end", pos, ok)
	}
	if c.Pending() {
		t.Error("a cursor at its end has entries pending")
	}
	if pos, ok := c.Reposition(0, 1); !ok || pos != math.MaxInt32 {
		t.Errorf("Reposition(0, SEEK_CUR) at the end = %d, %t, want the end", pos, ok)
	}

	if sim.DirCursorFor(0) != nil || sim.DirCursorFor(key+100) != nil {
		t.Error("a cursor was found for a key that none has")
	}
	if sim.DirCursorRef(0) || sim.DirCursorRef(key+100) {
		t.Error("a reference was taken of a cursor that none has")
	}
	sim.ReleaseDirCursor(0)
	sim.ReleaseDirCursor(key + 100)

	// a cursor that is being deleted is not taken a reference of, but waited for: it is gone, and so is the answer
	dying := key + 200
	sim.dirCursors.Store(dying, &dirCursor{refCount: 0})
	go func() {
		time.Sleep(20 * time.Millisecond)
		sim.dirCursors.Delete(dying)
	}()
	if sim.DirCursorRef(dying) {
		t.Error("a reference was taken of a cursor that was being deleted")
	}
}

func TestSocksTwoBasesOfOneMount(t *testing.T) {
	dir := t.TempDir()
	_, err := BuildVFS(Config{ReadOnly: true, Mounts: []MountSpec{BindMount(dir, "/mnt"), BindMount(t.TempDir(), "/mnt")}})
	if err == nil || !strings.Contains(err.Error(), "duplicate base mount") {
		t.Errorf("two mounts that are not overlays at one place: %v", err)
	}
}

// A layer with nothing under it, that is what is at a place where only an overlay is mounted, has no base to build.
func TestSocksAnOverlayWithNothingUnderIt(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	v, err := BuildVFS(asHost(Config{ReadOnly: true, Mounts: []MountSpec{BindMount(dir, "/over").AsOverlay()}}))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close() //nolint:errcheck
	if _, err := v.Resolve("/etc", vfs.ResolveOpts{Follow: true}); err != nil {
		t.Errorf("the host's own tree is gone: %v", err)
	}
}

// A writable layer on top that does not exist is made, and one that cannot be is an error that says so.
func TestSocksTheUpperLayerThatCannotBeMade(t *testing.T) {
	_, err := BuildVFS(asHost(Config{Mounts: []MountSpec{BindMount("/proc/no-such-process/upper", "/").AsOverlay()}}))
	if err == nil || !strings.Contains(err.Error(), "make the upper layer") {
		t.Errorf("an upper layer that cannot be made: %v", err)
	}
}
