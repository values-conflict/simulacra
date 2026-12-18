//go:build linux

package simulation

import (
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestApplyTmpfsData(t *testing.T) {
	const ram = 1 << 30
	tests := []struct {
		data  string
		check func(t *testing.T, ms MountSpec, seen TmpfsSeen)
		fail  bool
	}{
		{data: "", check: func(t *testing.T, ms MountSpec, seen TmpfsSeen) {
			if seen != 0 || ms.Size != 0 {
				t.Errorf("%+v %v", ms, seen)
			}
		}},
		{data: "size=1m", check: func(t *testing.T, ms MountSpec, seen TmpfsSeen) {
			if ms.Size != 1<<20 || seen != SeenSize {
				t.Errorf("%+v %v", ms, seen)
			}
		}},
		{data: "size=100", check: func(t *testing.T, ms MountSpec, seen TmpfsSeen) {
			if ms.Size != 4096 { // a number of pages
				t.Errorf("size = %d, want a page", ms.Size)
			}
		}},
		{data: "size=2G,size=3K", check: func(t *testing.T, ms MountSpec, seen TmpfsSeen) {
			if ms.Size != 4096 { // the last, in pages
				t.Errorf("size = %d, want the last, rounded up to a page", ms.Size)
			}
		}},
		{data: "size=50%", check: func(t *testing.T, ms MountSpec, seen TmpfsSeen) {
			if ms.Size != ram/2 {
				t.Errorf("size = %d, want half of the memory", ms.Size)
			}
		}},
		{data: "size=0", check: func(t *testing.T, ms MountSpec, seen TmpfsSeen) {
			if ms.Size != 0 || seen&SeenSize == 0 {
				t.Errorf("%+v %v: want no limit, and seen", ms, seen)
			}
		}},
		{data: "nr_blocks=3", check: func(t *testing.T, ms MountSpec, seen TmpfsSeen) {
			if ms.Size != 3*4096 || seen != SeenSize {
				t.Errorf("%+v %v", ms, seen)
			}
		}},
		{data: "nr_blocks=1k", check: func(t *testing.T, ms MountSpec, seen TmpfsSeen) {
			if ms.Size != 1024*4096 {
				t.Errorf("size = %d, want 1024 pages", ms.Size)
			}
		}},
		{data: "nr_inodes=2k", check: func(t *testing.T, ms MountSpec, seen TmpfsSeen) {
			if ms.Inodes != 2048 || seen != SeenInodes {
				t.Errorf("%+v %v", ms, seen)
			}
		}},
		{data: "mode=0755,uid=1000,gid=2000", check: func(t *testing.T, ms MountSpec, seen TmpfsSeen) {
			if *ms.Mode != 0o755 || *ms.UID != 1000 || *ms.GID != 2000 || seen != 0 {
				t.Errorf("%+v %v", ms, seen)
			}
		}},
		{data: "mode=177777", check: func(t *testing.T, ms MountSpec, seen TmpfsSeen) {
			if *ms.Mode != 0o7777 { // the permission bits only
				t.Errorf("mode = %o", *ms.Mode)
			}
		}},
		{data: "ro,,rw,ro", check: func(t *testing.T, ms MountSpec, seen TmpfsSeen) {
			if ms.ReadOnly == nil || !*ms.ReadOnly || seen != SeenReadOnly {
				t.Errorf("%+v %v", ms, seen)
			}
		}},
		{data: "sync,dirsync,lazytime,mand,silent,posixacl,noswap", check: func(t *testing.T, ms MountSpec, seen TmpfsSeen) {
			if seen != 0 || ms.Size != 0 {
				t.Errorf("%+v %v", ms, seen)
			}
		}},
		{data: "size", fail: true},
		{data: "size=", fail: true},
		{data: "size=1x", fail: true},
		{data: "size=1KB", fail: true},
		{data: "size=101%", fail: true},
		{data: "size=-1", fail: true},
		{data: "size=99999999999999999999", fail: true},
		{data: "size=9007199254740992E", fail: true},
		{data: "nr_blocks", fail: true},
		{data: "nr_blocks=9223372036854775807", fail: true},
		{data: "nr_inodes=5%", fail: true},
		{data: "nr_inodes", fail: true},
		{data: "mode=9", fail: true},
		{data: "mode", fail: true},
		{data: "uid=x", fail: true},
		{data: "gid=-1", fail: true},
		{data: "gid", fail: true},
		{data: "ro=1", fail: true},
		{data: "mpol=bind", fail: true},
		{data: "huge=never", fail: true},
		{data: "foo=bar", fail: true},
	}
	for _, tt := range tests {
		t.Run(tt.data, func(t *testing.T) {
			var ms MountSpec
			seen, err := ApplyTmpfsData(&ms, tt.data, ram)
			if tt.fail {
				if err != syscall.EINVAL {
					t.Errorf("error = %v, want EINVAL", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tt.check(t, ms, seen)
		})
	}
}

func TestMountFlags(t *testing.T) {
	if got := MountFlags(unix.MS_MGC_VAL | unix.MS_RDONLY); got != unix.MS_RDONLY {
		t.Errorf("MountFlags with the magic = %#x, want the flags", got)
	}
	if got := MountFlags(unix.MS_NOSUID); got != unix.MS_NOSUID {
		t.Errorf("MountFlags = %#x, want them as they are", got)
	}
	var ms MountSpec
	ApplyTmpfsFlags(&ms, 0)
	if ms.ReadOnly != nil || ms.NoSUID || ms.NoDev || ms.NoExec || ms.NoAtime || ms.NoDirAtime || ms.Relatime {
		t.Errorf("no flags set %+v", ms)
	}
	ApplyTmpfsFlags(&ms, unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC|unix.MS_NOATIME|unix.MS_NODIRATIME|unix.MS_RELATIME)
	if ms.ReadOnly == nil || !*ms.ReadOnly || !ms.NoSUID || !ms.NoDev || !ms.NoExec || !ms.NoAtime || !ms.NoDirAtime || !ms.Relatime {
		t.Errorf("the flags set %+v", ms)
	}
}

func TestNewTmpfsMount(t *testing.T) {
	ro := true
	m, err := NewTmpfsMount("/mnt", MountSpec{Size: 8192, Inodes: 4, ReadOnly: &ro, NoSUID: true})
	if err != nil {
		t.Fatal(err)
	}
	if m.SupervisorOwned || m.Target != "/mnt" || len(m.Layers) != 1 || m.Layers[0].Writable || !m.NoSUID || m.NoDev {
		t.Errorf("mount %+v", m)
	}
	tree := m.Layers[0].Mem
	if tree == nil || !tree.Limited() || tree.MaxInodes() != 4 {
		t.Errorf("tree has no limits")
	}
	if _, err := NewTmpfsMount("/mnt", MountSpec{Size: -1}); err == nil {
		t.Error("a negative size made a mount")
	}
	if _, err := NewTmpfsMount("/mnt", MountSpec{Inodes: -1}); err == nil {
		t.Error("a negative number of files made a mount")
	}
}

func TestEachProcessAndFDEntries(t *testing.T) {
	sim, p := newTestParent(t)
	p.SetFD(7, NewPassthroughFDEntry(7, "/x", 0))
	entries := p.FDEntries()
	found := false
	for _, e := range entries {
		found = found || e.VFSPath == "/x"
	}
	if !found || len(entries) != 4 { // 0, 1, 2 and 7
		t.Errorf("FDEntries = %+v", entries)
	}
	if !sim.EachProcess(func(q *Process) bool { return q == p }) {
		t.Error("EachProcess did not find the process")
	}
	if sim.EachProcess(func(*Process) bool { return false }) {
		t.Error("EachProcess says it was stopped, and it was not")
	}
}
