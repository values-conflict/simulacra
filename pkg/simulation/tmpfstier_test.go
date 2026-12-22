package simulation

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// fakeHost is a host of which the test says what is a tmpfs, whether a mount is allowed, and what was mounted.  Its directories are real, in the test's own, so that a layer can be made in one; what it says of them is the fake's.
type fakeHost struct {
	t        *testing.T
	fsType   map[string]int64 // statfs type of a directory (a tmpfs's for the ones named; the rest are not)
	flags    map[string]int64 // statfs flags of a directory
	mountErr error
	mounts   []string // "target flags data", in the order they were made
	unmounts []string
	order    []string // "mount" and "unmount", and "remove" for what was taken away, in order
	dirs     []string
}

func newFakeHost(t *testing.T, ndirs int) *fakeHost {
	t.Setenv(TmpfsTierEnv, "") // what the tests of this package set it to is not what these are of
	t.Setenv(TmpfsDirsEnv, "")
	h := &fakeHost{t: t, fsType: map[string]int64{}, flags: map[string]int64{}}
	for i := 0; i < ndirs; i++ {
		h.dirs = append(h.dirs, t.TempDir())
	}
	return h
}

func (h *fakeHost) tmpfs(dir string, noexec bool) {
	h.fsType[dir] = unix.TMPFS_MAGIC
	if noexec {
		h.flags[dir] = unix.ST_NOEXEC
	}
}

func (h *fakeHost) host() tierHost {
	return tierHost{
		statfs: func(path string, st *unix.Statfs_t) error {
			if _, err := os.Stat(path); err != nil {
				return err
			}
			set(&st.Type, h.fsType[path]) // int64 on a 64-bit machine, and int32 on a 32-bit one
			set(&st.Flags, h.flags[path])
			return nil
		},
		mount: func(source, target, fstype string, flags uintptr, data string) error {
			if h.mountErr != nil {
				return h.mountErr
			}
			h.mounts = append(h.mounts, strings.Join([]string{filepath.Base(target), fstype, data}, " "))
			h.order = append(h.order, "mount")
			return nil
		},
		unmount: func(target string, flags int) error {
			if flags != unix.MNT_DETACH {
				h.t.Errorf("unmount of %s with flags %#x, want MNT_DETACH", target, flags)
			}
			h.unmounts = append(h.unmounts, filepath.Base(target))
			h.order = append(h.order, "unmount")
			return nil
		},
		mkdirTemp: os.MkdirTemp,
		tmpdirs:   func() []string { return h.dirs },
	}
}

// set stores v in a field whose width the machine says.
func set[T int32 | int64](field *T, v int64) { *field = T(v) }

func sysAdmin() RuntimeCaps {
	return RuntimeCaps{HasSysAdmin: true, Effective: 1 << unix.CAP_SYS_ADMIN}
}

func TestParseTmpfsTier(t *testing.T) {
	for in, want := range map[string]TmpfsTier{"": TmpfsTierAuto, "auto": TmpfsTierAuto, "1": TmpfsTierMount, "Mount": TmpfsTierMount, "2": TmpfsTierDirectory, "directory": TmpfsTierDirectory, "3": TmpfsTierMemory, "memory": TmpfsTierMemory} {
		got, err := ParseTmpfsTier(in)
		if err != nil || got != want {
			t.Errorf("ParseTmpfsTier(%q) = %v, %v; want %v", in, got, err, want)
		}
		if got.String() == "" {
			t.Errorf("%d has no name", got)
		}
	}
	if _, err := ParseTmpfsTier("4"); err == nil || !strings.Contains(err.Error(), "no such tmpfs tier") {
		t.Errorf("ParseTmpfsTier(4) = %v", err)
	}
	if TmpfsTierAuto.String() != "auto" || TmpfsTierMount.String() != "mount" || TmpfsTierDirectory.String() != "directory" || TmpfsTierMemory.String() != "memory" {
		t.Error("the names of the tiers are not the ones that ParseTmpfsTier takes")
	}
}

func TestMountData(t *testing.T) {
	ms := TmpfsMount("/t").WithSize(4096).WithInodes(100).WithMode(0o700).WithOwner(5, 6)
	if got := mountData(&ms); got != "size=4096,nr_inodes=100" {
		t.Errorf("mountData = %q: the owner and the mode of the root are the Residual's, and not the kernel's", got)
	}
	ms.Mpol, ms.Huge = "interleave:0-3", "never"
	if got := mountData(&ms); got != "size=4096,nr_inodes=100,mpol=interleave:0-3,huge=never" {
		t.Errorf("mountData = %q", got)
	}
	if got := mountData(&MountSpec{}); got != "" {
		t.Errorf("mountData of no options = %q", got)
	}
}

func TestTmpfsTierChoice(t *testing.T) {
	big := TmpfsMount("/t").WithSize(1 << 20)
	plain := TmpfsMount("/t")
	for _, tt := range []struct {
		name    string
		caps    RuntimeCaps
		setup   func(h *fakeHost)
		spec    MountSpec
		forced  TmpfsTier
		want    TmpfsTier
		wantErr string
		why     string // a part of what is logged as the reason
	}{
		{name: "nothing of the host's: the tree", spec: plain, want: TmpfsTierMemory, why: "no tmpfs of the host's"},
		{name: "a tmpfs that programs run from: a directory", spec: plain, setup: func(h *fakeHost) { h.tmpfs(h.dirs[0], false) }, want: TmpfsTierDirectory, why: "is a tmpfs"},
		{name: "a tmpfs that they do not run from is not one for a tree that programs are in", spec: plain, setup: func(h *fakeHost) { h.tmpfs(h.dirs[0], true) }, want: TmpfsTierMemory, why: "programs do not run from"},
		{name: "unless the mount is noexec itself", spec: func() MountSpec { s := plain; s.NoExec = true; return s }(), setup: func(h *fakeHost) { h.tmpfs(h.dirs[0], true) }, want: TmpfsTierDirectory},
		{name: "a tmpfs that programs run from is the second one, over a first that they do not", spec: plain, setup: func(h *fakeHost) { h.tmpfs(h.dirs[0], true); h.tmpfs(h.dirs[1], false) }, want: TmpfsTierDirectory},
		{name: "a directory cannot hold a limit", spec: big, setup: func(h *fakeHost) { h.tmpfs(h.dirs[0], false) }, want: TmpfsTierMemory, why: "limit"},
		{name: "nor a limit of inodes", spec: TmpfsMount("/t").WithInodes(10), setup: func(h *fakeHost) { h.tmpfs(h.dirs[0], false) }, want: TmpfsTierMemory},
		{name: "a real mount where it is allowed", caps: sysAdmin(), spec: plain, want: TmpfsTierMount, why: "can be mounted"},
		{name: "and for a limit, which the kernel holds", caps: sysAdmin(), spec: big, want: TmpfsTierMount},
		{name: "a mount that the host refuses, though the supervisor has the capability: a directory", caps: sysAdmin(), spec: plain, setup: func(h *fakeHost) { h.mountErr = syscall.EPERM; h.tmpfs(h.dirs[0], false) }, want: TmpfsTierDirectory, why: "refused"},
		{name: "and the tree if there is none", caps: sysAdmin(), spec: plain, setup: func(h *fakeHost) { h.mountErr = syscall.EPERM }, want: TmpfsTierMemory},
		{name: "mpol needs the mount", caps: sysAdmin(), spec: func() MountSpec { s := plain; s.Mpol = "bind:0"; return s }(), want: TmpfsTierMount},
		{name: "and is an error where there is none", spec: func() MountSpec { s := plain; s.Huge = "never"; return s }(), setup: func(h *fakeHost) { h.tmpfs(h.dirs[0], false) }, wantErr: "huge= on type=tmpfs requires a real tmpfs mount"},
		{name: "mpol is named when it is the one", spec: func() MountSpec { s := plain; s.Mpol = "default"; return s }(), wantErr: "mpol= on type=tmpfs requires"},
		{name: "memory asked for", caps: sysAdmin(), spec: plain, forced: TmpfsTierMemory, want: TmpfsTierMemory, why: "asked for"},
		{name: "memory asked for does not hold an mpol", caps: sysAdmin(), spec: func() MountSpec { s := plain; s.Mpol = "default"; return s }(), forced: TmpfsTierMemory, wantErr: "the in-memory tree was asked for"},
		{name: "a mount asked for", caps: sysAdmin(), spec: plain, forced: TmpfsTierMount, want: TmpfsTierMount},
		{name: "a mount asked for that is not there is an error, so that a run that means to test it does not test another", spec: plain, forced: TmpfsTierMount, wantErr: "was asked for and is not available: the supervisor does not have CAP_SYS_ADMIN"},
		{name: "a directory asked for takes a tmpfs that programs do not run from", spec: plain, forced: TmpfsTierDirectory, setup: func(h *fakeHost) { h.tmpfs(h.dirs[0], true) }, want: TmpfsTierDirectory, why: "that programs do not run from"},
		{name: "a directory asked for holds no limit, and that is the tree and not an error (every run has a /dev/shm of 64 MiB)", spec: big, forced: TmpfsTierDirectory, setup: func(h *fakeHost) { h.tmpfs(h.dirs[0], false) }, want: TmpfsTierMemory},
		{name: "a directory asked for that is not there is an error", spec: plain, forced: TmpfsTierDirectory, wantErr: "was asked for and is not available"},
		{name: "a directory asked for does not hold an mpol", spec: func() MountSpec { s := plain; s.Huge = "always"; return s }(), forced: TmpfsTierDirectory, setup: func(h *fakeHost) { h.tmpfs(h.dirs[0], false) }, wantErr: "huge= on type=tmpfs requires"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newFakeHost(t, 2)
			if tt.setup != nil {
				tt.setup(h)
			}
			v := vfs.New()
			defer v.Close() //nolint:errcheck
			b, err := newTmpfsBacking(Config{TmpfsTier: tt.forced}, tt.caps, v, h.host())
			if err != nil {
				t.Fatal(err)
			}
			got, why, err := b.choose(&tt.spec)
			switch {
			case tt.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("choose = %v, %v, %v; want the error %q", got, why, err, tt.wantErr)
				}
			case err != nil:
				t.Fatalf("choose: %v", err)
			case got != tt.want:
				t.Fatalf("choose = %v (%s), want %v", got, why, tt.want)
			case !strings.Contains(why, tt.why):
				t.Errorf("the reason is %q, which does not say %q", why, tt.why)
			}
		})
	}
}

// What is asked of the host is asked once, however many mounts want it, and not at all of a host that cannot have it.
func TestTmpfsProbesAreMadeOnceAndOnlyWhereTheyCanWork(t *testing.T) {
	h := newFakeHost(t, 1)
	h.tmpfs(h.dirs[0], false)
	v := vfs.New()
	defer v.Close() //nolint:errcheck
	b, err := newTmpfsBacking(Config{}, sysAdmin(), v, h.host())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		spec := TmpfsMount("/t")
		if tier, _, err := b.choose(&spec); err != nil || tier != TmpfsTierMount {
			t.Fatalf("choose %d = %v, %v", i, tier, err)
		}
	}
	if got := strings.Join(h.order, ","); got != "mount,unmount" {
		t.Errorf("the host was asked %q for three mounts, want the one probe (a mount and its unmount)", got)
	}
	if len(h.mounts) != 1 || !strings.HasPrefix(h.mounts[0], "probe-") || !strings.HasSuffix(h.mounts[0], " tmpfs size=1k") {
		t.Errorf("the probe mounted %q, want a tmpfs of 1k on a directory that is its own", h.mounts)
	}

	// without CAP_SYS_ADMIN nothing is made at all for tier 1: the capability is the cheap test
	h2 := newFakeHost(t, 1)
	v2 := vfs.New()
	defer v2.Close() //nolint:errcheck
	b2, _ := newTmpfsBacking(Config{}, RuntimeCaps{}, v2, h2.host())
	spec := TmpfsMount("/t")
	if tier, _, err := b2.choose(&spec); err != nil || tier != TmpfsTierMemory {
		t.Fatalf("choose = %v, %v", tier, err)
	}
	if entries, _ := os.ReadDir(h2.dirs[0]); len(entries) != 0 || len(h2.order) != 0 {
		t.Errorf("a host without the capability was asked %v and has %d entries made in it", h2.order, len(entries))
	}
}

func TestTmpfsTierFromTheEnvironment(t *testing.T) {
	h := newFakeHost(t, 1)
	h.tmpfs(h.dirs[0], false)
	t.Setenv(TmpfsTierEnv, "memory")
	v := vfs.New()
	defer v.Close() //nolint:errcheck
	b, err := newTmpfsBacking(Config{}, sysAdmin(), v, h.host())
	if err != nil || b.forced != TmpfsTierMemory {
		t.Fatalf("the environment says memory: %v, %v", b, err)
	}
	// a config that names a tier is not overridden by it
	b, _ = newTmpfsBacking(Config{TmpfsTier: TmpfsTierMount}, sysAdmin(), v, h.host())
	if b.forced != TmpfsTierMount {
		t.Errorf("the config asked for a mount and the environment changed it to %v", b.forced)
	}
	t.Setenv(TmpfsTierEnv, "fast")
	if _, err := newTmpfsBacking(Config{}, sysAdmin(), v, h.host()); err == nil || !strings.Contains(err.Error(), TmpfsTierEnv) {
		t.Errorf("a tier that is none: %v", err)
	}
	// and the directories
	t.Setenv(TmpfsTierEnv, "")
	t.Setenv(TmpfsDirsEnv, "/a:/b")
	if b, _ := newTmpfsBacking(Config{}, RuntimeCaps{}, v, h.host()); strings.Join(b.dirs, ",") != "/a,/b" {
		t.Errorf("the environment's directories are %v", b.dirs)
	}
	if b, _ := newTmpfsBacking(Config{TmpfsDirs: []string{"/c"}}, RuntimeCaps{}, v, h.host()); strings.Join(b.dirs, ",") != "/c" {
		t.Errorf("the config's directories are %v", b.dirs)
	}
	t.Setenv(TmpfsDirsEnv, "")
	if b, _ := newTmpfsBacking(Config{}, RuntimeCaps{}, v, h.host()); len(b.dirs) != 1 || b.dirs[0] != h.dirs[0] {
		t.Errorf("with neither, the host's are used: %v", b.dirs)
	}
}

func TestOsTierHostDirectories(t *testing.T) {
	t.Setenv("TMPDIR", "")
	if got := osTierHost().tmpdirs(); len(got) != 1 || got[0] != "/tmp" {
		t.Errorf("tmpdirs with no $TMPDIR = %v", got)
	}
	t.Setenv("TMPDIR", "/var/tmp")
	if got := osTierHost().tmpdirs(); len(got) != 2 || got[0] != "/var/tmp" || got[1] != "/tmp" {
		t.Errorf("tmpdirs with $TMPDIR = %v, want it first and /tmp after", got)
	}
}

// A tier 2 mount is a directory with a Residual, whose root is as a tmpfs's is, and that is gone when the VirtualFS is closed.
func TestTmpfsDirectoryLayer(t *testing.T) {
	h := newFakeHost(t, 1)
	h.tmpfs(h.dirs[0], false)
	owned := TmpfsMount("/owned").WithMode(0o750).WithOwner(7, 8)
	cfg := Config{ReadOnly: true, Mounts: []MountSpec{TmpfsMount("/plain"), owned, TmpfsMount("/ro").RO()}}
	v, err := buildVFS(cfg, RuntimeCaps{}, h.host())
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		path     string
		mode     uint32
		uid, gid uint32
		writable bool
	}{{"/plain", 0o1777, 0, 0, true}, {"/owned", 0o750, 7, 8, true}, {"/ro", 0o1777, 0, 0, false}} {
		r, err := v.Resolve(tt.path, vfs.ResolveOpts{})
		if err != nil {
			t.Fatalf("%s: %v", tt.path, err)
		}
		if r.Backend == nil || r.Mem != nil {
			t.Errorf("%s is not a directory of the host's", tt.path)
		}
		if r.Mode&0o7777 != tt.mode || r.UID != tt.uid || r.GID != tt.gid {
			t.Errorf("%s: mode %o owner %d:%d, want %o %d:%d", tt.path, r.Mode&0o7777, r.UID, r.GID, tt.mode, tt.uid, tt.gid)
		}
		if got := r.Mount.WritableIndex() >= 0; got != tt.writable {
			t.Errorf("%s: writable = %t, want %t", tt.path, got, tt.writable)
		}
		if r.Mount.FSType != vfs.FSTypeTmpfs {
			t.Errorf("%s is a %s mount, want a tmpfs", tt.path, r.Mount.FSType)
		}
	}
	// /dev/shm is a tmpfs too, with a size, which a directory cannot hold: the three of the config are here, and it is the tree
	made, _ := filepath.Glob(filepath.Join(h.dirs[0], "simulacra-*", "mnt-[0-9]"))
	if len(made) != 3 {
		t.Fatalf("%d backing directories (%v), want 3", len(made), made)
	}
	// the Residual is in memory and is never written: a file in the directory would be in a guest's watch of its root (and in the quota of a mount), and a file beside it is on a disk where the temporary directory is one
	var all []string
	filepath.WalkDir(filepath.Dir(made[0]), func(p string, d os.DirEntry, err error) error { //nolint:errcheck // a listing
		all = append(all, p)
		return nil
	})
	for _, p := range all {
		if strings.Contains(filepath.Base(p), "residual") {
			t.Errorf("%s: the Residual of a tmpfs was written to a file", p)
		}
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(h.dirs[0]); len(left) != 0 {
		t.Errorf("closing left %d entries in the directory of the host's", len(left))
	}
	if err := v.Close(); err != nil { // a second close has nothing more to undo
		t.Errorf("the second close: %v", err)
	}
}

// A tier 1 mount is a real mount on a directory of its own with the limits of the mount as its data, and it is unmounted, before the directory is taken away, when the VirtualFS is closed.
func TestTmpfsMountLayer(t *testing.T) {
	h := newFakeHost(t, 1)
	cfg := Config{ReadOnly: true, Mounts: []MountSpec{TmpfsMount("/m").WithSize(8192).WithInodes(50).WithMode(0o755).WithOwner(1, 2)}}
	v, err := buildVFS(cfg, sysAdmin(), h.host())
	if err != nil {
		t.Fatal(err)
	}
	// the probe, then /dev/shm (64 MiB, which the kernel holds), then /m, the order of the destinations
	if len(h.mounts) != 3 || !strings.HasPrefix(h.mounts[0], "probe-") || !strings.HasSuffix(h.mounts[1], " tmpfs size=67108864") || !strings.HasSuffix(h.mounts[2], " tmpfs size=8192,nr_inodes=50") {
		t.Fatalf("mounts: %q, want the probe's, /dev/shm's, and /m's with the data of its options (uid, gid and mode are the Residual's, not the kernel's)", h.mounts)
	}
	r, err := v.Resolve("/m", vfs.ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Mode&0o7777 != 0o755 || r.UID != 1 || r.GID != 2 {
		t.Errorf("/m: mode %o owner %d:%d, want 755 1:2", r.Mode&0o7777, r.UID, r.GID)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if len(h.unmounts) != 3 || !strings.HasPrefix(h.unmounts[0], "probe-") || h.unmounts[1] != "mnt-2" || h.unmounts[2] != "mnt-1" {
		t.Errorf("unmounts: %v, want the probe's at once, and then the last mount made first", h.unmounts)
	}
	if left, _ := os.ReadDir(h.dirs[0]); len(left) != 0 {
		t.Errorf("closing left %d entries in the directory of the host's", len(left))
	}
}

// What a failed mount made is not left, and a mount that cannot be had is the error of the run.
func TestTmpfsMountFailureIsAnErrorAndLeavesNothing(t *testing.T) {
	h := newFakeHost(t, 1)
	calls := 0
	host := h.host()
	host.mount = func(source, target, fstype string, flags uintptr, data string) error {
		calls++
		if calls == 1 { // the probe works
			return nil
		}
		return syscall.ENOSPC
	}
	cfg := Config{ReadOnly: true, Mounts: []MountSpec{TmpfsMount("/m")}}
	if _, err := buildVFS(cfg, sysAdmin(), host); err == nil || !strings.Contains(err.Error(), "mount the tmpfs") {
		t.Fatalf("buildVFS = %v, want the mount's error", err)
	}
	if left, _ := os.ReadDir(h.dirs[0]); len(left) != 0 {
		t.Errorf("a failed build left %d entries", len(left))
	}
}

// What the host refuses is the reason for another tier, or the error of the run when the tier was asked for, and what had been made is not left.
func TestTmpfsHostFailures(t *testing.T) {
	plain := TmpfsMount("/t")
	t.Run("a directory that cannot be made in", func(t *testing.T) {
		h := newFakeHost(t, 1)
		h.tmpfs(h.dirs[0], false)
		host := h.host()
		host.mkdirTemp = func(dir, pattern string) (string, error) { return "", syscall.EROFS }
		v := vfs.New()
		defer v.Close() //nolint:errcheck
		b, _ := newTmpfsBacking(Config{}, sysAdmin(), v, host)
		tier, why, err := b.choose(&plain)
		if err != nil || tier != TmpfsTierMemory || !strings.Contains(why, "no directory to mount it on") || !strings.Contains(why, "no tmpfs of the host's to keep it in") {
			t.Errorf("choose = %v, %q, %v: the host takes no directory, so the tree, and it says why of both", tier, why, err)
		}
	})
	t.Run("a directory that cannot be held", func(t *testing.T) {
		h := newFakeHost(t, 1)
		h.tmpfs(h.dirs[0], false)
		host := h.host()
		host.mkdirTemp = func(dir, pattern string) (string, error) {
			root, err := os.MkdirTemp(dir, pattern)
			if err != nil {
				return "", err
			}
			return root, os.WriteFile(filepath.Join(root, ".lock"), nil, 0o600) // the name of the lock is taken
		}
		v := vfs.New()
		defer v.Close() //nolint:errcheck
		b, _ := newTmpfsBacking(Config{}, sysAdmin(), v, host)
		tier, why, err := b.choose(&plain)
		if err != nil || tier != TmpfsTierMemory || !strings.Contains(why, "file exists") {
			t.Errorf("choose = %v, %q, %v: a directory that cannot be held is none, so the tree", tier, why, err)
		}
		if left, _ := os.ReadDir(h.dirs[0]); len(left) != 0 {
			t.Errorf("a directory that could not be held was left: %d entries", len(left))
		}
	})
	t.Run("a directory that is not there is not a tmpfs", func(t *testing.T) {
		h := newFakeHost(t, 1)
		h.dirs = []string{filepath.Join(h.dirs[0], "missing"), h.dirs[0]}
		h.tmpfs(h.dirs[1], false)
		v := vfs.New()
		defer v.Close() //nolint:errcheck
		b, _ := newTmpfsBacking(Config{}, RuntimeCaps{}, v, h.host())
		if tier, _, err := b.choose(&plain); err != nil || tier != TmpfsTierDirectory {
			t.Errorf("choose = %v, %v: the one that is there is used", tier, err)
		}
	})
	t.Run("a probe that is not made", func(t *testing.T) {
		h := newFakeHost(t, 1)
		calls := 0
		host := h.host()
		host.mkdirTemp = func(dir, pattern string) (string, error) {
			if calls++; calls == 2 { // the root is made, and then the probe's directory is not
				return "", syscall.ENOSPC
			}
			return os.MkdirTemp(dir, pattern)
		}
		v := vfs.New()
		defer v.Close() //nolint:errcheck
		b, _ := newTmpfsBacking(Config{TmpfsTier: TmpfsTierMount}, sysAdmin(), v, host)
		if _, _, err := b.choose(&plain); err == nil || !strings.Contains(err.Error(), "no space left") {
			t.Errorf("choose = %v, want the probe's error", err)
		}
	})
	t.Run("a probe that cannot be unmounted", func(t *testing.T) {
		h := newFakeHost(t, 1)
		host := h.host()
		host.unmount = func(target string, flags int) error { return syscall.EBUSY }
		v := vfs.New()
		defer v.Close() //nolint:errcheck
		b, _ := newTmpfsBacking(Config{}, sysAdmin(), v, host)
		if ok, why := b.canMount(); ok || !strings.Contains(why, "could not be unmounted") {
			t.Errorf("canMount = %t, %q: a mount that is left is not one to rely on", ok, why)
		}
	})
	t.Run("a directory that is gone before it is mounted on", func(t *testing.T) {
		h := newFakeHost(t, 1)
		host := h.host()
		mount := host.mount
		host.mount = func(source, target, fstype string, flags uintptr, data string) error {
			if !strings.Contains(target, "probe-") {
				os.RemoveAll(target) //nolint:errcheck // the host takes it away under the supervisor
			}
			return mount(source, target, fstype, flags, data)
		}
		if _, err := buildVFS(Config{ReadOnly: true, Mounts: []MountSpec{plain}}, sysAdmin(), host); err == nil {
			t.Error("a layer over a directory that is not there is made")
		}
		if left, _ := os.ReadDir(h.dirs[0]); len(left) != 0 {
			t.Errorf("a failed build left %d entries", len(left))
		}
	})
	t.Run("a place for the directory of the mount that cannot be made", func(t *testing.T) {
		h := newFakeHost(t, 1)
		h.tmpfs(h.dirs[0], false)
		host := h.host()
		calls := 0
		host.mkdirTemp = func(dir, pattern string) (string, error) {
			calls++
			root, err := os.MkdirTemp(dir, pattern)
			if err != nil {
				return "", err
			}
			return root, os.WriteFile(filepath.Join(root, "mnt-1"), nil, 0o600) // the name of the first mount's directory is taken
		}
		if _, err := buildVFS(Config{ReadOnly: true, Mounts: []MountSpec{plain}}, RuntimeCaps{}, host); err == nil || !strings.Contains(err.Error(), "make the directory of the tmpfs") {
			t.Errorf("buildVFS = %v, calls %d", err, calls)
		}
	})
}

// An option that only the kernel's tmpfs holds is a startup error of the run where it has none, and a mount of the run's when it has.
func TestTmpfsMpolIsAStartupErrorWithoutAMount(t *testing.T) {
	h := newFakeHost(t, 1)
	h.tmpfs(h.dirs[0], false)
	spec := TmpfsMount("/m")
	spec.Mpol = "interleave:0-3"
	cfg := Config{ReadOnly: true, Mounts: []MountSpec{spec}}
	if _, err := buildVFS(cfg, RuntimeCaps{}, h.host()); err == nil || !strings.Contains(err.Error(), "mpol= on type=tmpfs requires a real tmpfs mount (CAP_SYS_ADMIN); not available in the current environment") {
		t.Fatalf("buildVFS without a mount = %v", err)
	}
	v, err := buildVFS(cfg, sysAdmin(), h.host())
	if err != nil {
		t.Fatalf("buildVFS with a mount = %v", err)
	}
	defer v.Close() //nolint:errcheck
	found := false
	for _, m := range h.mounts {
		found = found || strings.HasSuffix(m, " tmpfs mpol=interleave:0-3")
	}
	if !found {
		t.Errorf("mounts %q: none has the policy as data", h.mounts)
	}
}
