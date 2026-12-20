package simulation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

func TestTmpfsMountIsAnInMemoryLayer(t *testing.T) {
	cfg := Config{Mounts: []MountSpec{TmpfsMount("/mnt").WithSize(1<<20).WithMode(0o750).WithOwner(7, 8)}}
	v, err := BuildVFS(asHost(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close() //nolint:errcheck
	m := v.MountForPath("/mnt/x")
	if m == nil || m.Target != "/mnt" || m.FSType != vfs.FSTypeTmpfs || len(m.Layers) != 1 || !m.Layers[0].IsMem() || !m.Layers[0].Writable || m.Layers[0].Residual != nil {
		t.Fatalf("mount = %+v, want a tmpfs mount of one writable in-memory layer with no Residual", m)
	}
	r, err := v.Resolve("/mnt", vfs.ResolveOpts{Follow: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.Mode != unix.S_IFDIR|0o750 || r.UID != 7 || r.GID != 8 {
		t.Errorf("root = mode %#o owner %d:%d, want 0750 7:8", r.Mode, r.UID, r.GID)
	}
	used, limit := m.Layers[0].Mem.Usage()
	if used != 0 || limit != 1<<20 {
		t.Errorf("usage %d of %d", used, limit)
	}
	// the host's root is still there under everything else
	if _, err := v.Resolve("/etc", vfs.ResolveOpts{Follow: true}); err != nil {
		t.Errorf("/etc = %v", err)
	}
}

func TestDefaultTmpfsRootIsAStickyDirectoryOfRoot(t *testing.T) {
	v, err := BuildVFS(asHost(Config{Mounts: []MountSpec{TmpfsMount("/tmp")}}))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close() //nolint:errcheck
	r, err := v.Resolve("/tmp", vfs.ResolveOpts{Follow: true})
	if err != nil || r.Mode != unix.S_IFDIR|0o1777 || r.UID != 0 || r.GID != 0 {
		t.Errorf("/tmp = %+v, %v, want 01777 owned by root", r, err)
	}
}

func TestInMemoryIsTheTopmostLayerOfTheRoot(t *testing.T) {
	// declared first, and still the top: the position of the flag among the mounts does not matter
	host := t.TempDir()
	cfg := Config{InMemory: true, Mounts: []MountSpec{BindMount(host, "/").AsOverlay()}}
	v, err := BuildVFS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close() //nolint:errcheck
	m := v.MountForPath("/")
	if len(m.Layers) != 3 || !m.Layers[0].IsMem() || m.Layers[1].IsMem() || m.Layers[2].IsMem() {
		t.Fatalf("layers = %+v, want the in-memory one on top of the overlay and the host's root", m.Layers)
	}
	if !m.Layers[0].Writable {
		t.Error("the in-memory layer is not writable")
	}
}

func TestReadOnlyTmpfs(t *testing.T) {
	ro := Config{ReadOnly: true, Mounts: []MountSpec{TmpfsMount("/a"), TmpfsMount("/b").RW(), TmpfsMount("/c").RO()}} // Config.ReadOnly is for the host's files
	v, err := BuildVFS(ro)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close() //nolint:errcheck
	for target, want := range map[string]bool{"/a": true, "/b": true, "/c": false} {
		if got := v.MountForPath(target).Layers[0].Writable; got != want {
			t.Errorf("%s writable = %t, want %t", target, got, want)
		}
	}
}

func TestTmpfsFlagsRestrictTheMount(t *testing.T) {
	spec := TmpfsMount("/t")
	spec.NoExec, spec.NoSUID, spec.NoDev = true, true, true
	spec.NoAtime, spec.Relatime = true, true // accepted, as tmpfs options
	v, err := BuildVFS(asHost(Config{Mounts: []MountSpec{spec}}))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close() //nolint:errcheck
	if m := v.MountForPath("/t"); !m.NoExec || !m.NoSUID || !m.NoDev {
		t.Errorf("mount = %+v, want noexec, nosuid, nodev", m)
	}
}

func TestMountOptionsAreForTheirTypes(t *testing.T) {
	host := t.TempDir()
	withSrc := TmpfsMount("/t")
	withSrc.Source = "/foo"
	withResidual := TmpfsMount("/t")
	withResidual.Residual = ResidualModeRO
	bindWithAtime := BindMount(host, "/b")
	bindWithAtime.NoAtime = true
	for _, tt := range []struct {
		name string
		spec MountSpec
		want string
	}{
		{"a source for tmpfs", withSrc, "src= is not valid for type=tmpfs"},
		{"a Residual for tmpfs", withResidual, "may only be off"},
		{"a negative size", TmpfsMount("/t").WithSize(-1), "size= is negative"},
		{"a negative number of files", TmpfsMount("/t").WithInodes(-1), "nr_inodes= is negative"},
		{"a number of files for a bind mount", BindMount(host, "/b").WithInodes(5), "are for tmpfs mounts"},
		{"a size for a bind mount", BindMount(host, "/b").WithSize(5), "are for tmpfs mounts"},
		{"a mode for a bind mount", BindMount(host, "/b").WithMode(0o700), "are for tmpfs mounts"},
		{"an owner for a bind mount", BindMount(host, "/b").WithOwner(1, 2), "are for tmpfs mounts"},
		{"an access time option for a bind mount", bindWithAtime, "access time options are for tmpfs"},
		{"another type", MountSpec{Type: "overlay", Destination: "/o"}, `mount type "overlay" is not implemented`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v, err := BuildVFS(Config{Mounts: []MountSpec{tt.spec}})
			if err == nil {
				v.Close() //nolint:errcheck
				t.Fatal("BuildVFS succeeded")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not say %q", err, tt.want)
			}
		})
	}
}

func TestAMountThatCannotBeBuiltLeavesNothingOpen(t *testing.T) {
	// a bind mount of a directory that is not there fails after another mount built its layer
	cfg := Config{Mounts: []MountSpec{TmpfsMount("/ok"), BindMount("/nonexistent-dir-for-test", "/bad")}}
	if v, err := BuildVFS(cfg); err == nil {
		v.Close() //nolint:errcheck
		t.Error("BuildVFS succeeded")
	}
}

func TestTheTopmostWritableOverlayIsMadeWhereItIsMissing(t *testing.T) {
	base := t.TempDir()
	missing := func() string { return filepath.Join(t.TempDir(), "a", "b", "upper") }
	build := func(cfg Config) error {
		v, err := BuildVFS(cfg)
		if err == nil {
			v.Close() //nolint:errcheck // a test's
		}
		return err
	}

	// the topmost writable overlay is made, and so is the path to it, private to the supervisor's user
	upper := missing()
	if err := build(Config{Mounts: []MountSpec{BindMount(base, "/"), BindMount(upper, "/").AsOverlay()}}); err != nil {
		t.Fatalf("a topmost overlay that is not there is %v, want it made", err)
	}
	if fi, err := os.Stat(upper); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Errorf("the upper layer is %v, %v, want a directory of mode 0700", fi, err)
	}

	// where it is not the topmost, is read-only, is below an in-memory layer, or is the base, a missing directory is the user's mistake
	for name, cfg := range map[string]Config{
		"a lower overlay":            {Mounts: []MountSpec{BindMount(base, "/"), BindMount(missing(), "/").AsOverlay(), BindMount(t.TempDir(), "/").AsOverlay()}},
		"a read-only overlay":        {Mounts: []MountSpec{BindMount(base, "/"), BindMount(missing(), "/").AsOverlay().RO()}},
		"under --read-only":          {ReadOnly: true, Mounts: []MountSpec{BindMount(base, "/"), BindMount(missing(), "/").AsOverlay()}},
		"under --in-memory":          {InMemory: true, Mounts: []MountSpec{BindMount(base, "/"), BindMount(missing(), "/").AsOverlay()}},
		"a base":                     {Mounts: []MountSpec{BindMount(missing(), "/")}},
		"a mount that is no overlay": {Mounts: []MountSpec{BindMount(base, "/"), BindMount(missing(), "/mnt")}},
	} {
		if err := build(cfg); err == nil {
			t.Errorf("%s: a missing directory was made, want an error", name)
		}
	}

	// and one that is not a directory, or cannot be made, is not made
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := build(Config{Mounts: []MountSpec{BindMount(base, "/"), BindMount(filepath.Join(file, "upper"), "/").AsOverlay()}}); err == nil {
		t.Error("an upper layer below a file was made")
	}
}

func TestShmIsATmpfsUnlessTheUserMountedSomething(t *testing.T) {
	limit := func(cfg Config) (int64, string, uint32, int) {
		v, err := BuildVFS(asHost(cfg))
		if err != nil {
			t.Fatal(err)
		}
		defer v.Close() //nolint:errcheck // a test's
		m := v.MountForPath("/dev/shm/x")
		count := 0
		for _, other := range v.Mounts() {
			if other.Target == "/dev/shm" {
				count++
			}
		}
		r, err := v.Resolve("/dev/shm", vfs.ResolveOpts{Follow: true})
		if err != nil || m == nil || !m.Layers[0].IsMem() {
			t.Fatalf("/dev/shm = %+v, %v, mount %+v, want a tmpfs", r, err, m)
		}
		_, limit := m.Layers[0].Mem.Usage()
		return limit, string(m.FSType), r.Mode, count
	}
	if l, fs, mode, count := limit(Config{}); l != 64<<20 || fs != string(vfs.FSTypeTmpfs) || mode != unix.S_IFDIR|0o1777 || count != 1 {
		t.Errorf("the default /dev/shm = %d bytes, %s, %o, %d mounts, want 64 MiB of tmpfs, 1777, one", l, fs, mode, count)
	}
	if l, _, _, count := limit(Config{Mounts: []MountSpec{TmpfsMount("/dev/shm").WithSize(1 << 20)}}); l != 1<<20 || count != 1 {
		t.Errorf("the user's /dev/shm = %d bytes, %d mounts, want theirs, alone", l, count)
	}
	// a read-only simulation still has it to write, as a container with a read-only root does
	if l, _, _, _ := limit(Config{ReadOnly: true}); l != 64<<20 {
		t.Errorf("/dev/shm of a read-only simulation = %d bytes", l)
	}
}

// asHost is cfg for a guest that is the host's own user, which is who the host's own files say that a guest of them is (BuildVFS refuses another over them, where nothing is layered above to keep what it pretends).
func asHost(cfg Config) Config {
	cfg.VirtualUID, cfg.VirtualGID = uint32(os.Geteuid()), uint32(os.Getegid())
	return cfg
}

func TestAnotherUserOverTheHostsFilesNeedsALayerOrReadOnly(t *testing.T) {
	root := Config{} // the zero identity is virtual root
	if os.Geteuid() == 0 {
		root.VirtualUID, root.VirtualGID = 1, 1 // the host's own user is root: any other is another
	}
	for _, tt := range []struct {
		name string
		cfg  func(Config) Config
		ok   bool
	}{
		{"as the host's own user", asHost, true},
		{"another user, bare", func(c Config) Config { return c }, false},
		{"another user, read-only", func(c Config) Config { c.ReadOnly = true; return c }, true},
		{"another user, in memory", func(c Config) Config { c.InMemory = true; return c }, true},
		{"another user, over a layer of /", func(c Config) Config {
			c.Mounts = []MountSpec{BindMount(t.TempDir(), "/").AsOverlay()}
			return c
		}, true},
		{"another user, with a base that is not the host's", func(c Config) Config {
			c.Mounts = []MountSpec{BindMount(t.TempDir(), "/")}
			return c
		}, true},
		{"another user, with a tmpfs elsewhere only", func(c Config) Config {
			c.Mounts = []MountSpec{TmpfsMount("/tmp")}
			return c
		}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v, err := BuildVFS(tt.cfg(root))
			if err == nil {
				v.Close() //nolint:errcheck // a test's
			}
			switch {
			case tt.ok && err != nil:
				t.Errorf("refused: %v", err)
			case !tt.ok && (err == nil || !strings.Contains(err.Error(), "--in-memory")):
				t.Errorf("error = %v, want a refusal that says what to add", err)
			}
		})
	}
}
