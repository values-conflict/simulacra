package simulation

import (
	"strings"
	"testing"

	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

func TestTmpfsMountIsAnInMemoryLayer(t *testing.T) {
	cfg := Config{Mounts: []MountSpec{TmpfsMount("/mnt").WithSize(1<<20).WithMode(0o750).WithOwner(7, 8)}}
	v, err := BuildVFS(cfg)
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
	v, err := BuildVFS(Config{Mounts: []MountSpec{TmpfsMount("/tmp")}})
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
	v, err := BuildVFS(Config{Mounts: []MountSpec{spec}})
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
