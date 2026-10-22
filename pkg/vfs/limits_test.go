package vfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/vfs/upper"
)

// limitsVFS is a tree with links of every kind a limit cares about, the host's /proc, and a descriptor open on one of its files.
func limitsVFS(t *testing.T) (v *VirtualFS, fd uintptr) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub/deeper"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"outer", "sub/inner"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range map[string]string{
		"sub/link":       "inner",
		"sub/away":       "../outer",
		"sub/absolute":   "/outer",
		"sub/rooted":     "/inner",
		ReservedFileName: "outer",
	} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	v = buildTestVFS(t, dir, "", nil, nil).V
	proc, err := upper.New("/proc")
	if err != nil {
		t.Fatal(err)
	}
	v.AddMount(&Mount{FSType: FSTypeBind, Target: "/proc", Layers: []Layer{{Backend: proc}}})
	v.AddMount(&Mount{FSType: FSTypeDevtmpfs, Target: "/elsewhere", DevFS: NewDevFS()})
	t.Cleanup(func() { v.Close() }) //nolint:errcheck // test teardown
	open, err := os.Open(filepath.Join(dir, "outer"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { open.Close() }) //nolint:errcheck // read only
	return v, open.Fd()
}

func TestResolveLimits(t *testing.T) {
	v, fd := limitsVFS(t)
	self := &Self{TGID: os.Getpid(), TID: os.Getpid()}
	answered := &Self{TGID: os.Getpid(), TID: os.Getpid(), Exe: "/outer", Cwd: "/sub", Root: "/"}
	sub := func(l Limits) *Limits { l.Root = "/sub"; return &l }
	at := func(root string, l Limits) *Limits { l.Root = root; return &l }
	open := fmt.Sprintf("/proc/self/fd/%d", fd)

	tests := []struct {
		name     string
		path     string
		limits   *Limits
		self     *Self
		noFollow bool
		want     string // the resolved virtual path, or a link's target when not followed
		errno    syscall.Errno
	}{
		{name: "beneath, inside", path: "/sub/deeper/../link", limits: sub(Limits{Beneath: true}), want: "/sub/inner"},
		{name: "beneath, dot-dot out", path: "/sub/../outer", limits: sub(Limits{Beneath: true}), errno: syscall.EXDEV},
		{name: "beneath, relative link out", path: "/sub/away", limits: sub(Limits{Beneath: true}), errno: syscall.EXDEV},
		{name: "beneath, absolute link", path: "/sub/absolute", limits: sub(Limits{Beneath: true}), errno: syscall.EXDEV},
		{name: "in root, dot-dot stays", path: "/sub/../../inner", limits: sub(Limits{InRoot: true}), want: "/sub/inner"},
		{name: "in root, absolute link", path: "/sub/rooted", limits: sub(Limits{InRoot: true}), want: "/sub/inner"},
		{name: "in root, relative link cannot leave", path: "/sub/away", limits: sub(Limits{InRoot: true}), errno: syscall.ENOENT},
		{name: "no links, followed", path: "/sub/link", limits: sub(Limits{NoSymlinks: true}), errno: syscall.ELOOP},
		{name: "no links, itself", path: "/sub/link", limits: sub(Limits{NoSymlinks: true}), noFollow: true, want: "inner"},
		{name: "unrestricted absolute link", path: "/sub/absolute", limits: sub(Limits{NoMagicLinks: true}), want: "/outer"},
		{name: "same mount", path: "/sub/deeper/../../outer", limits: at("/sub", Limits{NoXDev: true}), want: "/outer"},
		{name: "above the start", path: "/", limits: at("/sub", Limits{NoXDev: true}), want: "/"},
		{name: "into a mount", path: "/dev/null", limits: at("/", Limits{NoXDev: true}), errno: syscall.EXDEV},
		{name: "through a mount", path: "/dev/../outer", limits: at("/", Limits{NoXDev: true}), errno: syscall.EXDEV},
		{name: "past a mount's root", path: "/proc/self/..", limits: at("/", Limits{NoXDev: true}), self: self, errno: syscall.EXDEV},
		{name: "magic link refused", path: "/proc/self/exe", limits: at("/proc", Limits{NoMagicLinks: true}), self: self, errno: syscall.ELOOP},
		{name: "magic link beneath", path: "/proc/self/exe", limits: at("/proc", Limits{Beneath: true}), self: self, errno: syscall.EXDEV},
		{name: "magic link and mounts", path: "/proc/self/exe", limits: at("/proc", Limits{NoXDev: true}), self: self, errno: syscall.EXDEV},
		{name: "magic link, nothing against it", path: open, limits: at("/proc", Limits{}), self: self},
		{name: "answered link refused", path: "/proc/self/cwd/inner", limits: at("/proc", Limits{NoMagicLinks: true}), self: answered, errno: syscall.ELOOP},
		{name: "working directory", path: "/proc/self/cwd/inner", self: answered, want: "/sub/inner"},
		{name: "working directory, itself", path: "/proc/self/cwd", self: answered, noFollow: true, want: "/sub"},
		{name: "executable of a thread", path: fmt.Sprintf("/proc/%d/task/%d/exe", os.Getpid(), os.Getpid()), self: answered, want: "/outer"},
		{name: "root", path: "/proc/thread-self/root/outer", self: answered, want: "/outer"},
		{name: "self, itself", path: "/proc/self", self: self, noFollow: true, want: fmt.Sprint(os.Getpid())},
		{name: "past a magic link to a file", path: open + "/x", self: self, errno: syscall.ENOTDIR},
		{name: "magic link to a file as a directory", path: open + "/", self: self, errno: syscall.ENOTDIR},
		{name: "link under the reserved name", path: "/" + ReservedFileName, errno: syscall.ENOENT},
		{name: "device table mounted elsewhere", path: "/elsewhere/null", errno: syscall.ENOENT},
		{name: "dot-dot of a missing name", path: "/missing/../outer", errno: syscall.ENOENT},
		{name: "dot-dot of a file", path: "/outer/../outer", errno: syscall.ENOTDIR},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := v.Resolve(tt.path, ResolveOpts{Follow: !tt.noFollow, Limits: tt.limits, Self: tt.self})
			if tt.errno != 0 {
				if !errors.Is(err, tt.errno) {
					t.Fatalf("Resolve(%s) = %+v, %v; want %v", tt.path, r, err, tt.errno)
				}
				return
			}
			if err != nil {
				t.Fatalf("Resolve(%s): %v", tt.path, err)
			}
			got := r.VPath
			if tt.noFollow {
				got = r.SymlinkTarget
			}
			if tt.want != "" && got != tt.want {
				t.Errorf("Resolve(%s) = %s, want %s", tt.path, got, tt.want)
			}
			if tt.want == "" && !r.Magic {
				t.Errorf("Resolve(%s) = %+v, want the kernel to follow the link", tt.path, r)
			}
		})
	}
}

func TestReserved(t *testing.T) {
	v, _ := limitsVFS(t)
	tests := []struct {
		path string
		want bool
	}{
		{"/" + ReservedFileName, true},
		{"/sub/../" + ReservedFileName, true},
		{"/sub/" + ReservedFileName, false},
		{"/missing/" + ReservedFileName, false},
		{"/dev/" + ReservedFileName, false},
		{"/outer", false},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if got := v.Reserved(tt.path, ResolveOpts{}); got != tt.want {
				t.Errorf("Reserved(%s) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

// an opaque directory hides what lower layers hold below it
func TestOpaqueHidesLowerContents(t *testing.T) {
	lower, over := t.TempDir(), t.TempDir()
	for _, dir := range []string{lower, over} {
		if err := os.Mkdir(filepath.Join(dir, "d"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(lower, "d/below"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	v := buildTestVFS(t, lower, over, nil, map[string]map[string]any{"/d": {"opaque": true}}).V
	defer v.Close() //nolint:errcheck // test teardown
	if _, err := v.Resolve("/d/below", ResolveOpts{}); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("Resolve below an opaque directory = %v, want ENOENT", err)
	}
	if _, err := v.Resolve("/d", ResolveOpts{}); err != nil {
		t.Errorf("the directory itself: %v", err)
	}
}

// a directory the supervisor must list itself, for any one of its reasons
func TestDirNeedsMergeReasons(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, dir string)
		res   map[string]map[string]any
		mount string
		path  string
		want  bool
	}{
		{name: "plain", path: "/d"},
		{name: "holds a mount point", mount: "/d/m", path: "/d", want: true},
		{name: "root with a Residual file", setup: func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, ReservedFileName), []byte(`{"version":1}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}, path: "/", want: true},
		{name: "holds a whiteout", res: map[string]map[string]any{"/d/gone": {"whiteout": true}}, path: "/d", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, "d"), 0o755); err != nil {
				t.Fatal(err)
			}
			if tt.setup != nil {
				tt.setup(t, dir)
			}
			v := buildTestVFS(t, dir, "", tt.res, nil).V
			defer v.Close() //nolint:errcheck // test teardown
			if tt.mount != "" {
				v.AddMount(&Mount{FSType: FSTypeDevtmpfs, Target: tt.mount, DevFS: NewDevFS()})
			}
			r, err := v.Resolve(tt.path, ResolveOpts{Follow: true})
			if err != nil {
				t.Fatal(err)
			}
			if got := v.DirNeedsMerge(r); got != tt.want {
				t.Errorf("DirNeedsMerge(%s) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}

	// the root of a mount with nothing mounted below it, which holds only its Residual file
	t.Run("another mount's root with a Residual file", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ReservedFileName), []byte(`{"version":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		v := buildTestVFS(t, t.TempDir(), "", nil, nil).V
		defer v.Close() //nolint:errcheck // test teardown
		backend, err := upper.New(dir)
		if err != nil {
			t.Fatal(err)
		}
		v.AddMount(&Mount{FSType: FSTypeBind, Target: "/m", Layers: []Layer{{Backend: backend}}})
		r, err := v.Resolve("/m", ResolveOpts{Follow: true})
		if err != nil {
			t.Fatal(err)
		}
		if !v.DirNeedsMerge(r) {
			t.Error("the Residual file would be listed")
		}
	})
}
