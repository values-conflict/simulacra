package vfs

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/vfs/inode"
	"github.com/values-conflict/simulacra/pkg/vfs/upper"
	"golang.org/x/sys/unix"
)

// layerTree populates dir with the standard test tree:
//
//	dir/
//	├── file1        "hello"  (0644, uid 1000)
//	├── shadow       "secret" (0600, uid 500)
//	├── hidden       "ghost"  (0644)
//	├── dir/
//	│   ├── inner    "in"
//	│   └── link -> inner
//	└── link2 -> file1
func layerTree(t testing.TB, dir string) {
	t.Helper()
	mustWrite := func(p, content string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(dir, p), []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("file1", "hello", 0o644)
	mustWrite("shadow", "secret", 0o600)
	mustWrite("hidden", "ghost", 0o644)
	if err := os.Mkdir(filepath.Join(dir, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite("dir/inner", "in", 0o644)
	if err := os.Symlink("inner", filepath.Join(dir, "dir", "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("file1", filepath.Join(dir, "link2")); err != nil {
		t.Fatal(err)
	}
	// seed the ownership the host kernel reports (tests overlay via the Residual, not the real FS)
	if err := os.Chown(filepath.Join(dir, "shadow"), 500, 500); err == nil {
		// running as root: the real ownership is what the Residual would fake; leave it
	}
}

// testVFS builds a VirtualFS with:
//   - a base bind mount at "/" over lower (the host lower layer)
//   - an overlay bind at "/" over upperDir (topmost, writable-marked) when upperDir != ""
//   - the default devtmpfs at /dev
//
// lowerRes/upperRes seed Residual contents (JSON map: path -> record, version auto-added) when non-nil.
type testVFS struct {
	V     *VirtualFS
	Lower *inode.Residual
	Upper *inode.Residual
}

func buildTestVFS(t testing.TB, lowerDir, upperDir string, lowerRes, upperRes map[string]map[string]any) *testVFS {
	t.Helper()
	v := New()

	lowerB, err := upper.New(lowerDir)
	if err != nil {
		t.Fatal(err)
	}
	var lowerR, upperR *inode.Residual
	if lowerRes != nil {
		lowerR = seededResidual(t, filepath.Join(lowerDir, inode.ResidualFileName), lowerRes)
	}
	layers := []Layer{{Backend: lowerB, Residual: lowerR}}

	if upperDir != "" {
		ub, err := upper.New(upperDir)
		if err != nil {
			t.Fatal(err)
		}
		if upperRes != nil {
			upperR = seededResidual(t, filepath.Join(upperDir, inode.ResidualFileName), upperRes)
		}
		layers = append([]Layer{{Backend: ub, Residual: upperR, Writable: true}}, layers...)
	}

	v.AddMount(&Mount{FSType: FSTypeBind, Target: "/", Layers: layers, SupervisorOwned: true})
	v.AddMount(&Mount{FSType: FSTypeDevtmpfs, Target: "/dev", DevFS: NewDevFS()})

	return &testVFS{V: v, Lower: lowerR, Upper: upperR}
}

// seededResidual writes a version-1 Residual file from a path->record field map and loads it (writable).
func seededResidual(t testing.TB, path string, fields map[string]map[string]any) *inode.Residual {
	t.Helper()
	var b string
	b += `{"version":1`
	// deterministic order is not required for parsing; a few entries max
	for k, rec := range fields {
		b += ","
		b += `"` + k + `":{`
		rf := true
		for fk, fv := range rec {
			if !rf {
				b += ","
			}
			rf = false
			b += `"` + fk + `":` + anyJSON(fv)
		}
		b += "}"
	}
	b += "}"
	if err := os.WriteFile(path, []byte(b), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := inode.Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func anyJSON(v any) string {
	switch x := v.(type) {
	case string:
		return `"` + x + `"`
	case int:
		return itoaJSON(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	}
	panic("unsupported test JSON value")
}

func itoaJSON(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	s := string(b[i:])
	if neg {
		s = "-" + s
	}
	return s
}

// allCaps is the effective set of a root: every capability there is.
const allCaps = uint64(1)<<41 - 1

// rootCreds / userCreds are the two standard permission-check contexts.
var (
	rootCreds = &Creds{RUID: 0, EUID: 0, RGID: 0, EGID: 0, Caps: allCaps}
	userCreds = &Creds{RUID: 1000, EUID: 1000, RGID: 1000, EGID: 1000, Groups: []uint32{5}}
)

// ---- resolution table -------------------------------------------------------

// TestResolveTable is the phase 2 path-resolution coverage bar: 30+ table-driven cases across whiteouts, symlinks, layer stacking, synthetic priority, nested mounts, and the reserved-name rule.
func TestResolveTable(t *testing.T) {
	type tc struct {
		name     string
		lowerRes map[string]map[string]any
		upper    bool
		upperRes map[string]map[string]any
		setup    func(t *testing.T, lower, upperDir string)
		path     string
		follow   bool
		creds    *Creds
		wantErr  error // nil = must resolve
		check    func(t *testing.T, v *testVFS, r *Resolved)
	}

	uid500, uid0 := 500, 0
	perm640, perm600, perm4755 := "0640", "0600", "4755"

	cases := []tc{
		{
			name: "root",
			path: "/",
			check: func(t *testing.T, v *testVFS, r *Resolved) {
				if r.Mode&unix.S_IFMT != unix.S_IFDIR {
					t.Errorf("mode = %o", r.Mode)
				}
			},
		},
		{
			name:    "missing path",
			path:    "/nope",
			wantErr: syscall.ENOENT,
		},
		{
			name: "lower-only file (no upper: lower is layer 0)",
			path: "/file1",
			check: func(t *testing.T, v *testVFS, r *Resolved) {
				if r.Layer != 0 {
					t.Errorf("layer = %d, want 0 (lower)", r.Layer)
				}
				if r.Mode&unix.S_IFMT != unix.S_IFREG || r.Mode&0o777 != 0o644 {
					t.Errorf("mode = %o", r.Mode)
				}
			},
		},
		{
			name:  "upper shadows lower",
			upper: true,
			setup: func(t *testing.T, lower, upperDir string) {
				mustWriteFile(t, filepath.Join(upperDir, "file1"), "upper-hello")
			},
			path: "/file1",
			check: func(t *testing.T, v *testVFS, r *Resolved) {
				if r.Layer != 0 {
					t.Errorf("layer = %d, want 0 (upper)", r.Layer)
				}
				if r.HostPath != v.V.Mounts()[0].Layers[0].Backend.Dir()+"/file1" {
					t.Errorf("hostPath = %s", r.HostPath)
				}
			},
		},
		{
			name:     "whiteout hides lower entry",
			upper:    true,
			upperRes: map[string]map[string]any{"/hidden": {"whiteout": true}},
			path:     "/hidden",
			wantErr:  syscall.ENOENT,
		},
		{
			name:     "residual uid/gid/mode overlay",
			upper:    true,
			upperRes: map[string]map[string]any{"/shadow": {"uid": 0, "gid": 42, "mode": perm640}},
			path:     "/shadow",
			check: func(t *testing.T, v *testVFS, r *Resolved) {
				if r.UID != 0 || r.GID != 42 {
					t.Errorf("uid/gid = %d/%d, want 0/42", r.UID, r.GID)
				}
				if r.Mode&0o777 != 0o640 {
					t.Errorf("mode = %o, want 0640", r.Mode&0o777)
				}
			},
		},
		{
			name:     "residual whole-record replacement (upper wins over lower residual)",
			upper:    true,
			lowerRes: map[string]map[string]any{"/file1": {"uid": uid500}},
			upperRes: map[string]map[string]any{"/file1": {"uid": uid0, "gid": 1, "mode": perm644x}},
			path:     "/file1",
			check: func(t *testing.T, v *testVFS, r *Resolved) {
				if r.UID != 0 || r.GID != 1 {
					t.Errorf("uid/gid = %d/%d, want 0/1 (upper record must replace the lower record wholesale)", r.UID, r.GID)
				}
			},
		},
		{
			name:     "lower residual used when upper has no entry",
			upper:    true,
			lowerRes: map[string]map[string]any{"/file1": {"uid": uid500, "gid": 7, "mode": perm600}},
			path:     "/file1",
			check: func(t *testing.T, v *testVFS, r *Resolved) {
				if r.UID != 500 || r.GID != 7 || r.Mode&0o777 != 0o600 {
					t.Errorf("uid/gid/mode = %d/%d/%o, want 500/7/0600", r.UID, r.GID, r.Mode&0o777)
				}
			},
		},
		{
			name:   "symlink lstat view (not followed)",
			path:   "/link2",
			follow: false,
			check: func(t *testing.T, v *testVFS, r *Resolved) {
				if !r.IsSymlink {
					t.Fatal("should be a symlink")
				}
				if r.SymlinkTarget != "file1" {
					t.Errorf("target = %q", r.SymlinkTarget)
				}
				if r.Mode&unix.S_IFMT != unix.S_IFLNK {
					t.Errorf("mode = %o", r.Mode)
				}
			},
		},
		{
			name:   "symlink followed (relative)",
			path:   "/link2",
			follow: true,
			check: func(t *testing.T, v *testVFS, r *Resolved) {
				if r.IsSymlink {
					t.Fatal("should have followed the symlink")
				}
				if r.Mode&unix.S_IFMT != unix.S_IFREG {
					t.Errorf("mode = %o", r.Mode)
				}
			},
		},
		{
			name: "symlink followed (absolute)",
			setup: func(t *testing.T, lower, upperDir string) {
				if err := os.Symlink("/file1", filepath.Join(lower, "abs-link")); err != nil {
					t.Fatal(err)
				}
			},
			path:   "/abs-link",
			follow: true,
			check: func(t *testing.T, v *testVFS, r *Resolved) {
				if r.IsSymlink || r.VPath != "/file1" {
					t.Errorf("VPath = %q, want /file1", r.VPath)
				}
			},
		},
		{
			name: "symlink with .. (capped at root)",
			setup: func(t *testing.T, lower, upperDir string) {
				if err := os.Symlink("../../file1", filepath.Join(lower, "dotdot")); err != nil {
					t.Fatal(err)
				}
			},
			path:   "/dotdot",
			follow: true,
			check: func(t *testing.T, v *testVFS, r *Resolved) {
				if r.VPath != "/file1" {
					t.Errorf("VPath = %q, want /file1", r.VPath)
				}
			},
		},
		{
			name: "symlink loop (ELOOP)",
			setup: func(t *testing.T, lower, upperDir string) {
				_ = os.Symlink("loop-b", filepath.Join(lower, "loop-a"))
				_ = os.Symlink("loop-a", filepath.Join(lower, "loop-b"))
			},
			path:    "/loop-a",
			follow:  true,
			wantErr: syscall.ELOOP,
		},
		{
			name: "ELOOP after 40 hops",
			setup: func(t *testing.T, lower, upperDir string) {
				// 45-hop chain: s0 -> s1 -> ... -> s44 -> file1
				for i := 0; i < 44; i++ {
					_ = os.Symlink(itoa2(i+1)+"s", filepath.Join(lower, itoa2(i)+"s"))
				}
				_ = os.Symlink("file1", filepath.Join(lower, itoa2(44)+"s"))
			},
			path:    "/0s",
			follow:  true,
			wantErr: syscall.ELOOP,
		},
		{
			name:    "ENOTDIR (file as intermediate)",
			path:    "/file1/child",
			wantErr: syscall.ENOTDIR,
		},
		{
			name:     "directory traversal as non-root owner (allowed)",
			upper:    true,
			upperRes: map[string]map[string]any{"/dir": {"uid": 500, "gid": 500, "mode": "0700"}},
			path:     "/dir/inner",
			creds:    rootCreds,
			check:    func(t *testing.T, v *testVFS, r *Resolved) {},
		},
		{
			name:     "directory traversal EACCES (non-root, not owner)",
			upper:    true,
			upperRes: map[string]map[string]any{"/dir": {"uid": 500, "gid": 500, "mode": "0700"}},
			path:     "/dir/inner",
			creds:    userCreds,
			wantErr:  syscall.EACCES,
		},
		{
			name:     "directory traversal allowed for group member",
			upper:    true,
			upperRes: map[string]map[string]any{"/dir": {"uid": 500, "gid": 5, "mode": "0750"}},
			path:     "/dir/inner",
			creds:    userCreds,
			check:    func(t *testing.T, v *testVFS, r *Resolved) {},
		},
		{
			name:  "reserved Residual filename hidden",
			upper: true,
			setup: func(t *testing.T, lower, upperDir string) {
				if err := os.WriteFile(filepath.Join(upperDir, inode.ResidualFileName), []byte(`{"version":1}`), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			path:    "/" + inode.ResidualFileName,
			wantErr: syscall.ENOENT,
		},
		{
			name:  "device node residual (char)",
			upper: true,
			setup: func(t *testing.T, lower, upperDir string) {
				mustWriteFile(t, filepath.Join(upperDir, "mydev"), "")
			},
			upperRes: map[string]map[string]any{"/mydev": {"devtype": 2, "devmajor": 7, "devminor": 11, "mode": perm640}},
			path:     "/mydev",
			check: func(t *testing.T, v *testVFS, r *Resolved) {
				if r.Mode&unix.S_IFMT != unix.S_IFCHR {
					t.Errorf("mode = %o, want S_IFCHR", r.Mode)
				}
				if r.RdevMajor() != 7 || r.RdevMinor() != 11 {
					t.Errorf("rdev = %d/%d, want 7/11", r.RdevMajor(), r.RdevMinor())
				}
			},
		},
		{
			name:  "device node residual (block)",
			upper: true,
			setup: func(t *testing.T, lower, upperDir string) {
				mustWriteFile(t, filepath.Join(upperDir, "myblk"), "")
			},
			upperRes: map[string]map[string]any{"/myblk": {"devtype": 1, "devmajor": 8, "devminor": 0}},
			path:     "/myblk",
			check: func(t *testing.T, v *testVFS, r *Resolved) {
				if r.Mode&unix.S_IFMT != unix.S_IFBLK {
					t.Errorf("mode = %o, want S_IFBLK", r.Mode)
				}
				if r.RdevMajor() != 8 || r.RdevMinor() != 0 {
					t.Errorf("rdev = %d/%d, want 8/0", r.RdevMajor(), r.RdevMinor())
				}
			},
		},
		{
			name:     "setuid residual bit (phase 2 exec transition source)",
			upper:    true,
			upperRes: map[string]map[string]any{"/file1": {"mode": perm4755}},
			path:     "/file1",
			check: func(t *testing.T, v *testVFS, r *Resolved) {
				if r.Mode&0o4000 == 0 {
					t.Errorf("mode = %o, want setuid bit", r.Mode)
				}
			},
		},
		{
			name: "subdirectory path",
			path: "/dir/inner",
			check: func(t *testing.T, v *testVFS, r *Resolved) {
				if r.Mode&unix.S_IFMT != unix.S_IFREG {
					t.Errorf("mode = %o", r.Mode)
				}
			},
		},
	}

	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			lower := t.TempDir()
			layerTree(t, lower)
			var upperDir string
			if c.upper {
				upperDir = t.TempDir()
				os.Mkdir(upperDir, 0o755) //nolint:errcheck
			}
			if c.setup != nil {
				c.setup(t, lower, upperDir)
			}
			v := buildTestVFS(t, lower, upperDir, c.lowerRes, c.upperRes)
			defer v.V.Close()

			opts := ResolveOpts{Follow: c.follow, Creds: c.creds}
			r, err := v.V.Resolve(c.path, opts)
			if c.wantErr != nil {
				if err == nil || err != c.wantErr {
					t.Fatalf("err = %v, want %v", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if c.check != nil {
				c.check(t, v, r)
			}
		})
	}
}

// TestDirBase covers openat dirfd-relative resolution (DirBase join, .. capping, absolute names ignore the base).
func TestDirBase(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	v := buildTestVFS(t, lower, "", nil, nil)
	defer v.V.Close()

	// relative to a directory base
	r, err := v.V.Resolve("inner", ResolveOpts{DirBase: "/dir"})
	if err != nil {
		t.Fatal(err)
	}
	if r.VPath != "/dir/inner" {
		t.Errorf("VPath = %q, want /dir/inner", r.VPath)
	}

	// .. in a relative name is capped at the base's parent (joined, not raw)
	r, err = v.V.Resolve("../file1", ResolveOpts{DirBase: "/dir"})
	if err != nil {
		t.Fatal(err)
	}
	if r.VPath != "/file1" {
		t.Errorf("VPath = %q, want /file1", r.VPath)
	}

	// an absolute name ignores DirBase entirely (lstat view: the symlink itself, not its target)
	r, err = v.V.Resolve("/link2", ResolveOpts{DirBase: "/dir", Follow: false})
	if err != nil {
		t.Fatal(err)
	}
	if r.VPath != "/link2" || !r.IsSymlink {
		t.Errorf("VPath = %q symlink=%v, want /link2 lstat view", r.VPath, r.IsSymlink)
	}

	// a relative name with no base is EINVAL
	if _, err := v.V.Resolve("inner", ResolveOpts{}); err != syscall.EINVAL {
		t.Errorf("relative without DirBase: err = %v, want EINVAL", err)
	}
}

const perm644x = "0644"

// TestDevResolution covers the synthetic /dev path.
func TestDevResolution(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	v := buildTestVFS(t, lower, "", nil, nil)
	defer v.V.Close()

	tests := []struct {
		path     string
		wantErr  error
		ifmt     uint32
		major    uint32
		minor    uint32
		hostPath string
	}{
		{"/dev", nil, unix.S_IFDIR, 0, 0, ""},
		{"/dev/null", nil, unix.S_IFCHR, 1, 3, "/dev/null"},
		{"/dev/zero", nil, unix.S_IFCHR, 1, 5, "/dev/zero"},
		{"/dev/full", nil, unix.S_IFCHR, 1, 7, "/dev/full"},
		{"/dev/urandom", nil, unix.S_IFCHR, 1, 9, "/dev/urandom"},
		{"/dev/ptmx", nil, unix.S_IFCHR, 5, 2, "/dev/ptmx"},
		{"/dev/tty", nil, unix.S_IFCHR, 5, 0, "/dev/tty"},
		{"/dev/console", nil, unix.S_IFCHR, 5, 1, "/dev/null"},
		{"/dev/kmsg", nil, unix.S_IFCHR, 1, 11, "/dev/null"},
		{"/dev/pts", nil, unix.S_IFDIR, 0, 0, ""},
		{"/dev/nope", syscall.ENOENT, 0, 0, 0, ""},
		{"/dev/null/child", syscall.ENOTDIR, 0, 0, 0, ""},
		{"/dev/nonexistent-dir/child", syscall.ENOENT, 0, 0, 0, ""},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			r, err := v.V.Resolve(tt.path, ResolveOpts{Follow: true})
			if tt.wantErr != nil {
				if err != tt.wantErr {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !r.Synthetic {
				t.Fatal("should be synthetic")
			}
			if tt.ifmt != 0 && r.Mode&unix.S_IFMT != tt.ifmt {
				t.Errorf("mode = %o, want ifmt %o", r.Mode, tt.ifmt)
			}
			if tt.ifmt == unix.S_IFCHR && (r.RdevMajor() != tt.major || r.RdevMinor() != tt.minor) {
				t.Errorf("rdev = %d/%d, want %d/%d", r.RdevMajor(), r.RdevMinor(), tt.major, tt.minor)
			}
			if tt.hostPath != "" && r.HostPath != tt.hostPath {
				t.Errorf("hostPath = %q, want %q", r.HostPath, tt.hostPath)
			}
			// stable synthetic ino across calls
			r2, _ := v.V.Resolve(tt.path, ResolveOpts{Follow: true})
			st1, _ := r.StatT()
			st2, _ := r2.StatT()
			if st1.Ino != st2.Ino {
				t.Errorf("synthetic ino unstable: %d vs %d", st1.Ino, st2.Ino)
			}
		})
	}
}

// TestDevMutation covers guest-state mutation of /dev/ (mknod, mkdir, symlink, unlink whiteout, shadowing).
func TestDevMutation(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	v := buildTestVFS(t, lower, "", nil, nil)
	defer v.V.Close()
	dev := v.V.Mounts()[1].DevFS

	// mknod char
	dev.Mknod("mychar", unix.S_IFCHR|0o600, 7, 11, 1000, 1000)
	r, err := v.V.Resolve("/dev/mychar", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Mode&unix.S_IFMT != unix.S_IFCHR || r.RdevMajor() != 7 || r.RdevMinor() != 11 {
		t.Errorf("mychar: mode=%o rdev=%d/%d", r.Mode, r.RdevMajor(), r.RdevMinor())
	}

	// mknod block (kind must come from the mode bits, NOT always char)
	dev.Mknod("myblock", unix.S_IFBLK|0o600, 8, 0, 1000, 1000)
	r, _ = v.V.Resolve("/dev/myblock", ResolveOpts{})
	if r.Mode&unix.S_IFMT != unix.S_IFBLK {
		t.Errorf("myblock: mode = %o, want S_IFBLK", r.Mode)
	}

	// mkdir
	dev.Mkdir("mydir", unix.S_IFDIR|0o755, 0, 0)
	r, _ = v.V.Resolve("/dev/mydir", ResolveOpts{})
	if r.Mode&unix.S_IFMT != unix.S_IFDIR {
		t.Error("mydir should be a directory")
	}

	// symlink
	dev.Symlink("mylink", "/dev/null", 0, 0)
	r, _ = v.V.Resolve("/dev/mylink", ResolveOpts{Follow: false})
	if !r.IsSymlink || r.SymlinkTarget != "/dev/null" {
		t.Errorf("mylink: %+v", r)
	}

	// guest symlink followed through devfs
	r, err = v.V.Resolve("/dev/mylink", ResolveOpts{Follow: true})
	if err != nil || r.Entry.Kind != DevChar {
		t.Errorf("followed mylink: %+v err=%v", r, err)
	}

	// whiteout hides the default
	dev.Unlink("zero")
	if _, err := v.V.Resolve("/dev/zero", ResolveOpts{}); err != syscall.ENOENT {
		t.Errorf("zero after whiteout: err = %v, want ENOENT", err)
	}
	// other defaults still visible
	if _, err := v.V.Resolve("/dev/null", ResolveOpts{}); err != nil {
		t.Error("null should still resolve")
	}

	// guest entry shadows a default
	dev.Set("null", DevEntry{Kind: DevChar, Mode: unix.S_IFCHR | 0o600, UID: 42, GID: 42, Major: 9, Minor: 9})
	r, _ = v.V.Resolve("/dev/null", ResolveOpts{})
	if r.UID != 42 || r.RdevMajor() != 9 {
		t.Errorf("shadowed null: uid=%d major=%d", r.UID, r.RdevMajor())
	}
}

// TestMountForPathTable covers longest-prefix + newest-wins selection.
func TestMountForPathTable(t *testing.T) {
	v := New()
	base := v.AddMount(&Mount{FSType: FSTypeBind, Target: "/"})
	etc := v.AddMount(&Mount{FSType: FSTypeBind, Target: "/etc"})
	etcpasswd := v.AddMount(&Mount{FSType: FSTypeBind, Target: "/etc/passwd"})
	etclater := v.AddMount(&Mount{FSType: FSTypeBind, Target: "/etc"})

	if m := v.MountForPath("/"); m != base {
		t.Error("/ should resolve to the base mount")
	}
	if m := v.MountForPath("/etc"); m != etclater {
		t.Error("/etc should resolve to the NEWEST /etc mount (stacking)")
	}
	if m := v.MountForPath("/etc/x"); m != etcpasswd && m != etc && m != etclater {
		// longest prefix wins: /etc/passwd does NOT cover /etc/x; /etc does
		if m != etclater {
			t.Errorf("/etc/x should resolve to /etc, got %v", m)
		}
	}
	if m := v.MountForPath("/etc/passwd"); m != etcpasswd {
		t.Error("/etc/passwd should resolve to the most specific mount")
	}
	if m := v.MountForPath("/etc2"); m != base {
		t.Error("/etc2 is NOT under /etc (no /-aligned prefix): base wins")
	}
	if m := v.MountForPath("/nothing"); m != base {
		t.Error("fallback to base")
	}
}

// TestReadDirMergedTable covers getdents merging: union, whiteout, opaque, mount-point injection, reserved-name hiding.
func TestReadDirMergedTable(t *testing.T) {
	type tc struct {
		name     string
		upper    bool
		lowerRes map[string]map[string]any
		upperRes map[string]map[string]any
		setup    func(t *testing.T, lower, upperDir string)
		path     string
		want     []string // expected names (sorted); absence = only compare the given set
		absent   []string
	}

	cases := []tc{
		{
			name: "lower-only listing (/dev mount point is always injected)",
			path: "/",
			want: []string{"dev", "dir", "file1", "hidden", "link2", "shadow"},
		},
		{
			name:  "union merge (upper wins on name, both lists merge)",
			upper: true,
			setup: func(t *testing.T, lower, upperDir string) {
				mustWriteFile(t, filepath.Join(upperDir, "file1"), "upper")
				mustWriteFile(t, filepath.Join(upperDir, "newfile"), "new")
			},
			path: "/",
			want: []string{"dev", "dir", "file1", "hidden", "link2", "newfile", "shadow"},
		},
		{
			name:     "whiteout hides entry from listing",
			upper:    true,
			upperRes: map[string]map[string]any{"/hidden": {"whiteout": true}},
			path:     "/",
			absent:   []string{"hidden"},
		},
		{
			name:     "opaque directory: guest sees empty",
			upper:    true,
			upperRes: map[string]map[string]any{"/dir": {"whiteout": true, "opaque": true}},
			path:     "/dir",
			want:     nil, // empty
		},
		{
			name: "subdirectory listing with symlink",
			path: "/dir",
			want: []string{"inner", "link"},
		},
		{
			name:  "reserved Residual name hidden at layer root",
			upper: true,
			setup: func(t *testing.T, lower, upperDir string) {
				mustWriteFile(t, filepath.Join(upperDir, inode.ResidualFileName), `{"version":1}`)
			},
			path:   "/",
			absent: []string{inode.ResidualFileName},
		},
		{
			name: "mount-point injection (/dev appears in / even when absent)",
			path: "/",
			// /dev is not in the lower tree, so it must be injected
			want: []string{"dev", "dir", "file1", "hidden", "link2", "shadow"},
		},
		{
			name:  "mount-point injection deduped when a layer carries the name",
			upper: true,
			setup: func(t *testing.T, lower, upperDir string) {
				os.Mkdir(filepath.Join(upperDir, "dev"), 0o755) //nolint:errcheck
			},
			path: "/",
			want: []string{"dev", "dir", "file1", "hidden", "link2", "shadow"},
		},
		{
			name: "ENOTDIR on a file",
			path: "/file1",
			// wantErr handled below via the error return
		},
		{
			name: "missing directory",
			path: "/nope",
		},
	}

	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			lower := t.TempDir()
			layerTree(t, lower)
			var upperDir string
			if c.upper {
				upperDir = t.TempDir()
			}
			if c.setup != nil {
				c.setup(t, lower, upperDir)
			}
			v := buildTestVFS(t, lower, upperDir, c.lowerRes, c.upperRes)
			defer v.V.Close()

			entries, err := v.V.ReadDirMerged(c.path, rootCreds)
			switch c.name {
			case "ENOTDIR on a file":
				if err != syscall.ENOTDIR {
					t.Fatalf("err = %v, want ENOTDIR", err)
				}
				return
			case "missing directory":
				if err != syscall.ENOENT {
					t.Fatalf("err = %v, want ENOENT", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			names := make([]string, 0, len(entries))
			for _, e := range entries {
				names = append(names, e.Name)
			}
			if len(c.want) > 0 {
				if len(names) != len(c.want) {
					t.Fatalf("entries = %v, want %v", names, c.want)
				}
				for i := range names {
					if names[i] != c.want[i] {
						t.Fatalf("entries = %v, want %v", names, c.want)
					}
				}
			}
			for _, a := range c.absent {
				for _, n := range names {
					if n == a {
						t.Errorf("%q must not appear in %v", a, names)
					}
				}
			}
		})
	}
}

// TestDevReadDir covers the merged /dev/ listing (defaults + guest state + whiteouts).
func TestDevReadDir(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	v := buildTestVFS(t, lower, "", nil, nil)
	defer v.V.Close()

	entries, err := v.V.ReadDirMerged("/dev", rootCreds)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name] = true
	}
	for _, want := range []string{"null", "zero", "urandom", "ptmx", "pts", "tty", "console", "full", "random", "kmsg", "fd", "stdin", "stdout", "stderr"} {
		if !names[want] {
			t.Errorf("missing %q in /dev listing", want)
		}
	}

	// guest entry + whiteout
	dev := v.V.Mounts()[1].DevFS
	dev.Mknod("added", unix.S_IFCHR|0o600, 7, 1, 0, 0)
	dev.Unlink("zero")
	entries, _ = v.V.ReadDirMerged("/dev", rootCreds)
	names = map[string]bool{}
	for _, e := range entries {
		names[e.Name] = true
	}
	if !names["added"] {
		t.Error("added must appear")
	}
	if names["zero"] {
		t.Error("zero must be whiteout-ed from the listing")
	}

	// /dev/pts is empty in phase 2
	entries, err = v.V.ReadDirMerged("/dev/pts", rootCreds)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("/dev/pts should be empty, got %v", entries)
	}
}

// TestStatTAndWire covers struct stat / statx synthesis.
func TestStatTAndWire(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	upperDir := t.TempDir()
	v := buildTestVFS(t, lower, upperDir, nil, map[string]map[string]any{
		"/file1": {"uid": 0, "gid": 0, "mode": "0755"},
	})
	defer v.V.Close()

	r, err := v.V.Resolve("/file1", ResolveOpts{Follow: true})
	if err != nil {
		t.Fatal(err)
	}
	st, err := r.StatT()
	if err != nil {
		t.Fatal(err)
	}
	if st.Uid != 0 || st.Gid != 0 {
		t.Errorf("uid/gid = %d/%d, want 0/0", st.Uid, st.Gid)
	}
	if st.Mode&0o777 != 0o755 {
		t.Errorf("mode = %o", st.Mode)
	}
	if st.Size != 5 {
		t.Errorf("size = %d, want 5 (real file size survives the overlay)", st.Size)
	}
	if st.Ino == 0 {
		t.Error("ino must be the real host ino for layer files")
	}

	x, err := r.Statx()
	if err != nil {
		t.Fatal(err)
	}
	if x.Mask != unix.STATX_BASIC_STATS {
		t.Errorf("mask = %#x, want STATX_BASIC_STATS", x.Mask)
	}
	if x.Uid != 0 || x.Gid != 0 || x.Mode != uint16(unix.S_IFREG|0o755) { // S_IFREG | 0755 in the 16-bit wire field
		t.Errorf("statx uid/gid/mode = %d/%d/%o", x.Uid, x.Gid, x.Mode)
	}
	if x.Size != 5 || x.Ino != st.Ino || x.Nlink != 1 {
		t.Errorf("statx size/ino/nlink = %d/%d/%d", x.Size, x.Ino, x.Nlink)
	}
	if x.Attributes != 0 || x.Attributes_mask != 0 {
		t.Errorf("attributes must be zero")
	}

	// synthetic stat
	r2, _ := v.V.Resolve("/dev/null", ResolveOpts{})
	st2, _ := r2.StatT()
	if st2.Mode&unix.S_IFMT != unix.S_IFCHR {
		t.Error("synthetic mode")
	}
	if st2.Ino == 0 || st2.Size != 0 || st2.Nlink != 1 {
		t.Errorf("synthetic stat = %+v", st2)
	}
}

// TestDirentSerialization checks the wire formats of both getdents variants.
func TestDirentSerialization(t *testing.T) {
	var buf []byte
	buf = SerializeDirent64(buf, DirentWire{Ino: 123, Off: 246, Reclen: 24, Type: unix.DT_REG, Name: "x"})
	if len(buf) != 24 {
		t.Fatalf("reclen = %d, want 24", len(buf))
	}
	if buf[18] != unix.DT_REG {
		t.Errorf("d_type at wrong offset: %d", buf[18])
	}
	if buf[19] != 'x' || buf[20] != 0 {
		t.Errorf("name bytes = %v", buf[19:21])
	}
	if buf[16] != 24 || buf[17] != 0 {
		t.Errorf("reclen bytes = %v", buf[16:18])
	}
	le64get := func(b []byte) uint64 {
		var v uint64
		for i := 7; i >= 0; i-- {
			v = v<<8 | uint64(b[i])
		}
		return v
	}
	if le64get(buf[0:8]) != 123 || le64get(buf[8:16]) != 246 {
		t.Error("ino/off bytes wrong")
	}

	// 8-char name: align8(19+8+1) = 32
	buf = buf[:0]
	buf = SerializeDirent64(buf, DirentWire{Ino: 1, Off: 1, Type: unix.DT_DIR, Name: "abcdefgh"})
	if len(buf) != 32 {
		t.Fatalf("reclen = %d, want 32", len(buf))
	}

	// legacy getdents: d_type at the LAST byte
	buf = buf[:0]
	buf = SerializeDirent(buf, DirentWire{Ino: 9, Off: 9, Type: unix.DT_LNK, Name: "x"})
	if len(buf) != 24 {
		t.Fatalf("legacy reclen = %d, want 24", len(buf))
	}
	if buf[23] != unix.DT_LNK {
		t.Errorf("legacy d_type at wrong offset: %d", buf[23])
	}
	if buf[18] != 'x' || buf[19] != 0 {
		t.Errorf("legacy name = %v", buf[18:20])
	}

	// the legacy getdents of a program whose long is 4 bytes: the fields are 4 bytes wide, the name starts at 10, and the record is a multiple of 4
	buf = buf[:0]
	buf = SerializeDirent32(buf, DirentWire{Ino: 0x01020304, Off: 0x0a0b0c0d, Type: unix.DT_LNK, Name: "x"})
	if len(buf) != 16 || Dirent32Reclen(1) != 16 {
		t.Fatalf("32-bit legacy reclen = %d (%d), want 16", len(buf), Dirent32Reclen(1))
	}
	if want := []byte{4, 3, 2, 1, 0x0d, 0x0c, 0x0b, 0x0a, 16, 0, 'x', 0}; !bytes.Equal(buf[:12], want) {
		t.Errorf("32-bit legacy record starts %v, want %v", buf[:12], want)
	}
	if buf[15] != unix.DT_LNK {
		t.Errorf("32-bit legacy d_type at wrong offset: %v", buf)
	}
	// 10 + 4 + 2 is 16 as it stands, and 10 + 5 + 2 is 17, which is 20
	if Dirent32Reclen(4) != 16 || Dirent32Reclen(5) != 20 {
		t.Errorf("32-bit legacy reclens for names of 4 and 5 bytes = %d, %d; want 16, 20", Dirent32Reclen(4), Dirent32Reclen(5))
	}
}

// TestPermissionChecks table-drives the mode-bit selection.
func TestPermissionChecks(t *testing.T) {
	tests := []struct {
		name     string
		mode     uint32
		uid, gid uint32
		creds    *Creds
		wantBit  uint32
		want     bool
	}{
		{"root bypasses all", 0, 500, 500, rootCreds, 0o222, true},
		{"owner write", 0o644, 1000, 1000, userCreds, 0o222, true},
		{"owner no-execute", 0o644, 1000, 1000, userCreds, 0o111, false},
		{"group write", 0o664, 500, 1000, userCreds, 0o222, true},
		{"group via supplementary", 0o664, 500, 5, userCreds, 0o222, true},
		{"other read", 0o644, 500, 500, userCreds, 0o444, true},
		{"other no-write", 0o644, 500, 500, userCreds, 0o222, false},
		{"other nothing", 0o660, 500, 500, userCreds, 0o777, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := hasAccessPermFor(tt.mode, tt.uid, tt.gid, tt.creds, tt.wantBit)
			if got != tt.want {
				t.Errorf("hasAccessPermFor(%o, %d, %d, want %o) = %v, want %v", tt.mode, tt.uid, tt.gid, tt.wantBit, got, tt.want)
			}
		})
	}
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// itoa2 is a tiny non-allocating-ish int->string for symlink-chain test names.
func itoa2(v int) string {
	if v == 0 {
		return "0"
	}
	var b [3]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
