package vfs

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/vfs/upper"
)

// fakeFileInfo is an fs.FileInfo whose Sys() is not a *syscall.Stat_t (exercises the StatT/Statx EIO path).
type fakeFileInfo struct {
	name string
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() fs.FileMode  { return 0o644 }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return struct{}{} }

// TestResolveEdgePaths covers the resolution edge branches: empty name, ENAMETOOLONG, empty mount table, non-"/dev" devtmpfs target.
func TestResolveEdgePaths(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)

	// empty name resolves the root
	v := buildTestVFS(t, lower, "", nil, nil)
	r, err := v.V.Resolve("", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if r.VPath != "/" || r.Mode&unix.S_IFMT != unix.S_IFDIR {
		t.Errorf("Resolve(\"\") = %q %o, want / dir", r.VPath, r.Mode)
	}

	// a >4096-char path is ENAMETOOLONG before any lookup
	if _, err := v.V.Resolve("/"+strings.Repeat("a", 5000), ResolveOpts{}); err != syscall.ENAMETOOLONG {
		t.Errorf("long path: err = %v, want ENAMETOOLONG", err)
	}
	v.V.Close()

	// an empty mount table covers nothing: ENOENT (misconfigured table; the base mount at / should always be present)
	empty := New()
	if _, err := empty.Resolve("/x", ResolveOpts{}); err != syscall.ENOENT {
		t.Errorf("empty table: err = %v, want ENOENT", err)
	}

	// a devtmpfs mount whose target is not /dev: splitDevPath cannot parse it, everything under it is ENOENT (except the target itself)
	odd := New()
	odd.AddMount(&Mount{FSType: FSTypeDevtmpfs, Target: "/fake-dev", DevFS: NewDevFS()})
	if _, err := odd.Resolve("/fake-dev", ResolveOpts{}); err != nil {
		t.Errorf("/fake-dev itself: err = %v", err)
	}
	if _, err := odd.Resolve("/fake-dev/null", ResolveOpts{}); err != syscall.ENOENT {
		t.Errorf("/fake-dev/null: err = %v, want ENOENT", err)
	}

	// a bind mount with no layers: its target resolves ENOENT (lookupComponent finds no layer carrying the root)
	nolayers := New()
	nolayers.AddMount(&Mount{FSType: FSTypeBind, Target: "/empty", SupervisorOwned: true})
	if _, err := nolayers.Resolve("/empty", ResolveOpts{}); err != syscall.ENOENT {
		t.Errorf("/empty (no layers): err = %v, want ENOENT", err)
	}
}

// TestResolveBackendErrors covers the errno mapping for real kernel failures (EACCES on a locked directory).  Skipped under root: the kernel lets root through.
func TestResolveBackendErrors(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses DAC: kernel-side EACCES is not reproducible")
	}
	lower := t.TempDir()
	layerTree(t, lower)
	locked := filepath.Join(lower, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(locked, "secret"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) }) //nolint:errcheck

	v := buildTestVFS(t, lower, "", nil, nil)
	defer v.V.Close()

	// as a non-root guest, the virtual traversal check on the locked dir fails EACCES (mode 0, owner is the supervisor's uid, guest is neither)
	creds := &Creds{RUID: 12345, EUID: 12345, RGID: 12345, EGID: 12345}
	if _, err := v.V.Resolve("/locked/secret", ResolveOpts{Creds: creds}); err != syscall.EACCES {
		t.Errorf("/locked/secret as guest: err = %v, want EACCES", err)
	}
	// as virtual root the traversal check is bypassed, so the kernel's own Lstat fails EACCES instead (the errnoOf mapping in lookupComponent)
	if _, err := v.V.Resolve("/locked/secret", ResolveOpts{Creds: rootCreds}); err != syscall.EACCES {
		t.Errorf("/locked/secret as root: err = %v, want EACCES (kernel-side)", err)
	}
}

// TestDevSymlinkDefault covers the devfs default-symlink kind (stdin/stdout/stderr).
func TestDevSymlinkDefault(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	v := buildTestVFS(t, lower, "", nil, nil)
	defer v.V.Close()

	r, err := v.V.Resolve("/dev/stdin", ResolveOpts{Follow: false})
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsSymlink || r.SymlinkTarget != "/proc/self/fd/0" {
		t.Errorf("/dev/stdin = symlink=%v target=%q, want /proc/self/fd/0", r.IsSymlink, r.SymlinkTarget)
	}
	if r.Mode&unix.S_IFMT != unix.S_IFLNK {
		t.Errorf("/dev/stdin mode = %o, want S_IFLNK", r.Mode)
	}

	// a guest-state devfs symlink followed through to a layer file
	v.V.Mounts()[1].DevFS.Symlink("myout", "/file1", 0, 0)
	r, err = v.V.Resolve("/dev/myout", ResolveOpts{Follow: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.VPath != "/file1" || r.IsSymlink {
		t.Errorf("followed myout = %q symlink=%v, want /file1 final", r.VPath, r.IsSymlink)
	}
}

// TestStatTErrors covers the StatT/Statx error and fallback branches.
func TestStatTErrors(t *testing.T) {
	// synthetic with a zero ino: falls back to 1 (zero is not a valid synthetic ino)
	r := &Resolved{Synthetic: true, Entry: DevEntry{Kind: DevChar, Mode: unix.S_IFCHR | 0o644, Major: 1, Minor: 3}}
	st, err := r.StatT()
	if err != nil {
		t.Fatal(err)
	}
	if st.Ino != 1 || st.Rdev != unix.Mkdev(1, 3) {
		t.Errorf("synthetic fallback stat = ino %d rdev %d", st.Ino, st.Rdev)
	}

	// a non-statx FileInfo: StatT and ToStatxWire must fail EIO, not panic
	r2 := &Resolved{Layer: 0, Mode: 0o100644, UID: 1, GID: 1, Info: fakeFileInfo{name: "x"}}
	if _, err := r2.StatT(); err != syscall.EIO {
		t.Errorf("StatT(fake) = %v, want EIO", err)
	}
	if _, err := r2.Statx(); err != syscall.EIO {
		t.Errorf("Statx(fake) = %v, want EIO", err)
	}

	// DirentType with no S_IFMT: DT_UNKNOWN
	if got := DirentType(0o644); got != unix.DT_UNKNOWN {
		t.Errorf("DirentType(0644) = %d, want DT_UNKNOWN", got)
	}
}

// TestReadDirMergedBranches covers the remaining ReadDirMerged branches: synthetic ENOTDIR, reserved-name mount injection, owner-layer read error, non-owner-layer read error.
func TestReadDirMergedBranches(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	upperDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(upperDir, "updir"), 0o755); err != nil {
		t.Fatal(err)
	}
	v := buildTestVFS(t, lower, upperDir, nil, nil)

	// a synthetic non-directory: ENOTDIR
	if _, err := v.V.ReadDirMerged("/dev/null", rootCreds); err != syscall.ENOTDIR {
		t.Errorf("/dev/null listing: err = %v, want ENOTDIR", err)
	}

	// an upper-only directory: the lower layer's ReadDir fails (ENOENT) and is skipped (continue branch)
	entries, err := v.V.ReadDirMerged("/updir", rootCreds)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("/updir = %v, want empty", entries)
	}

	// reserved-name mount injection: a mount at /.simulacra-residual.json is neither listed nor injected at the root
	resMount := v.V.AddMount(&Mount{FSType: FSTypeBind, Target: "/" + ReservedFileName, SupervisorOwned: true})
	entries, err = v.V.ReadDirMerged("/", rootCreds)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name == ReservedFileName {
			t.Errorf("reserved name must not be injected into /: %v", entries)
		}
	}

	// ...and when a layer carries the real file, the injection dedup consults the layers (nameExistsInAnyLayer true branch)
	if err := os.WriteFile(filepath.Join(upperDir, ReservedFileName), []byte(`{"version":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	entries, err = v.V.ReadDirMerged("/", rootCreds)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name == ReservedFileName {
			t.Errorf("reserved name must stay hidden at the root: %v", entries)
		}
	}
	_ = resMount

	// owner-layer read error: a locked directory the supervisor cannot read (skipped under root)
	if os.Geteuid() != 0 {
		locked := filepath.Join(lower, "locked")
		if err := os.Mkdir(locked, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(locked, 0o700) }) //nolint:errcheck
		if _, err := v.V.ReadDirMerged("/locked", rootCreds); err != syscall.EACCES {
			t.Errorf("/locked listing: err = %v, want EACCES", err)
		}

		// a read-but-not-executable directory: Go's File.ReadDir stats each entry (no x bit), so the owner-layer ReadDir itself fails EACCES -- the merged listing reports the error
		ro := filepath.Join(lower, "readonly")
		if err := os.Mkdir(ro, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ro, "inner"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(ro, 0o400); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(ro, 0o700) }) //nolint:errcheck
		if _, err := v.V.ReadDirMerged("/readonly", rootCreds); err != syscall.EACCES {
			t.Errorf("/readonly listing: err = %v, want EACCES", err)
		}
	}

	v.V.Close()
}

// TestMountResidualFor covers ResidualFor bounds and the itoa zero branch.
func TestMountResidualFor(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	v := buildTestVFS(t, lower, "", nil, nil)
	m := v.V.Mounts()[0]

	if m.ResidualFor(-1) != nil || m.ResidualFor(len(m.Layers)) != nil {
		t.Error("ResidualFor out-of-range must return nil")
	}
	if got := itoa(0); got != "0" {
		t.Errorf("itoa(0) = %q, want \"0\"", got)
	}
	v.V.Close()
}

// TestJoinSymlinkTargetDirect covers the relative-target join, including the defensive "."-parent branch.
func TestJoinSymlinkTargetDirect(t *testing.T) {
	if got := joinSymlinkTarget(&Resolved{VPath: "/a/b"}, "c/d"); got != "/a/c/d" {
		t.Errorf("relative join = %q, want /a/c/d", got)
	}
	if got := joinSymlinkTarget(&Resolved{VPath: "/a/b"}, "/x/y"); got != "/x/y" {
		t.Errorf("absolute join = %q, want /x/y", got)
	}
	if got := joinSymlinkTarget(&Resolved{VPath: "/a/b"}, "../../x"); got != "/a/../../x" { // dot-dot is applied by resolution, once what precedes it is known
		t.Errorf("dot-dot join = %q, want it left in place", got)
	}
	if got := joinSymlinkTarget(&Resolved{VPath: "x"}, "y"); got != "/y" {
		t.Errorf("dot-parent defensive = %q, want /y", got)
	}
}

// TestIntermediateSymlinkWalk covers the kernel's walk-time symlink following: a symlink at an intermediate component is followed (even under lstat semantics, which only stop at the FINAL component), a symlink to a non-directory is ENOTDIR when descended, and a symlink cycle is ELOOP.
func TestIntermediateSymlinkWalk(t *testing.T) {
	lower := t.TempDir()
	// real directory with a file inside
	if err := os.Mkdir(filepath.Join(lower, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lower, "real", "inner.txt"), []byte("in"), 0o644); err != nil {
		t.Fatal(err)
	}
	// symlink to the directory (relative target)
	if err := os.Symlink("real", filepath.Join(lower, "dlink")); err != nil {
		t.Fatal(err)
	}
	// a regular file and a symlink to it
	if err := os.WriteFile(filepath.Join(lower, "plain"), []byte("p"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("plain", filepath.Join(lower, "flink")); err != nil {
		t.Fatal(err)
	}
	// a cycle
	if err := os.Symlink("b", filepath.Join(lower, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a", filepath.Join(lower, "b")); err != nil {
		t.Fatal(err)
	}

	v := buildTestVFS(t, lower, "", nil, nil)
	defer v.V.Close()

	// intermediate symlink followed even without final-follow (lstat semantics)
	r, err := v.V.Resolve("/dlink/inner.txt", ResolveOpts{Follow: false})
	if err != nil {
		t.Fatalf("lstat through intermediate symlink: err = %v", err)
	}
	// VPath is the post-follow path (/real/inner.txt): resolution reports where the walk ended
	if r.VPath != "/real/inner.txt" || r.Mode&unix.S_IFMT != unix.S_IFREG {
		t.Errorf("Resolve = %q %o, want /real/inner.txt reg", r.VPath, r.Mode)
	}
	if r.HostPath != filepath.Join(lower, "real", "inner.txt") {
		t.Errorf("HostPath = %q, want %q", r.HostPath, filepath.Join(lower, "real", "inner.txt"))
	}

	// the intermediate symlink itself: lstat stops at the final component
	r, err = v.V.Resolve("/dlink", ResolveOpts{Follow: false})
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsSymlink || r.SymlinkTarget != "real" {
		t.Errorf("lstat /dlink = symlink=%v target=%q, want symlink real", r.IsSymlink, r.SymlinkTarget)
	}

	// descending through a symlink to a FILE is ENOTDIR
	if _, err := v.V.Resolve("/flink/x", ResolveOpts{}); err != syscall.ENOTDIR {
		t.Errorf("flink/x: err = %v, want ENOTDIR", err)
	}

	// a symlink cycle is ELOOP
	if _, err := v.V.Resolve("/a/x", ResolveOpts{}); err != syscall.ELOOP {
		t.Errorf("a/x: err = %v, want ELOOP", err)
	}

	// an absolute-target symlink in the middle of the path (absolute targets resolve from the VIRTUAL root -- here /real exists in the base layer)
	if err := os.Symlink("/real", filepath.Join(lower, "absl")); err != nil {
		t.Fatal(err)
	}
	r, err = v.V.Resolve("/absl/inner.txt", ResolveOpts{Follow: false})
	if err != nil {
		t.Fatal(err)
	}
	if r.VPath != "/real/inner.txt" || r.Mode&unix.S_IFMT != unix.S_IFREG {
		t.Errorf("absl/inner.txt = %q %o, want /real/inner.txt reg", r.VPath, r.Mode)
	}
}

// TestDirentReclens covers the exported record-length formulas: both wire formats are align_to_8(19 + namlen + 1) for every namlen.
func TestDirentReclens(t *testing.T) {
	for _, n := range []int{0, 1, 8, 9, 15, 255} {
		want := align8(19 + n + 1)
		if got := Dirent64Reclen(n); got != want {
			t.Errorf("Dirent64Reclen(%d) = %d, want %d", n, got, want)
		}
		if got := DirentReclen(n); got != want {
			t.Errorf("DirentReclen(%d) = %d, want %d (identical formula)", n, got, want)
		}
	}
}

// not even root executes what nobody may: the one rule beside the access predicate that depends on the mode alone
func TestNobodyMayExecute(t *testing.T) {
	for _, tt := range []struct {
		name string
		mode uint32
		want bool
	}{
		{"regular file, no execute bit", unix.S_IFREG | 0o644, true},
		{"regular file, one execute bit", unix.S_IFREG | 0o001, false},
		{"regular file, setuid but no execute bit", unix.S_IFREG | 0o4644, true},
		{"directory, no execute bit: searched, not executed", unix.S_IFDIR | 0o600, false},
		{"symlink, whose mode is nominal", unix.S_IFLNK | 0o777, false},
	} {
		if got := (&Resolved{Mode: tt.mode}).NobodyMayExecute(); got != tt.want {
			t.Errorf("%s: NobodyMayExecute = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// TestHasAccessPermMethod covers the Resolved method wrapper over hasAccessPermFor.
func TestHasAccessPermMethod(t *testing.T) {
	r := &Resolved{Mode: unix.S_IFREG | 0o640, UID: 1000, GID: 1000}
	if !r.HasAccessPerm(&Creds{EUID: 0}, 0o222) {
		t.Error("virtual root must bypass the check")
	}
	if !r.HasAccessPerm(&Creds{EUID: 1000}, 0o444|0o222) {
		t.Error("owner rw on 0640")
	}
	if r.HasAccessPerm(&Creds{EUID: 1000}, 0o111) {
		t.Error("owner x on 0640 must fail")
	}
	if !r.HasAccessPerm(&Creds{EUID: 555, EGID: 1000}, 0o444) {
		t.Error("group r on 0640")
	}
	if !r.HasAccessPerm(&Creds{EUID: 555, Groups: []uint32{1000}}, 0o444) {
		t.Error("supplementary-group r on 0640")
	}
	// 0640 has no other bits; 0644 grants other read
	r2 := &Resolved{Mode: unix.S_IFREG | 0o644, UID: 1000, GID: 1000}
	if !r2.HasAccessPerm(&Creds{EUID: 555, EGID: 555}, 0o444) {
		t.Error("other r on 0644")
	}
	if r.HasAccessPerm(&Creds{EUID: 555, EGID: 555}, 0o444|0o222|0o111) {
		t.Error("other rwx on 0640 must fail")
	}
}

// TestWritableIndexAndDirNeedsMerge covers the mount-layer helpers the getdents/open paths consult.
func TestWritableIndexAndDirNeedsMerge(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	upperDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(upperDir, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	v := buildTestVFS(t, lower, upperDir, nil, nil)
	m := v.V.MountForPath("/")

	// with a writable upper: index 0 (topmost first)
	if got := m.WritableIndex(); got != 0 {
		t.Errorf("WritableIndex with upper = %d, want 0", got)
	}

	// /dir exists in BOTH layers: a merged view is needed
	r, err := v.V.Resolve("/dir", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if !v.V.DirNeedsMerge(r) {
		t.Error("/dir visible in two layers must need a merged view")
	}
	// /updir... not in this fixture; use the single-layer /file1 directory-free case: a file never needs merge
	rf, err := v.V.Resolve("/file1", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if v.V.DirNeedsMerge(rf) {
		t.Error("a single-layer file must not need merge")
	}

	// synthetic entries always need the supervisor-served view
	rd, err := v.V.Resolve("/dev/null", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if !v.V.DirNeedsMerge(rd) {
		t.Error("synthetic /dev/null must need the served view")
	}
	if !rd.Synthetic {
		t.Error("dev/null resolution must be synthetic")
	}

	// a mount with no writable layer answers -1
	lowerOnly := New()
	lb, err := upper.New(lower)
	if err != nil {
		t.Fatal(err)
	}
	mo := lowerOnly.AddMount(&Mount{FSType: FSTypeBind, Target: "/", Layers: []Layer{{Backend: lb}}, SupervisorOwned: true})
	if got := mo.WritableIndex(); got != -1 {
		t.Errorf("WritableIndex without upper = %d, want -1", got)
	}
}

// TestCopyUp covers the COW primitive: a lower-layer file copied into the writable upper, the already-upper no-op, and the no-writable-layer no-op.
func TestCopyUp(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	upperDir := t.TempDir()
	v := buildTestVFS(t, lower, upperDir, nil, nil)

	// lower-owned file: the copy lands in the upper with content and the upper's host path is returned
	r, err := v.V.Resolve("/file1", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Layer != 1 {
		t.Fatalf("file1 must resolve in the lower layer (layer %d)", r.Layer)
	}
	newPath, err := v.V.CopyUp(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(newPath, upperDir) {
		t.Errorf("CopyUp returned %q, want a path under the upper", newPath)
	}
	if b, err := os.ReadFile(newPath); err != nil || string(b) != "hello" {
		t.Errorf("copied file content = %q err %v, want hello", b, err)
	}

	// now the same virtual path resolves in the upper: CopyUp is a no-op returning the current path
	r2, err := v.V.Resolve("/file1", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if r2.Layer != 0 {
		t.Fatalf("file1 must resolve in the upper after copy-up (layer %d)", r2.Layer)
	}
	same, err := v.V.CopyUp(r2)
	if err != nil || same != r2.HostPath {
		t.Errorf("CopyUp no-op = (%q, %v), want (%q, nil)", same, err, r2.HostPath)
	}

	// no writable layer: no-op
	lowerOnly := New()
	lb, err := upper.New(lower)
	if err != nil {
		t.Fatal(err)
	}
	lowerOnly.AddMount(&Mount{FSType: FSTypeBind, Target: "/", Layers: []Layer{{Backend: lb}}, SupervisorOwned: true})
	r3, err := lowerOnly.Resolve("/file1", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	same3, err := lowerOnly.CopyUp(r3)
	if err != nil || same3 != r3.HostPath {
		t.Errorf("CopyUp without a writable layer = (%q, %v), want no-op", same3, err)
	}
}

// TestDevPathBranches covers the devfs resolution branches: an intermediate dev symlink returned for following, the final-lookup ENOENT, and a dev directory's passthrough host path.
func TestDevPathBranches(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	v := buildTestVFS(t, lower, "", nil, nil)
	var dev *Mount
	for _, m := range v.V.Mounts() {
		if m.FSType == FSTypeDevtmpfs {
			dev = m
		}
	}
	if dev == nil {
		t.Fatal("no devtmpfs mount")
	}

	// a mid-path dev symlink: resolve returns the symlink plus the remaining path
	dev.DevFS.Set("midsym", DevEntry{Kind: DevSymlink, Mode: unix.S_IFLNK | 0o777, UID: 0, GID: 0, Symlink: "/dir"})
	r, err := v.V.Resolve("/dev/midsym/inner", ResolveOpts{Follow: true})
	if err != nil {
		t.Fatalf("/dev/midsym/inner: %v", err)
	}
	if r.VPath != "/dir/inner" || r.Mode&unix.S_IFMT != unix.S_IFREG {
		t.Errorf("followed midsym/inner = %q %o, want /dir/inner reg", r.VPath, r.Mode)
	}
	// without following: the symlink itself, with the remainder
	rl, rem, err := v.V.resolveDev(dev, "/dev/midsym/inner")
	if err != nil {
		t.Fatalf("resolveDev midsym: %v", err)
	}
	if !rl.IsSymlink || rl.SymlinkTarget != "/dir" || rem != "/inner" {
		t.Errorf("midsym = %+v rem %q, want symlink /dir rem /inner", rl, rem)
	}

	// an unknown final dev component: ENOENT at the final lookup
	if _, err := v.V.Resolve("/dev/nope", ResolveOpts{}); err != syscall.ENOENT {
		t.Errorf("/dev/nope: err = %v, want ENOENT", err)
	}

	// a dev directory: the passthrough host path is the mount target
	rd, err := v.V.Resolve("/dev/pts", ResolveOpts{})
	if err != nil {
		t.Fatalf("/dev/pts: %v", err)
	}
	if rd.HostPath != "/dev" {
		t.Errorf("/dev/pts HostPath = %q, want /dev", rd.HostPath)
	}
}

// TestMountVPathBranches covers mountVPath through a real mid-path layer symlink on a non-root mount target.
func TestMountVPathBranches(t *testing.T) {
	sub := t.TempDir()
	if err := os.Mkdir(filepath.Join(sub, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "d", "inner"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("d", filepath.Join(sub, "lnk")); err != nil {
		t.Fatal(err)
	}
	sb, err := upper.New(sub)
	if err != nil {
		t.Fatal(err)
	}
	v := New()
	v.AddMount(&Mount{FSType: FSTypeBind, Target: "/sub", Layers: []Layer{{Backend: sb}}, SupervisorOwned: true})

	// the symlink's own finalize runs under its mount-qualified virtual path
	r, err := v.Resolve("/sub/lnk", ResolveOpts{Follow: false})
	if err != nil {
		t.Fatalf("/sub/lnk: %v", err)
	}
	if r.VPath != "/sub/lnk" || !r.IsSymlink {
		t.Errorf("/sub/lnk = %q, want the symlink itself", r.VPath)
	}
	// and following it lands in the mount's own directory (the general mountVPath join)
	r2, err := v.Resolve("/sub/lnk/inner", ResolveOpts{Follow: true})
	if err != nil {
		t.Fatalf("/sub/lnk/inner: %v", err)
	}
	if r2.VPath != "/sub/d/inner" || !strings.HasSuffix(r2.HostPath, filepath.Join(sub, "d", "inner")) {
		t.Errorf("/sub/lnk/inner = (%q, %q), want /sub/d/inner under %s/d/inner", r2.VPath, r2.HostPath, sub)
	}
}

// TestDirNeedsMergeWhiteoutSkip covers the merged-view decision when a lower layer carries a whiteout the upper hides.
func TestDirNeedsMergeWhiteoutSkip(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	upperDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(upperDir, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	// the lower says /dir is whiteout-ed, but the upper provides a real /dir: resolution lands in the upper, and the merged-view count must skip the whiteout layer (one visible layer = no merge)
	v := buildTestVFS(t, lower, upperDir, map[string]map[string]any{"/dir": {"whiteout": true}}, nil)
	r, err := v.V.Resolve("/dir", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Layer != 0 {
		t.Fatalf("/dir must resolve in the upper (layer %d)", r.Layer)
	}
	if v.V.DirNeedsMerge(r) {
		t.Error("a directory visible in exactly one (non-whiteout) layer must not need merge")
	}
}

// TestCopyUpFailure covers the CopyUp error path: a lower-layer file whose parent directory does not exist in the writable upper.
func TestCopyUpFailure(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	upperDir := t.TempDir() // no /subdirectory
	v := buildTestVFS(t, lower, upperDir, nil, nil)
	r, err := v.V.Resolve("/dir/inner", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.V.CopyUp(r); err == nil {
		t.Error("CopyUp of /dir/inner without a /dir in the upper must fail")
	}
}

// TestJoinHostPathSeam covers joinHostPath's duplicate-slash collapse: a layer backend opened with a trailing-slash host path still yields clean resolved host paths.
func TestJoinHostPathSeam(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := upper.New(dir + "/")
	if err != nil {
		t.Fatal(err)
	}
	v := New()
	v.AddMount(&Mount{FSType: FSTypeBind, Target: "/", Layers: []Layer{{Backend: b}}, SupervisorOwned: true})
	r, err := v.Resolve("/f", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if r.HostPath != filepath.Join(dir, "f") {
		t.Errorf("HostPath = %q, want %q (no double slash at the seam)", r.HostPath, filepath.Join(dir, "f"))
	}
}
