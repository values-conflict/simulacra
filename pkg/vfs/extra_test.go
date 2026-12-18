package vfs

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/vfs/upper"
	"golang.org/x/sys/unix"
)

// TestDirentType checks the mode->d_type mapping for every file kind.
func TestDirentType(t *testing.T) {
	tests := []struct {
		mode uint32
		want uint8
	}{
		{unix.S_IFREG, unix.DT_REG},
		{unix.S_IFDIR, unix.DT_DIR},
		{unix.S_IFLNK, unix.DT_LNK},
		{unix.S_IFCHR, unix.DT_CHR},
		{unix.S_IFBLK, unix.DT_BLK},
		{unix.S_IFIFO, unix.DT_FIFO},
		{unix.S_IFSOCK, unix.DT_SOCK},
		{unix.S_IFREG | 0o755, unix.DT_REG}, // permission bits don't leak in
	}
	for _, tt := range tests {
		if got := DirentType(tt.mode); got != tt.want {
			t.Errorf("DirentType(%#o) = %d, want %d", tt.mode, got, tt.want)
		}
	}
}

// TestDevFSMeta covers IsDefault, Entries snapshotting, and the mutation surface errors.
func TestDevFSMeta(t *testing.T) {
	d := NewDevFS()

	for _, name := range []string{"null", "zero", "full", "random", "urandom", "kmsg", "tty", "console", "ptmx", "fd", "stdin", "stdout", "stderr", "pts", "shm"} {
		if !d.IsDefault(name) {
			t.Errorf("IsDefault(%q) = false, want true", name)
		}
	}
	if d.IsDefault("nope") {
		t.Error("IsDefault(nope) = true, want false")
	}

	// a guest entry stops a name being a default
	d.Set("null", DevEntry{Kind: DevChar, Mode: unix.S_IFCHR | 0o600, UID: 1, GID: 1, Major: 1, Minor: 3})
	if d.IsDefault("null") {
		t.Error("after Set, IsDefault(null) must be false")
	}

	// Entries is a snapshot (mutations after the call don't leak in)
	snap := d.Entries()
	if _, ok := snap["null"]; !ok {
		t.Fatal("Entries must include the guest entry")
	}
	d.Set("extra", DevEntry{Kind: DevDir, Mode: unix.S_IFDIR | 0o755})
	if _, ok := d.Entries()["extra"]; !ok {
		t.Error("second Entries call must see the new entry")
	}
	if _, ok := snap["extra"]; ok {
		t.Error("the earlier snapshot must not see later mutations")
	}

	// devfs listing through the merged path: guest dir + default coexist
	v := New()
	m := v.AddMount(&Mount{FSType: FSTypeDevtmpfs, Target: "/dev", DevFS: d})
	entries, err := v.ReadDirMerged("/dev", rootCreds)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Name] = true
	}
	if !seen["extra"] || !seen["zero"] || !seen["null"] {
		t.Errorf("merged /dev listing missing entries: %v", seen)
	}
	_ = m
}

// TestRemoveMount covers unmount (the mount stops covering its path).
func TestRemoveMount(t *testing.T) {
	v := New()
	lower := t.TempDir()
	layerTree(t, lower)
	b, err := upper.New(lower)
	if err != nil {
		t.Fatal(err)
	}
	base := &Mount{FSType: FSTypeBind, Target: "/", Layers: []Layer{{Backend: b}}, SupervisorOwned: true}
	v.AddMount(base)
	dev := &Mount{FSType: FSTypeDevtmpfs, Target: "/dev", DevFS: NewDevFS()}
	v.AddMount(dev)

	if _, err := v.Resolve("/dev/null", ResolveOpts{}); err != nil {
		t.Fatal(err)
	}

	v.RemoveMount(dev)
	if v.MountForPath("/dev/null") != base {
		t.Error("after unmount, /dev/null must fall through to the base mount")
	}
	// unmounting a non-present mount is a no-op (no panic)
	v.RemoveMount(dev)

	// unmounting the last mount leaves an empty table (MountForPath nil)
	v.RemoveMount(base)
	if v.MountForPath("/x") != nil {
		t.Error("empty table must return nil")
	}
	if len(v.Mounts()) != 0 {
		t.Error("Mounts must be empty")
	}
}

// TestErrnoOf checks the os/fs -> errno mapping.
func TestErrnoOf(t *testing.T) {
	if errnoOf(os.ErrNotExist) != syscall.ENOENT {
		t.Error("ErrNotExist must map to ENOENT")
	}
	if errnoOf(os.ErrPermission) != syscall.EACCES {
		t.Error("ErrPermission must map to EACCES")
	}
	if errnoOf(os.ErrExist) != syscall.EEXIST {
		t.Error("ErrExist must map to EEXIST")
	}
	if errnoOf(os.ErrInvalid) != syscall.EINVAL {
		t.Error("ErrInvalid must map to EINVAL")
	}
	if errnoOf(syscall.ENOSPC) != syscall.ENOSPC {
		t.Error("raw errno passes through")
	}
	if errnoOf(os.ErrClosed) != syscall.EIO {
		t.Error("unknown error falls back to EIO")
	}
	// the supervisor-facing wrapper
	if ErrnoOf(syscall.EMFILE) != syscall.EMFILE {
		t.Error("ErrnoOf: raw kernel errno passes through unchanged")
	}
	if ErrnoOf(&os.PathError{Op: "open", Err: fs.ErrNotExist}) != syscall.ENOENT {
		t.Error("ErrnoOf: a wrapped fs sentinel maps to its errno")
	}
}

// TestPathHelpers covers the string helpers' edge cases directly.
func TestPathHelpers(t *testing.T) {
	// joinPaths
	if got := joinPaths("/", "a"); got != "/a" {
		t.Errorf("joinPaths(/, a) = %q", got)
	}
	if got := joinPaths("/a/b", "c"); got != "/a/b/c" {
		t.Errorf("joinPaths(/a/b, c) = %q", got)
	}
	if got := joinPaths("/a", ""); got != "/a" {
		t.Errorf("joinPaths(/a, empty) = %q", got)
	}
	if got := joinPaths("/a", "/"); got != "/a" {
		t.Errorf("joinPaths(/a, /) = %q", got)
	}

	// pathWithin
	if got := pathWithin("/", "/x/y"); got != "/x/y" {
		t.Errorf("pathWithin(/, /x/y) = %q", got)
	}
	if got := pathWithin("/foo", "/foo/bar"); got != "/bar" {
		t.Errorf("pathWithin(/foo, /foo/bar) = %q", got)
	}
	if got := pathWithin("/foo", "/foo"); got != "/" {
		t.Errorf("pathWithin(/foo, /foo) = %q", got)
	}

	// pathMatches is "/"-aligned only
	if !pathMatches("/etc", "/etc/passwd") || !pathMatches("/", "/anything") || pathMatches("/etc", "/etc2") {
		t.Error("pathMatches alignment rules")
	}

	// lastComponent edge cases
	if got := lastComponent("/dev"); got != "dev" {
		t.Errorf("lastComponent(/dev) = %q, want dev", got)
	}
	if got := lastComponent("plain"); got != "plain" {
		t.Errorf("lastComponent(plain) = %q", got)
	}

	// splitDevPath
	if name, ok := splitDevPath("/dev"); !ok || name != "" {
		t.Errorf("splitDevPath(/dev) = %q %v, want \"\" true", name, ok)
	}
	if name, ok := splitDevPath("/dev/null"); !ok || name != "null" {
		t.Errorf("splitDevPath(/dev/null) = %q %v", name, ok)
	}
	if name, ok := splitDevPath("/dev/pts/0"); !ok || name != "pts/0" {
		t.Errorf("splitDevPath(/dev/pts/0) = %q %v", name, ok)
	}
	if _, ok := splitDevPath("/etc/passwd"); ok {
		t.Error("splitDevPath(/etc/passwd) must not ok")
	}
}

// TestReadDirMergedErrors covers the error paths of the merged listing.
func TestReadDirMergedErrors(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	v := buildTestVFS(t, lower, "", nil, nil)
	defer v.V.Close()

	// missing directory
	if _, err := v.V.ReadDirMerged("/does-not-exist", rootCreds); err != syscall.ENOENT {
		t.Errorf("missing dir: err = %v, want ENOENT", err)
	}
	// a file is not a directory
	if _, err := v.V.ReadDirMerged("/file1", rootCreds); err != syscall.ENOTDIR {
		t.Errorf("file: err = %v, want ENOTDIR", err)
	}
}

// TestSymlinkTargetFor covers the readlink helper used by getdents (returns the target for a symlink name; "" for non-symlinks and missing names).
func TestSymlinkTargetFor(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	if err := os.Symlink("file1", filepath.Join(lower, "l")); err != nil {
		t.Fatal(err)
	}
	b, err := upper.New(lower)
	if err != nil {
		t.Fatal(err)
	}

	if tgt := symlinkTargetFor(Layer{Backend: b}, "/", "l"); tgt != "file1" {
		t.Errorf("symlink target = %q, want file1", tgt)
	}
	if tgt := symlinkTargetFor(Layer{Backend: b}, "/", "file1"); tgt != "" {
		t.Errorf("regular file target = %q, want empty", tgt)
	}
	if tgt := symlinkTargetFor(Layer{Backend: b}, "/", "nope"); tgt != "" {
		t.Errorf("missing name target = %q, want empty", tgt)
	}
}

// TestStableSyntheticIno covers the ino-cache stability and uniqueness.
func TestStableSyntheticIno(t *testing.T) {
	v := New()
	a := v.AddMount(&Mount{FSType: FSTypeDevtmpfs, Target: "/dev", DevFS: NewDevFS()})
	b := v.AddMount(&Mount{FSType: FSTypeDevtmpfs, Target: "/dev2", DevFS: NewDevFS()})

	i1 := v.stableSyntheticIno(a.ID, "null", 0)
	i2 := v.stableSyntheticIno(a.ID, "null", 0)
	if i1 != i2 {
		t.Errorf("same name unstable: %d vs %d", i1, i2)
	}
	j := v.stableSyntheticIno(a.ID, "zero", 0)
	if j == i1 {
		t.Error("different names must get different inos")
	}
	k := v.stableSyntheticIno(b.ID, "null", 0)
	if k == i1 {
		t.Error("different mounts must get different inos")
	}
	// a nonzero seed is respected (caller-provided ino)
	if got := v.stableSyntheticIno(a.ID, "seeded", 4242); got != 4242 {
		t.Errorf("seeded ino = %d, want 4242", got)
	}
}
