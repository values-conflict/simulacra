package upper_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/values-conflict/simulacra/internal/scratch"
	"github.com/values-conflict/simulacra/pkg/vfs/upper"
)

// setupLayer creates a layer directory with a small tree:
//
//	root/
//	├── file1        "hello"
//	├── dir/
//	│   ├── file2    "world"
//	│   └── link -> file2 (symlink)
//	└── link2 -> file1 (symlink)
func setupLayer(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "file1"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dir", "file2"), []byte("world"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("file2", filepath.Join(dir, "dir", "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("file1", filepath.Join(dir, "link2")); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestNew(t *testing.T) {
	dir := setupLayer(t)

	b, err := upper.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if b.Dir() != dir {
		t.Errorf("Dir() = %q, want %q", b.Dir(), dir)
	}

	if _, err := upper.New(dir + "-nonexistent"); err == nil {
		t.Error("expected error for nonexistent dir")
	}
	f := filepath.Join(dir, "file1")
	if _, err := upper.New(f); err == nil {
		t.Error("expected error for non-directory")
	}
}

func TestLstat(t *testing.T) {
	b, _ := upper.New(setupLayer(t))
	defer b.Close()

	info, err := b.Lstat("/file1")
	if err != nil {
		t.Fatal(err)
	}
	if info.IsDir() || info.Size() != 5 {
		t.Errorf("file1: isDir=%v size=%d, want regular file size 5", info.IsDir(), info.Size())
	}

	info, err = b.Lstat("/link2")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Error("link2 should be a symlink (lstat does not follow)")
	}

	info, err = b.Lstat("/")
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() {
		t.Error("root should be a directory")
	}

	if _, err := b.Lstat("/nope"); err == nil {
		t.Error("expected ENOENT for missing path")
	}
}

func TestReadDir(t *testing.T) {
	b, _ := upper.New(setupLayer(t))
	defer b.Close()

	entries, err := b.ReadDir("/")
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	// ReadDir returns name-sorted entries
	want := []string{"dir", "file1", "link2"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("ReadDir(/) = %v, want %v", names, want)
	}

	entries, err = b.ReadDir("/dir")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("ReadDir(/dir) = %d entries, want 2", len(entries))
	}

	if _, err := b.ReadDir("/file1"); err == nil {
		t.Error("expected error for ReadDir on a file")
	}
	if _, err := b.ReadDir("/nope"); err == nil {
		t.Error("expected error for missing dir")
	}
}

func TestReadlink(t *testing.T) {
	b, _ := upper.New(setupLayer(t))
	defer b.Close()

	tgt, err := b.Readlink("/link2")
	if err != nil {
		t.Fatal(err)
	}
	if tgt != "file1" {
		t.Errorf("Readlink(/link2) = %q, want %q", tgt, "file1")
	}
	tgt, err = b.Readlink("/dir/link")
	if err != nil {
		t.Fatal(err)
	}
	if tgt != "file2" {
		t.Errorf("Readlink(/dir/link) = %q, want %q", tgt, "file2")
	}
	if _, err := b.Readlink("/file1"); err == nil {
		t.Error("expected error for Readlink on a regular file")
	}
}

func TestMkdirAndUnlink(t *testing.T) {
	b, _ := upper.New(setupLayer(t))
	defer b.Close()

	if err := b.Mkdir("/newdir", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := b.Mkdir("/newdir/sub", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := b.MkdirAll("/a/b/c", 0o750); err != nil {
		t.Fatal(err)
	}
	if err := b.Mkdir("/file1", 0o755); err == nil {
		t.Error("expected EEXIST for Mkdir over existing file")
	}

	if err := b.Unlink("/newdir"); err == nil {
		t.Error("expected error for Unlink on a non-empty directory")
	}
	if err := b.Rmdir("/newdir/sub"); err != nil {
		t.Fatal(err)
	}
	if err := b.Rmdir("/newdir"); err != nil {
		t.Fatal(err)
	}
	if err := b.Unlink("/file1"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Lstat("/file1"); err == nil {
		t.Error("file1 should be gone")
	}
}

// A name whose directory is not there is what the kernel's own rename says of it (ENOENT), whichever of the two names it is.
func TestRenameFlagsOfNamesWhoseDirectoryIsNotThere(t *testing.T) {
	b, _ := upper.New(setupLayer(t))
	defer b.Close()
	if err := b.RenameFlags("/nodir/a", "/moved", 0); err == nil || !os.IsNotExist(err) {
		t.Errorf("RenameFlags from a name in no directory = %v, want ENOENT", err)
	}
	if err := b.RenameFlags("/file1", "/nodir/moved", 0); err == nil || !os.IsNotExist(err) {
		t.Errorf("RenameFlags to a name in no directory = %v, want ENOENT", err)
	}
}

func TestRenameAndSymlink(t *testing.T) {
	b, _ := upper.New(setupLayer(t))
	defer b.Close()

	if err := b.Rename("/file1", "/moved"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Lstat("/file1"); err == nil {
		t.Error("file1 should be gone after rename")
	}
	info, err := b.Lstat("/moved")
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 5 {
		t.Error("moved file should have the original content size")
	}

	if err := b.Symlink("/moved", "/another-link"); err != nil {
		t.Fatal(err)
	}
	tgt, err := b.Readlink("/another-link")
	if err != nil {
		t.Fatal(err)
	}
	if tgt != "/moved" {
		t.Errorf("symlink target = %q, want %q", tgt, "/moved")
	}
}

func TestMknodAsRegular(t *testing.T) {
	b, _ := upper.New(setupLayer(t))
	defer b.Close()

	if err := b.MknodAsRegular("/devnode", 0o640); err != nil {
		t.Fatal(err)
	}
	info, err := b.Lstat("/devnode")
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() {
		t.Errorf("MknodAsRegular should produce a regular file, got mode %v", info.Mode())
	}
	if perm := info.Mode().Perm(); perm != 0o640 {
		t.Errorf("perm = %o, want 0640", perm)
	}
	if err := b.MknodAsRegular("/devnode", 0o640); err == nil {
		t.Error("expected EEXIST for second MknodAsRegular")
	}
}

func TestCopyFrom(t *testing.T) {
	lower := setupLayer(t)
	upperDir := t.TempDir()

	ub, err := upper.New(upperDir)
	if err != nil {
		t.Fatal(err)
	}
	defer ub.Close()

	if err := ub.CopyFrom(filepath.Join(lower, "file1"), "/file1"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(upperDir, "file1"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "hello" {
		t.Errorf("COW content = %q, want %q", data, "hello")
	}
	// no temp files left behind
	entries, _ := ub.ReadDir("/")
	if len(entries) != 1 {
		t.Errorf("expected 1 entry after COW, got %d", len(entries))
	}

	// COW into a missing subdirectory fails (the parent must pre-exist)
	if err := ub.CopyFrom(filepath.Join(lower, "dir", "file2"), "/sub/file2"); err == nil {
		t.Error("expected error for COW into a missing subdirectory")
	}
	// with the parent present, the COW succeeds
	if err := ub.Mkdir("/sub", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ub.CopyFrom(filepath.Join(lower, "dir", "file2"), "/sub/file2"); err != nil {
		t.Fatal(err)
	}

	// COW over a non-regular source (a symlink)
	if err := ub.CopyFrom(filepath.Join(lower, "link2"), "/bad"); err == nil {
		t.Error("expected error for COW of a symlink source")
	}
	if err := ub.CopyFrom(filepath.Join(lower, "nope"), "/bad2"); err == nil {
		t.Error("expected error for COW of a missing source")
	}

	// a rename that fails (the destination is an existing directory) leaves no temp file behind
	if err := ub.Mkdir("/destdir", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ub.CopyFrom(filepath.Join(lower, "file1"), "/destdir"); err == nil {
		t.Error("expected error for COW over a directory destination")
	}
	if _, err := ub.Lstat("/destdir"); err != nil {
		t.Errorf("the directory destination must survive the failed rename: %v", err)
	}
	entries, _ = ub.ReadDir("/")
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".simulacra-cow-") {
			t.Errorf("failed COW left a temp file: %q", e.Name())
		}
	}
}

func TestCopyFromPreservesMtime(t *testing.T) {
	lower := setupLayer(t)
	upperDir := t.TempDir()
	ub, _ := upper.New(upperDir)
	defer ub.Close()

	src := filepath.Join(lower, "file1")
	st, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := ub.CopyFrom(src, "/file1"); err != nil {
		t.Fatal(err)
	}
	dst, err := os.Stat(filepath.Join(upperDir, "file1"))
	if err != nil {
		t.Fatal(err)
	}
	if !st.ModTime().Equal(dst.ModTime()) {
		t.Errorf("mtime changed: %v -> %v", st.ModTime(), dst.ModTime())
	}
}

func TestNormalize(t *testing.T) {
	b, _ := upper.New(setupLayer(t))
	defer b.Close()

	// "" and "/" both mean the layer root
	for _, p := range []string{"", "/", "./"} {
		info, err := b.Lstat(p)
		if err != nil {
			t.Errorf("Lstat(%q): %v", p, err)
		} else if !info.IsDir() {
			t.Errorf("Lstat(%q): not a dir", p)
		}
	}

	// ".." cannot escape the layer root (os.Root confinement)
	if _, err := b.Lstat("/../etc/passwd"); err == nil {
		t.Error("expected error: .. must not escape the layer root")
	}
	if _, err := b.Lstat(".."); err == nil {
		t.Error("expected error: bare .. must not escape")
	}
}

func TestCopyFromErrors(t *testing.T) {
	srcDir := setupLayer(t)
	dstDir := setupLayer(t)
	b, _ := upper.New(dstDir)
	defer b.Close()

	// missing source
	if err := b.CopyFrom(filepath.Join(srcDir, "nope"), "/new"); err == nil {
		t.Error("expected error for missing source")
	}

	// non-regular source (a directory)
	if err := b.CopyFrom(filepath.Join(srcDir, "dir"), "/new"); err == nil {
		t.Error("expected error for non-regular source (dir)")
	}

	// non-regular source (a symlink)
	if err := b.CopyFrom(filepath.Join(srcDir, "dir", "link"), "/new"); err == nil {
		t.Error("expected error for non-regular source (symlink)")
	}

	// COW temp collision exhaustion: pre-create all 100 temp names, then CopyFrom must give up
	for i := 0; i < 100; i++ {
		var name string
		if i == 0 {
			name = ".simulacra-cow-new"
		} else {
			name = fmt.Sprintf(".simulacra-cow-new-%d", i)
		}
		if err := os.WriteFile(filepath.Join(dstDir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	err := b.CopyFrom(filepath.Join(srcDir, "file1"), "/new")
	if err == nil {
		t.Fatal("expected collision-exhaustion error")
	}
	if !strings.Contains(err.Error(), "too many collisions") {
		t.Errorf("err = %v, want too many collisions", err)
	}
}

// TestNewTrailingSlash covers joinHostPath's duplicate-slash seam: a layer opened with a trailing-slash path still produces clean host paths.
func TestNewTrailingSlash(t *testing.T) {
	dir := setupLayer(t)
	b, err := upper.New(dir + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := b.Lstat("/file1"); err != nil {
		t.Fatalf("Lstat /file1: %v", err)
	}
	if err := b.CopyFrom(filepath.Join(dir, "file1"), "/file1"); err != nil {
		t.Fatal(err)
	}
}

// A layer is of the guest's view of a directory of the host, and a directory that this supervisor holds is its own (a store of real sockets, a directory that a tmpfs is mounted on), which is not in the view: it is not found and not listed, by whatever name the layer meets it, unless the layer is made of what is inside it.
func TestTheSupervisorsOwnDirectoriesAreNotInTheLayer(t *testing.T) {
	parent := setupLayer(t)
	own, err := os.MkdirTemp(parent, scratch.Prefix)
	if err != nil {
		t.Fatal(err)
	}
	release, err := scratch.Hold(own)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := os.Mkdir(filepath.Join(own, "mnt"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(own), filepath.Join(parent, "way-round")); err != nil {
		t.Fatal(err)
	}

	layer, err := upper.New(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer layer.Close() //nolint:errcheck // read only
	if _, err := layer.Lstat("/" + filepath.Base(own)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the supervisor's own directory is found: %v", err)
	}
	if info, err := layer.Lstat("/way-round"); err != nil || info.Mode()&fs.ModeSymlink == 0 {
		t.Errorf("a link to it, which is a link, is not found as one: %v", err) // where it leads is not found, as above
	}
	entries, err := layer.ReadDir("/")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() == filepath.Base(own) {
			t.Error("the supervisor's own directory is listed")
		}
	}
	if len(entries) != 4 { // file1, dir, link2 and the link to it
		t.Errorf("what is not the supervisor's is missing from the listing: %d entries", len(entries))
	}

	inside, err := upper.New(filepath.Join(own, "mnt"))
	if err != nil {
		t.Fatal(err)
	}
	defer inside.Close() //nolint:errcheck // read only
	if _, err := inside.Lstat("/"); err != nil {
		t.Errorf("a layer made of what is in the directory does not have its own root: %v", err)
	}
	if err := os.WriteFile(filepath.Join(own, "mnt", "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := inside.Lstat("/x"); err != nil {
		t.Errorf("a file of a layer that is inside the directory is not found: %v", err)
	}
}
