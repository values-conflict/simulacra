package upper

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func newBackend(t *testing.T) (*DirBackend, string) {
	t.Helper()
	dir := t.TempDir()
	b, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() }) //nolint:errcheck // a test's
	return b, dir
}

func TestLinkChmodTruncate(t *testing.T) {
	b, dir := newBackend(t)
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("0123456789"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := b.Link("/f", "/g"); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join(dir, "g"), &st); err != nil || st.Nlink != 2 {
		t.Errorf("a link has %d names, %v, want 2", st.Nlink, err)
	}
	if err := os.Symlink("f", filepath.Join(dir, "l")); err != nil {
		t.Fatal(err)
	}
	if err := b.Link("/l", "/l2"); err != nil { // the link itself, not what it leads to
		t.Fatal(err)
	}
	if fi, err := os.Lstat(filepath.Join(dir, "l2")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("a link of a link is %v, %v, want a symbolic link", fi, err)
	}
	if err := b.Link("/nothing", "/h"); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("Link of nothing = %v, want ENOENT", err)
	}

	if err := b.Chmod("/f", 0o4751); err != nil { // the host has the nine bits, and no more
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(filepath.Join(dir, "f")); fi.Mode() != 0o751 {
		t.Errorf("mode after Chmod = %v, want 0751", fi.Mode())
	}
	if err := b.Chmod("/nothing", 0o600); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("Chmod of nothing = %v, want ENOENT", err)
	}

	if err := b.Truncate("/f", 4); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(filepath.Join(dir, "f")); fi.Size() != 4 {
		t.Errorf("size after Truncate = %d, want 4", fi.Size())
	}
	if err := b.Truncate("/f", -1); err == nil {
		t.Error("Truncate to a negative size succeeded")
	}
	if err := b.Mkdir("/d", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := b.Truncate("/d", 1); !errors.Is(err, syscall.EISDIR) {
		t.Errorf("Truncate of a directory = %v, want EISDIR", err)
	}
	if err := b.Truncate("/nothing", 1); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("Truncate of nothing = %v, want ENOENT", err)
	}
}

func TestSpecialFilesAndTimes(t *testing.T) {
	b, dir := newBackend(t)
	if err := b.Mkdir("/d", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := b.Mkfifo("/d/fifo", 0o640); err != nil {
		t.Fatal(err)
	}
	if err := b.MknodSocket("/d/sock", 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.Mkfifo("/fifo", 0o640); err != nil { // at the root of the layer
		t.Fatal(err)
	}
	for path, kind := range map[string]os.FileMode{"d/fifo": os.ModeNamedPipe, "d/sock": os.ModeSocket, "fifo": os.ModeNamedPipe} {
		if fi, err := os.Lstat(filepath.Join(dir, path)); err != nil || fi.Mode()&os.ModeType != kind {
			t.Errorf("%s is %v, %v, want type %v", path, fi, err, kind)
		}
	}
	if err := b.Mkfifo("/d/fifo", 0o640); !errors.Is(err, syscall.EEXIST) {
		t.Errorf("Mkfifo of a name that is taken = %v, want EEXIST", err)
	}
	if err := b.Mkfifo("/nowhere/f", 0o640); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("Mkfifo below nothing = %v, want ENOENT", err)
	}
	if err := b.MknodSocket("/nowhere/s", 0o640); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("MknodSocket below nothing = %v, want ENOENT", err)
	}

	atime, mtime := time.Unix(1000000000, 0), time.Unix(1100000000, 5)
	if err := b.Utimens("/d/fifo", &atime, &mtime); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Lstat(filepath.Join(dir, "d/fifo"), &st); err != nil || st.Atim.Sec != 1000000000 || st.Mtim.Sec != 1100000000 || st.Mtim.Nsec != 5 {
		t.Errorf("times after Utimens = %v %v, %v", st.Atim, st.Mtim, err)
	}
	if err := b.Utimens("/d/fifo", nil, &atime); err != nil { // the other is left alone
		t.Fatal(err)
	}
	if err := unix.Lstat(filepath.Join(dir, "d/fifo"), &st); err != nil || st.Atim.Sec != 1000000000 || st.Mtim.Sec != 1000000000 {
		t.Errorf("times after Utimens of one = %v %v, %v", st.Atim, st.Mtim, err)
	}
	if err := os.Symlink("d/fifo", filepath.Join(dir, "l")); err != nil {
		t.Fatal(err)
	}
	if err := b.Utimens("/l", &mtime, &mtime); err != nil { // the link's own
		t.Fatal(err)
	}
	if err := unix.Lstat(filepath.Join(dir, "l"), &st); err != nil || st.Mtim.Sec != 1100000000 {
		t.Errorf("times of a link after Utimens = %v, %v", st.Mtim, err)
	}
	if err := b.Utimens("/nothing", &mtime, &mtime); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("Utimens of nothing = %v, want ENOENT", err)
	}
}

func TestMutateHoldsOffOthers(t *testing.T) {
	b, _ := newBackend(t)
	inside, release := make(chan struct{}), make(chan struct{})
	done := make(chan error)
	go func() {
		done <- b.Mutate(func() error {
			close(inside)
			<-release
			return syscall.EBUSY
		})
	}()
	<-inside
	second := make(chan struct{})
	go func() {
		b.Mutate(func() error { close(second); return nil }) //nolint:errcheck // what it does is to run
	}()
	select {
	case <-second:
		t.Fatal("a second change ran while the first was in progress")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != syscall.EBUSY {
		t.Errorf("Mutate = %v, want what the function returned", err)
	}
	<-second
}
