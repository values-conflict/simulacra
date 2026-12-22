//go:build linux

package ptrace

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// the name a guest bound a socket by is found from the real path, whole or cut short, and a path cut short that more than one begin with is not guessed
func TestBackingNames(t *testing.T) {
	var b backingStore
	if _, found, ambiguous := b.virtual("/tmp/s/n1", false); found || ambiguous {
		t.Error("a path nothing was bound at was found")
	}
	b.name("/tmp/s/n1", "/mnt/a")
	if name, found, _ := b.virtual("/tmp/s/n1", false); !found || name != "/mnt/a" {
		t.Errorf("virtual of the whole path = %q, %t", name, found)
	}
	if name, found, ambiguous := b.virtual("/tmp/s/n", true); !found || ambiguous || name != "/mnt/a" {
		t.Errorf("virtual of the beginning of the only path = %q, %t, %t", name, found, ambiguous)
	}
	if _, found, _ := b.virtual("/tmp/s/n", false); found {
		t.Error("a beginning was taken for a path when it was not said to be one that was cut short")
	}
	b.name("/tmp/s/n2", "rel.sock")
	if _, found, ambiguous := b.virtual("/tmp/s/n", true); found || !ambiguous {
		t.Errorf("virtual of a beginning of two paths: found %t, ambiguous %t, want only ambiguous", found, ambiguous)
	}
	if name, found, _ := b.virtual("/tmp/s/n2", true); !found || name != "rel.sock" {
		t.Errorf("a whole path that is cut short by nothing = %q, %t", name, found)
	}
	if _, found, ambiguous := b.virtual("/elsewhere", true); found || ambiguous {
		t.Error("a beginning of nothing was found")
	}
}

// the store makes its directory when it is first wanted, makes the real FIFOs and the copies of programs in it, and takes it all away
func TestBackingStore(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	var b backingStore
	b.close() // before it has anything: nothing to do
	p, err := b.fifo()
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(p); err != nil || st.Mode()&os.ModeNamedPipe == 0 || st.Mode().Perm() != 0o600 {
		t.Errorf("fifo %s: %v, %v", p, st, err)
	}
	if len(p) > sunPathMax-1 {
		t.Errorf("the path %q is too long to bind a socket at", p)
	}
	dir := p[:strings.LastIndex(p, "/")]
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("the directory %s: %v, %v", dir, st, err)
	}

	tree, err := mem.New(mem.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close() //nolint:errcheck
	h, _, err := tree.Create("/prog", 0o755, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()              //nolint:errcheck
	big := make([]byte, 300<<10) // more than one buffer of the copy
	for i := range big {
		big[i] = byte(i)
	}
	if _, err := h.WriteAt(big, 0); err != nil {
		t.Fatal(err)
	}
	first, _, err := b.program(tree, "/prog", true)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(first); err != nil || string(got) != string(big) {
		t.Errorf("the copy: %d bytes, %v", len(got), err)
	}
	if st, err := os.Stat(first); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("the copy's mode: %v, %v", st, err)
	}
	if again, _, err := b.program(tree, "/prog", true); err != nil || again != first {
		t.Errorf("the same version was copied again: %q, %v", again, err)
	}
	// a file that has changed is copied again, and the copy it replaces is gone
	if _, err := h.WriteAt([]byte("changed"), 0); err != nil {
		t.Fatal(err)
	}
	second, _, err := b.program(tree, "/prog", true)
	if err != nil || second == first {
		t.Fatalf("a changed file: %q, %v, want a new copy", second, err)
	}
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Errorf("the old copy is still there: %v", err)
	}
	if got, _ := os.ReadFile(second); !strings.HasPrefix(string(got), "changed") {
		t.Errorf("the new copy holds %q", got[:min(len(got), 10)])
	}
	if _, _, err := b.program(tree, "/nowhere", true); err != syscall.ENOENT {
		t.Errorf("program of what is not there = %v, want ENOENT", err)
	}
	if err := unix.Mkfifo(dir+"/stray", 0o600); err != nil {
		t.Fatal(err)
	}
	b.close()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the store's directory is still there after close: %v", err)
	}
}

// a program of a tree is run from a sealed file of memory: nothing is on disk, a description that has been given out keeps the version it was made of, the copy of a version is made once, and a host that will not run one of memory is given a file instead
func TestBackingStoreProgramsInMemory(t *testing.T) {
	store := t.TempDir()
	t.Setenv("TMPDIR", store)
	var b backingStore
	tree, err := mem.New(mem.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close() //nolint:errcheck
	h, _, err := tree.Create("/prog", 0o755, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()              //nolint:errcheck
	big := make([]byte, 300<<10) // more than one buffer of the copy
	for i := range big {
		big[i] = byte(i)
	}
	if _, err := h.WriteAt(big, 0); err != nil {
		t.Fatal(err)
	}

	host, first, err := b.program(tree, "/prog", false)
	if errors.Is(err, errNoMemoryPrograms) || err == nil && first == nil {
		t.Skip("this host does not run programs from memory")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close() //nolint:errcheck
	if !strings.HasPrefix(host, "/proc/self/fd/") {
		t.Errorf("the supervisor reads the copy by %q, not by one of its own descriptors", host)
	}
	if got, err := os.ReadFile(host); err != nil || string(got) != string(big) {
		t.Errorf("the copy: %d bytes, %v", len(got), err)
	}
	if entries, _ := os.ReadDir(store); len(entries) != 0 {
		t.Errorf("a program run from memory left %d entries in the store's directory", len(entries))
	}

	// nothing can write it again, by this description or by one opened anew, and it cannot be cut short or grown
	if _, err := first.WriteAt([]byte("x"), 0); err == nil {
		t.Error("a read-only description wrote the copy")
	}
	if rw, err := unix.Open(host, unix.O_RDWR, 0); err == nil {
		if _, err := unix.Pwrite(rw, []byte("x"), 0); err != syscall.EPERM {
			t.Errorf("a write to a sealed copy = %v, want EPERM", err)
		}
		if err := unix.Ftruncate(rw, 1); err != syscall.EPERM {
			t.Errorf("a truncate of a sealed copy = %v, want EPERM", err)
		}
		unix.Close(rw) //nolint:errcheck
	}

	// the same version is the same copy
	identity := func(f *os.File) uint64 {
		var st unix.Stat_t
		if err := unix.Fstat(int(f.Fd()), &st); err != nil {
			t.Fatal(err)
		}
		return st.Ino
	}
	_, again, err := b.program(tree, "/prog", false)
	if err != nil || identity(again) != identity(first) {
		t.Errorf("the same version was copied again: %v", err)
	}
	again.Close() //nolint:errcheck

	// a file that has changed is copied again, and the description of the old version still has the old version
	if _, err := h.WriteAt([]byte("changed"), 0); err != nil {
		t.Fatal(err)
	}
	_, second, err := b.program(tree, "/prog", false)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close() //nolint:errcheck
	if identity(second) == identity(first) {
		t.Error("a changed file is run from the copy of the version before")
	}
	head := make([]byte, 7)
	if _, err := second.ReadAt(head, 0); err != nil || string(head) != "changed" {
		t.Errorf("the new copy holds %q, %v", head, err)
	}
	if _, err := first.ReadAt(head, 0); err != nil || string(head) != string(big[:7]) {
		t.Errorf("the old copy now holds %q, %v", head, err)
	}

	// a file with nothing in it is a copy too
	e, _, err := tree.Create("/empty", 0o755, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close() //nolint:errcheck
	if _, empty, err := b.program(tree, "/empty", false); err != nil || empty == nil {
		t.Errorf("program of an empty file: %v", err)
	} else {
		empty.Close() //nolint:errcheck
	}

	// a host that will not run a file of memory is given one of the store's directory, and is not asked again
	cached := -1
	for k, p := range b.programs {
		if !k.disk {
			cached = p.fd
		}
	}
	b.noMemory = true
	host, f, err := b.program(tree, "/prog", false)
	if err != nil || f != nil || strings.HasPrefix(host, "/proc/") {
		t.Errorf("program where memory is refused = %q, %v, %v, want a path of the store", host, f, err)
	} else if got, err := os.ReadFile(host); err != nil || !strings.HasPrefix(string(got), "changed") {
		t.Errorf("the copy on disk: %v", err)
	}
	b.close()
	var st unix.Stat_t
	if cached < 0 || unix.Fstat(cached, &st) != syscall.EBADF {
		t.Errorf("the store's own descriptor %d of a copy is still open after close", cached)
	}
}

// with no directory to make its own in, the store says so, and nothing is made
func TestBackingStoreWithoutADirectory(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir()+"/nowhere")
	var b backingStore
	if _, err := b.path(); err == nil {
		t.Error("path made a path in a directory that cannot be made")
	}
	if _, err := b.fifo(); err == nil {
		t.Error("fifo made a FIFO in a directory that cannot be made")
	}
	tree, err := mem.New(mem.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close() //nolint:errcheck
	h, _, err := tree.Create("/p", 0o755, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close() //nolint:errcheck
	if _, _, err := b.program(tree, "/p", true); err == nil {
		t.Error("program made a copy in a directory that cannot be made")
	}
	// a program run from memory needs no directory
	if host, f, err := b.program(tree, "/p", false); err != nil || f == nil || host == "" {
		t.Errorf("program in memory with no directory: %q, %v, %v", host, f, err)
	} else {
		f.Close() //nolint:errcheck
	}
}

// The store's directory is held for as long as the store is, so that the next supervisor to start does not take it away as one that a killed supervisor left, and a store that is closed leaves nothing, the lock included.
func TestBackingStoreHoldsItsDirectory(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	var b backingStore
	p, err := b.path()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(p)
	lock, err := os.Open(filepath.Join(dir, ".lock"))
	if err != nil {
		t.Fatalf("the directory has no lock: %v", err)
	}
	defer lock.Close() //nolint:errcheck
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Errorf("a lock on the directory of a store that is open = %v, want it held", err)
	}
	b.close()
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the directory of a store that is closed: %v", err)
	}
}
