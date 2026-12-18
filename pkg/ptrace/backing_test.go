//go:build linux

package ptrace

import (
	"os"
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
	first, err := b.program(tree, "/prog")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(first); err != nil || string(got) != string(big) {
		t.Errorf("the copy: %d bytes, %v", len(got), err)
	}
	if st, err := os.Stat(first); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("the copy's mode: %v, %v", st, err)
	}
	if again, err := b.program(tree, "/prog"); err != nil || again != first {
		t.Errorf("the same version was copied again: %q, %v", again, err)
	}
	// a file that has changed is copied again, and the copy it replaces is gone
	if _, err := h.WriteAt([]byte("changed"), 0); err != nil {
		t.Fatal(err)
	}
	second, err := b.program(tree, "/prog")
	if err != nil || second == first {
		t.Fatalf("a changed file: %q, %v, want a new copy", second, err)
	}
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Errorf("the old copy is still there: %v", err)
	}
	if got, _ := os.ReadFile(second); !strings.HasPrefix(string(got), "changed") {
		t.Errorf("the new copy holds %q", got[:min(len(got), 10)])
	}
	if _, err := b.program(tree, "/nowhere"); err != syscall.ENOENT {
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
	if _, err := b.program(tree, "/p"); err == nil {
		t.Error("program made a copy in a directory that cannot be made")
	}
}
