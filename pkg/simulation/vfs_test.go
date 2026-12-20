package simulation

import (
	"testing"

	"github.com/values-conflict/simulacra/pkg/vfs"
)

// TestDirCursorServe checks the merged-directory listing cursor: batch serving within a byte budget, exhaustion, the INT_MAX d_off sentinel on the final entry, refcounting (dup/close), and reclamation at zero refs.
func TestDirCursorServe(t *testing.T) {
	s, err := NewSimulation(Config{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	entries := []vfs.DirEntry{
		{Name: "a", Ino: 1, Mode: 0o100644},
		{Name: "bb", Ino: 2, Mode: 0o40755},
		{Name: "ccc", Ino: 3, Mode: 0o120777},
	}
	total64 := vfs.Dirent64Reclen(len("a")) + vfs.Dirent64Reclen(len("bb")) + vfs.Dirent64Reclen(len("ccc"))
	total32 := vfs.DirentReclen(len("a")) + vfs.DirentReclen(len("bb")) + vfs.DirentReclen(len("ccc"))
	first64 := vfs.Dirent64Reclen(len("a"))

	key := s.AllocateDirCursor(entries)
	if key == 0 {
		t.Fatal("AllocateDirCursor returned 0")
	}
	cur := s.DirCursorFor(key)
	if cur == nil {
		t.Fatal("DirCursorFor returned nil for a live key")
	}

	// a budget too small for the first record returns 0 bytes and advances nothing
	if got := cur.ServeGetdents64(first64 - 1); len(got) != 0 {
		t.Fatalf("undersized first read = %d bytes, want 0", len(got))
	}
	// the full listing fits in a generous budget
	if got := cur.ServeGetdents64(4096); len(got) != total64 {
		t.Fatalf("full read = %d bytes, want %d", len(got), total64)
	}
	// the final entry carries the INT_MAX sentinel
	if got := cur.ServeGetdents64(4096); len(got) != 0 {
		t.Fatalf("second read = %d bytes, want 0 (exhausted)", len(got))
	}

	// a fresh cursor: the final-entry sentinel is at the tail of the listing
	key2 := s.AllocateDirCursor(entries)
	cur2 := s.DirCursorFor(key2)
	all := cur2.ServeGetdents64(4096)
	tail := all[first64+vfs.Dirent64Reclen(len("bb")):]
	if got := le64(tail[8:16]); got != int64(0x7FFFFFFF) {
		t.Errorf("final d_off = %d, want INT_MAX", got)
	}

	// a single-entry read: name at offset 19, NUL-terminated
	key3 := s.AllocateDirCursor(entries)
	cur3 := s.DirCursorFor(key3)
	one := cur3.ServeGetdents64(first64)
	if len(one) != first64 || one[19] != 'a' || one[20] != 0 {
		t.Fatalf("single-entry read = %d bytes, name bytes %q, want %d bytes 'a' NUL", len(one), one[19:21], first64)
	}

	// refcount: ref + release keeps it alive, the final release reclaims it
	if !s.DirCursorRef(key3) {
		t.Fatal("DirCursorRef on a live cursor = false")
	}
	s.ReleaseDirCursor(key3)
	if s.DirCursorFor(key3) == nil {
		t.Fatal("cursor reclaimed while still referenced")
	}
	s.ReleaseDirCursor(key3)
	if s.DirCursorFor(key3) != nil {
		t.Fatal("cursor still present after its last release")
	}
	if s.DirCursorRef(key3) {
		t.Fatal("DirCursorRef on a reclaimed cursor = true")
	}

	// the legacy getdents format serves the same entries; d_type sits at the LAST byte of the record
	key4 := s.AllocateDirCursor(entries)
	legacy := s.DirCursorFor(key4).ServeGetdents(4096)
	if len(legacy) != total32 {
		t.Fatalf("legacy read = %d bytes, want %d", len(legacy), total32)
	}
	if got := legacy[vfs.DirentReclen(len("a"))-1]; got != vfs.DirentType(entries[0].Mode) {
		t.Errorf("legacy d_type = %d, want %d", got, vfs.DirentType(entries[0].Mode))
	}
}

func le64(b []byte) int64 {
	var v int64
	for i := 7; i >= 0; i-- {
		v = v<<8 | int64(b[i])
	}
	return v
}

// TestCWDThreadDelegation checks that a thread made with CLONE_FS, as pthreads are, shares the leader's CWD: reads and writes from the thread entry land on the leader, and forked children (NewChildProcess) snapshot the CWD at fork but then diverge independently.
func TestCWDThreadDelegation(t *testing.T) {
	leader := NewProcess(100, 100, 1, newPIDNamespace(1), &SharedRlimits{}, &SharedCreds{})
	leader.SetCWD("/bin")

	// a thread entry shares both reads and writes with the leader
	thread := NewThreadEntry(101, leader, 2, cloneFiles|cloneFS)
	if got := thread.CWD(); got != "/bin" {
		t.Fatalf("thread CWD = %q, want leader's /bin", got)
	}
	thread.SetCWD("/etc")
	if got := leader.CWD(); got != "/etc" {
		t.Fatalf("leader CWD after thread SetCWD = %q, want /etc (shared)", got)
	}
	if got := thread.CWD(); got != "/etc" {
		t.Fatalf("thread CWD after its own SetCWD = %q, want /etc", got)
	}

	// a forked child snapshots the CWD at fork, then diverges
	child := NewChildProcess(102, leader, 3, 0)
	if got := child.CWD(); got != "/etc" {
		t.Fatalf("child CWD at fork = %q, want parent's /etc", got)
	}
	child.SetCWD("/tmp")
	if got := leader.CWD(); got != "/etc" {
		t.Fatalf("leader CWD after child SetCWD = %q, want /etc (child diverges)", got)
	}
}
