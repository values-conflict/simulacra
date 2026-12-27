package simulation

import (
	"bytes"
	"errors"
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

// TestDirCursorServeDelivers checks that a listing moves only past what was delivered: a buffer that cannot be written leaves it where it was, as the kernel's does, and the records are those of the format that was asked for.
func TestDirCursorServeDelivers(t *testing.T) {
	s, err := NewSimulation(Config{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	entries := []vfs.DirEntry{{Name: "a", Ino: 1, Mode: 0o100644}, {Name: "bb", Ino: 2, Mode: 0o40755}}
	first64 := vfs.Dirent64Reclen(len("a"))
	total64 := first64 + vfs.Dirent64Reclen(len("bb"))
	cur := s.DirCursorFor(s.AllocateDirCursor(entries))

	var got []byte
	keep := func(b []byte) error { got = append(got[:0], b...); return nil }
	refuse := func([]byte) error { return errBuffer }

	if n, pending, err := cur.Serve(Dirent64, 4096, refuse); n != 0 || !pending || err != errBuffer {
		t.Fatalf("a buffer that cannot be written = %d bytes, pending %t, %v; want 0, true, the error", n, pending, err)
	}
	if n, pending, err := cur.Serve(Dirent64, first64-1, keep); n != 0 || !pending || err != nil {
		t.Fatalf("a buffer too small for the first entry = %d bytes, pending %t, %v; want 0, true, nil", n, pending, err)
	}
	if n, pending, err := cur.Serve(Dirent64, -1, keep); n != 0 || !pending || err != nil {
		t.Fatalf("a count below zero = %d bytes, pending %t, %v; want 0, true, nil", n, pending, err)
	}
	if n, pending, err := cur.Serve(Dirent64, 4096, keep); n != total64 || pending || err != nil || len(got) != total64 {
		t.Fatalf("the whole listing, after the refusals = %d bytes (%d delivered), pending %t, %v; want %d, false, nil: nothing was passed", n, len(got), pending, err, total64)
	}
	if n, pending, err := cur.Serve(Dirent64, 4096, refuse); n != 0 || pending || err != nil {
		t.Fatalf("the end of the listing = %d bytes, pending %t, %v; want 0, false, nil: nothing is delivered, so nothing is refused", n, pending, err)
	}

	legacy := s.DirCursorFor(s.AllocateDirCursor(entries))
	total32 := vfs.DirentReclen(len("a")) + vfs.DirentReclen(len("bb"))
	if n, _, err := legacy.Serve(DirentLong, 4096, keep); n != total32 || err != nil || len(got) != total32 {
		t.Fatalf("the legacy format = %d bytes (%d delivered), %v; want %d", n, len(got), err, total32)
	}

	// a count is a limit and not a size: one of 2 GiB serves the listing as any other does
	huge := s.DirCursorFor(s.AllocateDirCursor(entries))
	if n, _, err := huge.Serve(Dirent64, 1<<31-1, keep); n != total64 || err != nil {
		t.Fatalf("a count of 2^31-1 = %d bytes, %v; want %d", n, err, total64)
	}
}

// The old getdents of a program whose long is 4 bytes has entries of its own width, and the kernel's answer for an inode number that does not fit them: EOVERFLOW, to the call that has no entry to give before it, and not to the one that has (which gives them, and is refused on the next), and after it has seen that the entry fits the buffer.
func TestDirCursorServeNarrowLong(t *testing.T) {
	s, err := NewSimulation(Config{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	entries := []vfs.DirEntry{
		{Name: "a", Ino: 1, Mode: 0o100644},
		{Name: "bb", Ino: 0xffffffff, Mode: 0o40755},
		{Name: "ccc", Ino: 1 << 32, Mode: 0o120777},
	}
	var got []byte
	keep := func(data []byte) error { got = append(got, data...); return nil }

	cur := s.DirCursorFor(s.AllocateDirCursor(entries))
	first, second := vfs.Dirent32Reclen(len("a")), vfs.Dirent32Reclen(len("bb"))
	n, pending, err := cur.Serve(DirentLong32, 4096, keep)
	if n != first+second || !pending || err != nil || len(got) != n {
		t.Fatalf("the entries before one that does not fit = %d bytes (%d delivered), pending %t, %v; want %d, true, nil", n, len(got), pending, err, first+second)
	}
	// the fields of the first entry, which is a long of 4 bytes: d_ino, d_off, d_reclen, the name, and d_type at the end
	if want := []byte{1, 0, 0, 0, 1, 0, 0, 0, byte(first), 0, 'a', 0}; !bytes.Equal(got[:12], want) || got[first-1] != vfs.DirentType(entries[0].Mode) {
		t.Errorf("the first entry is %v, want it to start %v with its type last", got[:first], want)
	}
	if got[first+0] != 0xff || got[first+3] != 0xff {
		t.Errorf("an inode number of 2^32-1 is %v, want it to fit", got[first:first+4])
	}

	// the entry that does not fit is the first of the call that comes next, and the listing stays where it is
	for range 2 {
		if n, pending, err := cur.Serve(DirentLong32, 4096, keep); n != 0 || !pending || !errors.Is(err, ErrDirentOverflow) {
			t.Fatalf("the entry that does not fit = %d bytes, pending %t, %v; want 0, true, ErrDirentOverflow", n, pending, err)
		}
	}
	// but a buffer that is too small for it is too small first, as it is in the kernel
	if n, pending, err := cur.Serve(DirentLong32, vfs.Dirent32Reclen(len("ccc"))-1, keep); n != 0 || !pending || err != nil {
		t.Fatalf("a buffer too small for the entry that does not fit = %d bytes, pending %t, %v; want 0, true, nil", n, pending, err)
	}
	// where the long is 8 bytes the same listing is whole
	wide := s.DirCursorFor(s.AllocateDirCursor(entries))
	got = nil
	if n, pending, err := wide.Serve(DirentLong, 4096, keep); n != vfs.DirentReclen(1)+vfs.DirentReclen(2)+vfs.DirentReclen(3) || pending || err != nil {
		t.Fatalf("the same entries with a long of 8 bytes = %d bytes, pending %t, %v; want them all", n, pending, err)
	}
}

var errBuffer = errors.New("the buffer cannot be written")
