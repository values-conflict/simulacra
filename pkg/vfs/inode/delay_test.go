package inode

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func writesOf(r *Residual) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.writes
}

func TestABurstOfChangesIsOneWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), ResidualFileName)
	r := New(path, true)
	r.SetDelay(300 * time.Millisecond)
	n := uint32(1)

	// the first change after a quiet time is on disk when it returns
	if err := r.Set("/first", &ResidualRecord{UID: &n}); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(path, false); err != nil || got.Get("/first") == nil {
		t.Fatalf("the first change is not in the file: %v", err)
	}
	// and a burst after it waits, in memory, which is where it is read from
	for i := range 50 {
		if err := r.Set("/p"+strconv.Itoa(i), &ResidualRecord{UID: &n}); err != nil {
			t.Fatal(err)
		}
	}
	if got := writesOf(r); got != 1 {
		t.Errorf("the file was written %d times for a burst, want once", got)
	}
	if got := r.Get("/p49"); got == nil {
		t.Error("a change that waits is not in memory")
	}
	if got, _ := Load(path, false); got.Get("/p49") != nil {
		t.Error("a change that was to wait is already in the file")
	}
	// the timer writes them all
	deadline := time.Now().Add(5 * time.Second)
	for writesOf(r) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got, err := Load(path, false); err != nil || len(got.Entries()) != 51 {
		t.Errorf("the file has %d records after the delay, %v, want 51", len(got.Entries()), err)
	}
	if got := writesOf(r); got != 2 {
		t.Errorf("the file was written %d times, want twice: the first change, and the burst", got)
	}
}

func TestCloseAndSaveWriteWhatIsWaiting(t *testing.T) {
	for name, flush := range map[string]func(*Residual) error{
		"Close": func(r *Residual) error { return r.Close() },
		"Save":  func(r *Residual) error { return r.Save() },
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), ResidualFileName)
			r := New(path, true)
			r.SetDelay(time.Hour)
			n := uint32(1)
			for i := range 5 {
				if err := r.Set("/p"+strconv.Itoa(i), &ResidualRecord{UID: &n}); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.Transact(func(tx *Txn) error { tx.Set("/t", &ResidualRecord{UID: &n}); tx.Set("/p0", nil); return nil }); err != nil {
				t.Fatal(err)
			}
			if err := flush(r); err != nil {
				t.Fatal(err)
			}
			got, err := Load(path, false)
			if err != nil || len(got.Entries()) != 5 || got.Get("/t") == nil || got.Get("/p0") != nil {
				t.Errorf("the file after %s has %v, %v, want what was waiting", name, got.Entries(), err)
			}
			if name == "Close" { // after it, changes are written as they are made
				if err := r.Set("/after", &ResidualRecord{UID: &n}); err != nil {
					t.Fatal(err)
				}
				if got, _ := Load(path, false); got.Get("/after") == nil {
					t.Error("a change after Close is not written")
				}
			}
		})
	}
}

func TestWhatWaitsIsKeptOverWhatOthersDo(t *testing.T) {
	path := filepath.Join(t.TempDir(), ResidualFileName)
	r := New(path, true)
	r.SetDelay(time.Hour)
	n, m := uint32(1), uint32(2)
	if err := r.Set("/ours", &ResidualRecord{UID: &n}); err != nil { // written
		t.Fatal(err)
	}
	if err := r.Set("/waiting", &ResidualRecord{UID: &n}); err != nil || r.Has("/ours") == false {
		t.Fatal(err)
	}
	if err := r.Set("/ours", nil); err != nil { // a deletion that waits
		t.Fatal(err)
	}
	// another simulation writes the file, with a record of its own and its own idea of /ours
	if err := os.WriteFile(path+".other", []byte(`{"version":1,"/theirs":{"uid":2},"/ours":{"uid":2}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".other", path); err != nil {
		t.Fatal(err)
	}
	_ = m
	r.Refresh()
	if r.Get("/theirs") == nil || r.Get("/waiting") == nil || r.Get("/ours") != nil {
		t.Errorf("records after adopting the file = %v, want theirs, and ours as it waits (waiting there, /ours deleted)", r.Entries())
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path, false)
	if err != nil || got.Get("/theirs") == nil || got.Get("/waiting") == nil || got.Get("/ours") != nil || len(got.Entries()) != 2 {
		t.Errorf("the file = %v, %v, want theirs and what waited", got.Entries(), err)
	}
}

func TestAWriteThatFailsLaterIsTriedAgain(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes where it is told not to")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, ResidualFileName)
	r := New(path, true)
	r.SetDelay(40 * time.Millisecond)
	n := uint32(1)
	if err := r.Set("/first", &ResidualRecord{UID: &n}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil { // the file can no longer be replaced
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)                                        //nolint:errcheck // so that it is removed
	if err := r.Set("/waits", &ResidualRecord{UID: &n}); err != nil { // which this does not hear of: it waits
		t.Fatalf("a change that waits failed at once: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for r.Problem() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if err := r.Problem(); err == nil || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Problem = %v, want the failed write", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for writesOf(r) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got, err := Load(path, false); err != nil || got.Get("/waits") == nil {
		t.Errorf("the change that waited is not in the file after the directory could be written again: %v, %v", got.Entries(), err)
	}
	if err := r.Problem(); err != nil {
		t.Errorf("Problem = %v after the write that worked", err)
	}
}

// A file that has become something that is not a Residual is not written over by what waits: the error is the caller's, and the file is as it was found.
func TestWhatWaitsIsNotWrittenOverAFileThatCannotBeUsed(t *testing.T) {
	path := filepath.Join(t.TempDir(), ResidualFileName)
	r := New(path, true)
	r.SetDelay(time.Hour)
	n := uint32(1)
	if err := r.Set("/ours", &ResidualRecord{UID: &n}); err != nil { // written
		t.Fatal(err)
	}
	if err := r.Set("/waiting", &ResidualRecord{UID: &n}); err != nil { // waits
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("this is not a Residual"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err == nil {
		t.Error("what waited was written over a file that is not a Residual, and said it was done")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "this is not a Residual" {
		t.Errorf("the file is %q, %v after the failed write, want it as it was found", got, err)
	}
}

// Closing a Residual that has nothing waiting, or that is not written at all, writes nothing and is not an error.
func TestCloseWithNothingWaiting(t *testing.T) {
	path := filepath.Join(t.TempDir(), ResidualFileName)
	for name, r := range map[string]*Residual{"writable": New(path, true), "in memory": New("", true), "read-only": New(path, false)} {
		if err := r.Close(); err != nil {
			t.Errorf("%s: Close = %v", name, err)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the file exists after closing Residuals that had no changes: %v", err)
	}
}

// A write that takes long is followed by a long wait, whatever delay was asked for: a layer of a million records written every 100 milliseconds would be written all the time.
func TestAWriteThatTakesLongIsFollowedByALongWait(t *testing.T) {
	path := filepath.Join(t.TempDir(), ResidualFileName)
	r := New(path, true)
	r.SetDelay(10 * time.Millisecond)
	n := uint32(1)
	if err := r.Set("/first", &ResidualRecord{UID: &n}); err != nil {
		t.Fatal(err)
	}
	if got := r.wait(); got < 10*time.Millisecond {
		t.Errorf("wait = %v, which is less than the delay", got)
	}
	r.mu.Lock()
	r.cost = 30 * time.Millisecond // as if the file were large, and the disk slow
	r.mu.Unlock()
	if got, want := r.wait(), 300*time.Millisecond; got != want {
		t.Fatalf("wait = %v after a write of 30ms, want %v", got, want)
	}
	start := time.Now()
	if err := r.Set("/later", &ResidualRecord{UID: &n}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // ten times the delay, and a third of the wait
	if got := writesOf(r); got != 1 {
		t.Errorf("the file was written %d times in the first 100ms, want the one write and no more: the wait is 300ms", got)
	}
	deadline := time.Now().Add(5 * time.Second)
	for writesOf(r) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if took := time.Since(start); writesOf(r) != 2 || took < 250*time.Millisecond {
		t.Errorf("the change was written after %v (%d writes), want it after the wait, which is 300ms", took, writesOf(r))
	}
}
