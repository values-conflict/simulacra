package inode

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	uid1 = `{"version":1,"/a":{"uid":1}}`
	uid2 = `{"version":1,"/a":{"uid":2}}` // the same length as uid1
	big  = `{"version":1,"/a":{"uid":3},"/b":{"uid":4}}`
)

// withClock makes the Residual code believe it is d later than it is, so that a file just made counts as long settled.
func withClock(t *testing.T, d time.Duration) {
	t.Helper()
	old := now
	now = func() time.Time { return time.Now().Add(d) }
	t.Cleanup(func() { now = old })
}

// captureLog collects what the code under test says through slog.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

// pause lets the filesystem's clock tick on, so that what comes next carries a later timestamp than what came before.
func pause() { time.Sleep(20 * time.Millisecond) }

func uidOf(r *Residual, p string) uint32 {
	if rec := r.Get(p); rec != nil && rec.UID != nil {
		return *rec.UID
	}
	return 0
}

func TestRefreshAdoptsChanges(t *testing.T) {
	changes := []struct {
		name   string
		change func(t *testing.T, path string)
		want   uint32 // /a's uid afterwards
		wantB  bool   // whether /b exists afterwards
	}{
		{"replaced, as every write of ours does it", func(t *testing.T, path string) {
			tmp := path + ".tmp"
			if err := os.WriteFile(tmp, []byte(uid2), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(tmp, path); err != nil {
				t.Fatal(err)
			}
		}, 2, false},
		{"edited in place, its size changed", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(big), 0o644); err != nil {
				t.Fatal(err)
			}
		}, 3, true},
		{"edited in place, its size and modification time put back (cp -p, touch -r)", func(t *testing.T, path string) {
			st, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(uid2), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(path, st.ModTime(), st.ModTime()); err != nil {
				t.Fatal(err)
			}
		}, 2, false},
		{"touched, its content as it was", func(t *testing.T, path string) {
			later := time.Now().Add(time.Hour)
			if err := os.Chtimes(path, later, later); err != nil {
				t.Fatal(err)
			}
		}, 1, false},
	}
	for _, c := range changes {
		for _, settled := range []bool{false, true} {
			for _, writable := range []bool{false, true} {
				name := c.name + map[bool]string{false: ", just written", true: ", long settled"}[settled] + map[bool]string{false: ", read-only", true: ", writable"}[writable]
				t.Run(name, func(t *testing.T) {
					if settled {
						withClock(t, time.Hour)
					}
					_, path := setupResidual(t, uid1)
					r, err := Load(path, writable)
					if err != nil {
						t.Fatal(err)
					}
					if r.settled != settled {
						t.Fatalf("settled = %v after Load, want %v", r.settled, settled)
					}
					pause()
					c.change(t, path)
					r.Refresh()
					if got := uidOf(r, "/a"); got != c.want || r.Has("/b") != c.wantB {
						t.Errorf("/a uid = %d, /b present = %v; want %d, %v", got, r.Has("/b"), c.want, c.wantB)
					}
					if r.Problem() != nil {
						t.Errorf("Problem = %v", r.Problem())
					}
				})
			}
		}
	}
}

// a signature is taken on trust only once it has outlived the window in which a second edit could leave it unchanged
func TestRefreshTrustsASignatureOnlyOnceSettled(t *testing.T) {
	_, path := setupResidual(t, uid1)
	r, err := Load(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.settled {
		t.Fatal("a file written a moment ago must not be settled")
	}
	withClock(t, time.Hour)
	r.Refresh() // compares the content, which has not changed, and finds the signature fit to trust
	if !r.settled {
		t.Fatal("not settled an hour on")
	}

	// from here a refresh does not read the file at all: what it would adopt is not there
	r.entries.put("/marker", &ResidualRecord{})
	r.Refresh()
	if !r.Has("/marker") {
		t.Error("an unchanged, settled file was read again")
	}

	pause()
	if err := os.WriteFile(path, []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}
	r.Refresh()
	if r.Has("/marker") || !r.Has("/b") {
		t.Errorf("the change was not adopted: %v", r.Entries())
	}
}

// the content is compared while the signature cannot be trusted, which is what catches an edit that left the timestamps and the size alone
func TestRefreshComparesContentWhileUnsettled(t *testing.T) {
	_, path := setupResidual(t, uid1)
	r, err := Load(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(uid2), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	r.sig = sigOf(st) // as if the edit had not moved a single timestamp
	r.Refresh()
	if got := uidOf(r, "/a"); got != 2 {
		t.Errorf("/a uid = %d, want the edit's 2", got)
	}
}

// what cannot be adopted is not: the last good copy stays in service, the problem is reported while it lasts, and the file is adopted when it is usable
func TestRefreshKeepsTheLastGoodCopy(t *testing.T) {
	bad := []struct {
		name string
		do   func(t *testing.T, path string)
	}{
		{"newer version", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(`{"version":2,"/a":{"uid":9,"newfield":1}}`), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"corrupt", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(`{"version":1,"/a":{"ui`), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"removed", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}},
		{"replaced by a directory", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{"replaced by a symbolic link to a good file", func(t *testing.T, path string) {
			other := filepath.Join(filepath.Dir(path), "elsewhere.json")
			if err := os.WriteFile(other, []byte(uid2), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, path); err != nil {
				t.Fatal(err)
			}
		}},
		{"replaced by a FIFO", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(path, 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"unreadable", func(t *testing.T, path string) {
			if os.Geteuid() == 0 {
				t.Skip("the mode bits do not bind root")
			}
			if err := os.Chmod(path, 0); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range bad {
		t.Run(c.name, func(t *testing.T) {
			_, path := setupResidual(t, uid1)
			r, err := Load(path, true)
			if err != nil {
				t.Fatal(err)
			}
			pause()
			c.do(t, path)
			for range 3 { // however often it is looked at
				r.Refresh()
				if r.Problem() == nil || uidOf(r, "/a") != 1 {
					t.Fatalf("Problem = %v, /a uid = %d; want a problem, and the last good copy", r.Problem(), uidOf(r, "/a"))
				}
			}

			if err := os.RemoveAll(path); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(uid2), 0o644); err != nil {
				t.Fatal(err)
			}
			r.Refresh()
			if r.Problem() != nil || uidOf(r, "/a") != 2 {
				t.Errorf("Problem = %v, /a uid = %d; want it usable again, and adopted", r.Problem(), uidOf(r, "/a"))
			}
		})
	}
}

// a file put back as it was, after a spell of being unusable, is simply usable again
func TestRefreshRecoversWithoutAChange(t *testing.T) {
	_, path := setupResidual(t, uid1)
	r, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	pause()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	r.Refresh()
	if r.Problem() == nil {
		t.Fatal("a removed file is a problem")
	}
	if err := os.WriteFile(path, []byte(uid1), 0o644); err != nil {
		t.Fatal(err)
	}
	r.Refresh()
	if r.Problem() != nil || uidOf(r, "/a") != 1 {
		t.Errorf("Problem = %v, /a uid = %d; want it usable, as it was", r.Problem(), uidOf(r, "/a"))
	}
}

// a file that cannot even be looked at is the same problem, and goes when it can be
func TestRefreshStatFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the mode bits do not bind root")
	}
	dir, path := setupResidual(t, uid1)
	r, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) }) //nolint:errcheck
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	r.Refresh()
	if err := r.Problem(); err == nil || !strings.Contains(err.Error(), "stat Residual") {
		t.Errorf("Problem = %v, want the stat that failed", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	r.Refresh()
	if r.Problem() != nil || uidOf(r, "/a") != 1 {
		t.Errorf("Problem = %v, /a uid = %d; want it usable", r.Problem(), uidOf(r, "/a"))
	}
}

func TestRefreshOfWhatIsNotThere(t *testing.T) {
	New("", true).Refresh() // nothing to look at

	_, path := setupResidual(t, "")
	r := New(path, true)
	r.Refresh()
	if r.Problem() != nil {
		t.Errorf("no file yet is not a problem: %v", r.Problem())
	}
	if err := os.WriteFile(path, []byte(uid1), 0o644); err != nil {
		t.Fatal(err)
	}
	r.Refresh()
	if uidOf(r, "/a") != 1 {
		t.Errorf("a file that has appeared was not adopted: %v", r.Entries())
	}
}

// what is wrong is said when it starts, and again only if it becomes something else
func TestProblemsAreReportedOnce(t *testing.T) {
	log := captureLog(t)
	_, path := setupResidual(t, uid1)
	r, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	pause()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		r.Refresh()
	}
	if n := strings.Count(log.String(), "cannot be used"); n != 1 {
		t.Errorf("a removed file was reported %d times, want once:\n%s", n, log)
	}
	if err := os.WriteFile(path, []byte(`{`), 0o644); err != nil {
		t.Fatal(err)
	}
	r.Refresh()
	if n := strings.Count(log.String(), "cannot be used"); n != 2 {
		t.Errorf("a different problem was reported %d times in all, want twice:\n%s", n, log)
	}
	if err := os.WriteFile(path, []byte(uid2), 0o644); err != nil {
		t.Fatal(err)
	}
	r.Refresh()
	if !strings.Contains(log.String(), "usable again") || !strings.Contains(log.String(), "changed on disk; adopted") {
		t.Errorf("recovery was not reported:\n%s", log)
	}

	// and the same for writes
	log.Reset()
	w := New(filepath.Join(t.TempDir(), "missing", ResidualFileName), true)
	for range 2 {
		if w.Set("/x", &ResidualRecord{}) == nil {
			t.Fatal("expected a failure")
		}
	}
	if n := strings.Count(log.String(), "write failed"); n != 1 {
		t.Errorf("failing writes were reported %d times, want once:\n%s", n, log)
	}
	if err := os.Mkdir(filepath.Dir(w.Path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := w.Set("/x", &ResidualRecord{}); err != nil || !strings.Contains(log.String(), "work again") {
		t.Errorf("Set = %v; want it to work, and to say so:\n%s", err, log)
	}
}

// our own writes are not read back: the file is known, and a write-heavy run must not pay for reading it at every resolution
func TestOwnWritesAreNotReadBack(t *testing.T) {
	_, path := setupResidual(t, "")
	r := New(path, true)
	if err := r.Set("/a", &ResidualRecord{UID: uintp(1)}); err != nil {
		t.Fatal(err)
	}
	if !r.settled {
		t.Fatal("a file we have just written is not trusted by its signature")
	}
	r.entries.put("/marker", &ResidualRecord{})
	r.Refresh()
	if !r.Has("/marker") {
		t.Error("a file we had just written was read back")
	}
}

func TestSignatures(t *testing.T) {
	if sigOf(nil) != (fileSig{}) {
		t.Error("nil has the zero signature")
	}
	_, path := setupResidual(t, uid1)
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	sig := sigOf(st)
	if sig == (fileSig{}) || sig.size != int64(len(uid1)) {
		t.Errorf("sigOf = %+v for a file of %d bytes", sig, len(uid1))
	}
	pause()
	if err := os.WriteFile(path, []byte(uid2), 0o644); err != nil {
		t.Fatal(err)
	}
	st2, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if sigOf(st2) == sig {
		t.Error("an edit that kept the size left the signature as it was")
	}

	at := time.Unix(0, max(sig.mtime, sig.ctime))
	if settledAt(at.Add(racyWindow), sig) != true || settledAt(at.Add(racyWindow-1), sig) != false {
		t.Error("a signature settles exactly racyWindow after the file's last change")
	}
}
