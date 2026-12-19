package inode

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
)

func TestTransactChangesSeveralRecordsAtOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), ResidualFileName)
	r := New(path, true)
	uid := func(n uint32) *ResidualRecord { return &ResidualRecord{UID: &n} }
	for p, rec := range map[string]*ResidualRecord{"/a": uid(1), "/a/b": uid(2), "/ab": uid(3), "/z": uid(4)} {
		if err := r.Set(p, rec); err != nil {
			t.Fatal(err)
		}
	}

	err := r.Transact(func(tx *Txn) error {
		if got := tx.Under("/a"); !reflect.DeepEqual(got, []string{"/a", "/a/b"}) { // not /ab: a name is not the front of another
			t.Errorf("Under(/a) = %v", got)
		}
		tx.Set("/a/b", nil)
		tx.Set("/new", uid(5))
		tx.Edit("/z", func(cur *ResidualRecord) *ResidualRecord {
			*cur.UID = 40 // a copy of the record is what is changed
			cur.Opaque = true
			return cur
		})
		tx.Edit("/fresh", func(cur *ResidualRecord) *ResidualRecord {
			if cur != nil {
				t.Errorf("Edit of what has no record is given %+v", cur)
			}
			return uid(6)
		})
		if got := tx.Get("/a/b"); got != nil {
			t.Errorf("Get of what was deleted = %+v", got)
		}
		if got := tx.Get("/new"); got == nil || *got.UID != 5 {
			t.Errorf("Get of what was set = %+v", got)
		}
		if got := tx.Get("/a"); got == nil || *got.UID != 1 {
			t.Errorf("Get of what was not touched = %+v", got)
		}
		if got := tx.Under("/"); !reflect.DeepEqual(got, []string{"/a", "/ab", "/fresh", "/new", "/z"}) {
			t.Errorf("Under(/) = %v, want everything as the change stands", got)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if z := r.Get("/z"); z == nil || *z.UID != 40 || !z.Opaque {
		t.Errorf("record of /z = %+v", z)
	}
	if r.Get("/a/b") != nil {
		t.Error("record of /a/b is kept")
	}
	again, err := Load(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(again.Entries()), 5; got != want {
		t.Errorf("the file has %d records after the change, want %d: %v", got, want, again.Entries())
	}
}

func TestTransactThatFailsChangesNothing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ResidualFileName)
	r := New(path, true)
	n := uint32(1)
	if err := r.Set("/keep", &ResidualRecord{UID: &n}); err != nil {
		t.Fatal(err)
	}

	boom := errors.New("boom")
	if err := r.Transact(func(tx *Txn) error {
		tx.Set("/keep", nil)
		tx.Set("/other", &ResidualRecord{UID: &n})
		return boom
	}); err != boom || r.Get("/keep") == nil || r.Get("/other") != nil {
		t.Errorf("Transact whose function failed = %v, keep %+v, other %+v", err, r.Get("/keep"), r.Get("/other"))
	}

	// a record the format cannot hold fails the whole change, and a name of it that is not absolute is not one
	if err := r.Transact(func(tx *Txn) error {
		tx.Set("/fine", &ResidualRecord{UID: &n})
		tx.Set("relative", &ResidualRecord{UID: &n})
		return nil
	}); !errors.Is(err, syscall.EINVAL) || r.Get("/fine") != nil {
		t.Errorf("Transact of a name that is not absolute = %v, /fine %+v, want EINVAL and nothing done", err, r.Get("/fine"))
	}

	// a file that cannot be written leaves the records as they were, what was deleted and what was made alike
	r.Path = filepath.Join(dir, "no-such-directory", ResidualFileName)
	if err := r.Transact(func(tx *Txn) error {
		tx.Set("/keep", nil)
		tx.Set("/made", &ResidualRecord{UID: &n})
		return nil
	}); err == nil || r.Get("/keep") == nil || r.Get("/made") != nil {
		t.Errorf("Transact where the file cannot be written = %v, keep %+v, made %+v, want the records as they were", err, r.Get("/keep"), r.Get("/made"))
	}

	// a Residual that is not writable takes the change in memory
	m := New("", false)
	if err := m.Transact(func(tx *Txn) error { tx.Set("relative", &ResidualRecord{UID: &n}); return nil }); err != nil || m.Get("relative") == nil {
		t.Errorf("Transact on a memory Residual = %v", err)
	}
	// and one that has nothing to do writes nothing
	if err := r.Transact(func(*Txn) error { return nil }); err == nil {
		t.Error("an empty Transact on a Residual whose file cannot be written did not fail")
	}
}

func TestRecordEmptyAndClone(t *testing.T) {
	var none *ResidualRecord
	if !none.Empty() || !(&ResidualRecord{}).Empty() || !(&ResidualRecord{Xattrs: map[string][]byte{}}).Empty() {
		t.Error("a record that says nothing is not Empty")
	}
	n := uint32(1)
	for name, rec := range map[string]*ResidualRecord{
		"uid": {UID: &n}, "gid": {GID: &n}, "devtype": {DevType: new(InodeDevType)}, "devmajor": {DevMajor: &n}, "devminor": {DevMinor: &n},
		"xattr": {Xattrs: map[string][]byte{"user.a": nil}}, "whiteout": {Whiteout: true}, "opaque": {Opaque: true}, "mode": {Mode: new(FilePermBits)},
	} {
		if rec.Empty() {
			t.Errorf("a record with %s is Empty", name)
		}
		c := rec.Clone()
		if !reflect.DeepEqual(c, rec) {
			t.Errorf("Clone of the record with %s = %+v, want %+v", name, c, rec)
		}
	}
	if none.Clone() != nil {
		t.Error("Clone of nothing is something")
	}
}

func TestTransactThatCannotBePersistedPutsTheRecordsBack(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes where it is told not to")
	}
	dir := t.TempDir()
	r := New(filepath.Join(dir, ResidualFileName), true)
	n := uint32(1)
	if err := r.Set("/had", &ResidualRecord{UID: &n}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil { // the file cannot be replaced
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700) //nolint:errcheck // removed after
	m := uint32(2)
	err := r.Transact(func(tx *Txn) error {
		tx.Set("/had", &ResidualRecord{UID: &m}) // changed, and
		tx.Set("/new", &ResidualRecord{UID: &m}) // made, and
		return nil
	})
	if err == nil {
		t.Fatal("Transact of a file that cannot be replaced succeeded")
	}
	if got := r.Get("/had"); got == nil || *got.UID != 1 || r.Get("/new") != nil {
		t.Errorf("records after a change that failed = /had %+v, /new %+v, want them as they were", got, r.Get("/new"))
	}
}
