package inode

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// unencodable is a record that the format cannot write: JSON has no year of five digits.
func unencodable() *ResidualRecord {
	return &ResidualRecord{Mtime: ptr(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC))}
}

func TestNamesThatAreNotUTF8AreKeptRaw(t *testing.T) {
	path := filepath.Join(t.TempDir(), ResidualFileName)
	r := New(path, true)
	rec := &ResidualRecord{UID: uintp(7), Xattrs: map[string][]byte{"user.plain": []byte("p"), "user.\xff\xfe": []byte("raw"), "user.\xc3": nil}}
	if err := r.Set("/caf\xe9/na\xefve", rec); err != nil {
		t.Fatal(err)
	}
	if err := r.Set("/café", &ResidualRecord{GID: uintp(8)}); err != nil { // the same word as UTF-8 is a path of its own
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// the raw ones are by the base64 of what the name is, and what is UTF-8 is as it was
	want := `{"version":1,"raw":{"L2NhZukvbmHvdmU":{"uid":7,"xattrs":{"user.plain":"cA=="},"xattrs_raw":{"dXNlci7D":null,"dXNlci7__g":"cmF3"}}},"/café":{"gid":8}}`
	if string(data) != want {
		t.Errorf("file = %s\nwant   %s", data, want)
	}
	again, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Get("/caf\xe9/na\xefve"); !reflect.DeepEqual(got, rec) {
		t.Errorf("reloaded = %+v, want %+v", got, rec)
	}
	if got := again.Get("/café"); got == nil || *got.GID != 8 {
		t.Errorf("reloaded /café = %+v", got)
	}
	if again.Get("/caf\xe9") != nil || len(again.Entries()) != 2 {
		t.Errorf("entries = %v, want the two", again.Entries())
	}
	// and the record in memory is not changed by being written
	if len(rec.XattrsRaw) != 0 || len(rec.Xattrs) != 3 {
		t.Errorf("record after being written = %+v, want its attributes together", rec)
	}
	// a name that is raw can be a name of a record in a transaction, and an attribute set one at a time
	if err := r.XattrSet("/caf\xe9", "user.\x80", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if v, ok := r.XattrGet("/caf\xe9", "user.\x80"); !ok || string(v) != "v" {
		t.Errorf("attribute = %q, %t", v, ok)
	}
}

func TestEveryRecordThatIsWrittenCanBeRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), ResidualFileName)
	r := New(path, true)
	for _, p := range []string{"/", "/a", "/a/\xff", "/\xff", "/\xff\xff/\xfe"} {
		if err := r.Set(p, &ResidualRecord{UID: uintp(1), Xattrs: map[string][]byte{"user.\xfd": []byte(p)}}); err != nil {
			t.Fatal(err)
		}
	}
	again, err := Load(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again.Entries(), r.Entries()) {
		t.Errorf("reloaded = %v, want %v", again.Entries(), r.Entries())
	}
}

// A record of a name that is not UTF-8 that the format cannot write fails the write as any other does, and is the same the next time.
func TestRawRecordThatCannotBeWritten(t *testing.T) {
	r := New(filepath.Join(t.TempDir(), ResidualFileName), true)
	r.entries.put("/caf\xe9", unencodable())
	if err := r.Save(); err == nil {
		t.Error("a record that the format cannot hold was written")
	}
	r.mu.Lock()
	_, err := r.marshalLocked()
	r.mu.Unlock()
	if err == nil {
		t.Error("the second try wrote it")
	}
}
