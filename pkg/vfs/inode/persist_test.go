package inode

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// a write is made to the file as it is now: what others did to other paths is adopted first, so it survives
func TestWritesAdoptWhatOthersDid(t *testing.T) {
	tests := []struct {
		name   string
		before string // the file at load ("" for none)
		after  string // the file at the write
	}{
		{"another writer's entry", `{"version":1}`, `{"version":1,"/theirs":{"uid":1}}`},
		{"a file that has appeared", "", `{"version":1,"/theirs":{"uid":1}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, path := setupResidual(t, tt.before)
			r, err := Load(path, true)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tt.after), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := r.Set("/ours", &ResidualRecord{UID: uintp(7)}); err != nil {
				t.Fatal(err)
			}
			again, err := Load(path, true)
			if err != nil {
				t.Fatal(err)
			}
			if !again.Has("/theirs") || !again.Has("/ours") {
				t.Errorf("file holds %v, want both writers' entries", again.Entries())
			}
		})
	}
}

// a write over a file that cannot be adopted fails with EIO and changes nothing, however the file came to be that way, and works once the file is fixed
func TestWritesRefuseAFileThatCannotBeAdopted(t *testing.T) {
	const initial = `{"version":1,"/mine":{"uid":3}}`
	tests := []struct {
		name  string
		after string // the file at the write ("" to remove it)
		fix   string // what repairs it
	}{
		{"newer version", `{"version":2,"/theirs":{"uid":1,"newfield":true}}`, initial},
		{"corrupted", `{"version":1,"/th`, initial},
		{"repeated key", `{"version":1,"/a":{},"/a":{}}`, `{"version":1,"/mine":{"uid":3},"/theirs":{"uid":1}}`},
		{"removed", "", initial},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, path := setupResidual(t, initial)
			r, err := Load(path, true)
			if err != nil {
				t.Fatal(err)
			}
			if tt.after == "" {
				err = os.Remove(path)
			} else {
				err = os.WriteFile(path, []byte(tt.after), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Set("/ours", &ResidualRecord{UID: uintp(7)}); !errors.Is(err, syscall.EIO) {
				t.Errorf("Set = %v, want EIO because the file cannot be adopted", err)
			}
			got, err := os.ReadFile(path)
			if tt.after == "" && !errors.Is(err, os.ErrNotExist) || tt.after != "" && string(got) != tt.after {
				t.Errorf("file is now %q (%v), want %q untouched", got, err, tt.after)
			}
			if r.Has("/ours") || !r.Has("/mine") {
				t.Errorf("served %v: want the last good copy, and not the write that failed", r.Entries())
			}
			if r.Problem() == nil {
				t.Error("Problem should say why")
			}

			if err := os.WriteFile(path, []byte(tt.fix), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := r.Set("/ours", &ResidualRecord{UID: uintp(7)}); err != nil {
				t.Fatalf("Set once the file is fixed = %v", err)
			}
			if r.Problem() != nil || !r.Has("/ours") || !r.Has("/mine") {
				t.Errorf("Problem = %v, served %v; want it healthy, holding both", r.Problem(), r.Entries())
			}
		})
	}
}

// a write that fails partway, here at the process's file size limit, leaves the file as it was and nothing beside it
func TestFailedWriteLeavesTheFile(t *testing.T) {
	const initial = `{"version":1}`
	const limit = 1 << 20 // far above anything else the test binary writes meanwhile
	dir, path := setupResidual(t, initial)
	r, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}

	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	low := old
	low.Cur = limit
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &low); err != nil {
		t.Fatal(err)
	}
	err = r.Set("/big", &ResidualRecord{Xattrs: map[string][]byte{"user.big": make([]byte, limit)}})
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}

	if !errors.Is(err, syscall.EIO) || !errors.Is(err, syscall.EFBIG) {
		t.Errorf("Set = %v, want EIO because the write hit the limit", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != initial {
		t.Errorf("file is now %d bytes (%v), want %q untouched", len(got), err, initial)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 1 {
		t.Errorf("directory holds %v (%v), want the Residual alone", left, err)
	}
	if r.Has("/big") {
		t.Error("a record that was not persisted is still served")
	}

	// the limit lifted, as a disk with room again would be, the next write works and takes the earlier one's place
	if r.Problem() == nil {
		t.Error("Problem should say the write failed")
	}
	if err := r.Set("/small", &ResidualRecord{}); err != nil {
		t.Fatalf("Set once there is room = %v", err)
	}
	if r.Problem() != nil {
		t.Errorf("Problem = %v, want none after a write that worked", r.Problem())
	}
	if again, err := Load(path, true); err != nil || !again.Has("/small") || again.Has("/big") {
		t.Errorf("file holds %v (%v), want /small alone", again.Entries(), err)
	}
}

// sibling simulations sharing a layer each see and keep the other's writes
func TestSecondWriterMerges(t *testing.T) {
	_, path := setupResidual(t, "")
	first, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/a", "/b"} {
		if err := first.Set(p, &ResidualRecord{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := second.Set("/c", &ResidualRecord{}); err != nil {
		t.Fatalf("second writer's Set = %v", err)
	}
	for _, p := range []string{"/a", "/b", "/c"} {
		if !second.Has(p) {
			t.Errorf("second writer lost %s: has %v", p, second.Entries())
		}
	}
	if err := first.Set("/d", &ResidualRecord{}); err != nil { // and the first sees the second's, in turn
		t.Fatal(err)
	}
	if !first.Has("/c") {
		t.Errorf("first writer lost /c: has %v", first.Entries())
	}
}

// the record an update was built on is the one in the file now, not the one loaded
func TestUpdateStartsFromTheFileAsItIsNow(t *testing.T) {
	_, path := setupResidual(t, `{"version":1,"/a":{"xattrs":{"user.old":"b2xk"}}}`)
	r, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"version":1,"/a":{"xattrs":{"user.theirs":"dGhlaXJz"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.XattrSet("/a", "user.new", []byte("new")); err != nil {
		t.Fatal(err)
	}
	got := r.Get("/a")
	if len(got.Xattrs) != 2 || !bytes.Equal(got.Xattrs["user.theirs"], []byte("theirs")) || !bytes.Equal(got.Xattrs["user.new"], []byte("new")) {
		t.Errorf("record = %+v, want their attribute and ours, and not the one it was loaded with", got)
	}
}

// a write that cannot be made keeps the record that was there
func TestFailedUpdateKeepsTheRecord(t *testing.T) {
	_, path := setupResidual(t, `{"version":1,"/a":{"xattrs":{"user.old":"b2xk"}}}`)
	r, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"version":1,`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.XattrSet("/a", "user.new", []byte("new")); err == nil {
		t.Fatal("expected a refusal")
	}
	if got := r.Get("/a"); len(got.Xattrs) != 1 || !bytes.Equal(got.Xattrs["user.old"], []byte("old")) {
		t.Errorf("record = %+v, want it as before the failed write", got)
	}
}

// a write that fails after the record was changed in memory puts it back as it was
func TestFailedPersistRestoresTheRecord(t *testing.T) {
	_, path := setupResidual(t, `{"version":1,"/a":{"uid":1}}`)
	r, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	r.entries.put("/unwritable", unencodable()) // cannot be written, so nothing can
	if err := r.Set("/a", &ResidualRecord{UID: uintp(2)}); err == nil {
		t.Fatal("expected a failure")
	}
	if got := uidOf(r, "/a"); got != 1 {
		t.Errorf("/a uid = %d, want 1 as before the failed write", got)
	}
	if err := r.Set("/new", &ResidualRecord{}); err == nil || r.Has("/new") {
		t.Errorf("Set = %v, Has(/new) = %v; want a failure, and no trace of the record", err, r.Has("/new"))
	}
}

func TestLoadFailures(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ResidualFileName), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"a layer that is not a directory": filepath.Join(file, ResidualFileName),
		"a Residual that is a directory":  filepath.Join(dir, ResidualFileName),
	} {
		if _, err := Load(path, true); err == nil || !strings.Contains(err.Error(), "read Residual") {
			t.Errorf("%s: Load = %v, want a failure to read", name, err)
		}
	}
}

func TestUnstorableNames(t *testing.T) {
	tests := []struct {
		name  string
		path  string
		rec   *ResidualRecord
		errno syscall.Errno
	}{
		{"relative path", "a", &ResidualRecord{}, syscall.EINVAL},
		{"raw attribute names, which are the file's alone", "/a", &ResidualRecord{XattrsRaw: map[string][]byte{"dXNlci__": nil}}, syscall.EINVAL},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, path := setupResidual(t, "")
			r, err := Load(path, true)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Set(tt.path, tt.rec); !errors.Is(err, tt.errno) {
				t.Errorf("Set = %v, want %v", err, tt.errno)
			}
			if err := r.Set("/fine", &ResidualRecord{}); err != nil || r.Has(tt.path) {
				t.Errorf("the refusal must affect that record alone: %v", err)
			}
		})
	}
}

// a record the format cannot hold is refused before it is kept; one already in memory fails the write rather than being altered on its way out
func TestUnencodableStateIsNotWritten(t *testing.T) {
	_, path := setupResidual(t, "")
	r, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	r.entries.put("/unwritable", unencodable())
	if err := r.Save(); !errors.Is(err, syscall.EIO) {
		t.Errorf("Save = %v, want EIO", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("something was written: %v", err)
	}
}

func TestLoadIsStrict(t *testing.T) {
	tests := []struct {
		name string
		file string
		want string
	}{
		{"unknown field", `{"version":1,"/a":{"uid":1,"newfield":true}}`, `unknown object member name "newfield"`},
		{"field in another case", `{"version":1,"/a":{"UID":5}}`, `unknown object member name "UID"`},
		{"version in another case", `{"Version":1}`, "unsupported version 0"},
		{"repeated path", `{"version":1,"/a":{"uid":1},"/a":{"gid":2}}`, `duplicate object member name "/a"`},
		{"repeated field", `{"version":1,"/a":{"uid":1,"uid":2}}`, `duplicate object member name "uid"`},
		{"repeated attribute", `{"version":1,"/a":{"xattrs":{"user.a":null,"user.a":null}}}`, `duplicate object member name "user.a"`},
		{"repeated version", `{"version":2,"version":1}`, `duplicate object member name "version"`},
		{"not UTF-8", "{\"version\":1,\"/caf\xe9\":{}}", "UTF-8"},
		{"a raw path that is not base64", `{"version":1,"raw":{"!!":{}}}`, "is not base64"},
		{"a raw path that is UTF-8", `{"version":1,"raw":{"L2E":{}}}`, "UTF-8 and so is not written raw"},
		{"a raw path that is not absolute", `{"version":1,"raw":{"_w":{}}}`, "is not an absolute path"},
		{"a raw entry that is null", `{"version":1,"raw":{"L2NhZv8":null}}`, "is null"},
		{"a raw attribute name that is UTF-8", `{"version":1,"/a":{"xattrs_raw":{"dXNlci5h":""}}}`, "UTF-8 and so is not written raw"},
		{"a raw attribute name that is not base64", `{"version":1,"/a":{"xattrs_raw":{"!":""}}}`, "is not base64"},
		{"a repeated raw path", `{"version":1,"raw":{"L2NhZv8":{},"L2NhZv8":{}}}`, "duplicate object member name"},
		{"unpaired surrogate in a path", `{"version":1,"/a\ud800":{}}`, "surrogate"},
		{"unpaired surrogate in an attribute name", `{"version":1,"/a":{"xattrs":{"user.\udc00":null}}}`, "surrogate"},
		{"trailing data", `{"version":1}{}`, "after top-level value"},
		{"null entry", `{"version":1,"/a":null}`, "not an object"},
		{"newer version is reported as such", `{"version":2,"/a":{"newfield":true}}`, "unsupported version 2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, path := setupResidual(t, tt.file)
			if _, err := Load(path, true); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Load = %v, want an error mentioning %s", err, tt.want)
			}
		})
	}
}

func TestEveryFieldLoads(t *testing.T) {
	_, path := setupResidual(t, "")
	r, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	full := &ResidualRecord{
		UID: uintp(1), GID: uintp(2), Mode: ptr(FilePermBits(0o640)), DevType: ptr(DevTypeChar), DevMajor: uintp(3), DevMinor: uintp(4),
		Xattrs: map[string][]byte{"user.a": []byte("a"), "user.empty": {}, "user.gone": nil}, Whiteout: true, Opaque: true,
		Atime: ptr(time.Date(2001, 2, 3, 4, 5, 6, 789, time.UTC)), Mtime: ptr(time.Date(2002, 3, 4, 5, 6, 7, 0, time.UTC)), Link: "/other",
	}
	for i := range reflect.ValueOf(*full).NumField() {
		if reflect.TypeFor[ResidualRecord]().Field(i).Name == "XattrsRaw" {
			continue // the file's, and empty in memory
		}
		if reflect.ValueOf(*full).Field(i).IsZero() {
			t.Fatalf("this test must set every field: %s", reflect.TypeFor[ResidualRecord]().Field(i).Name)
		}
	}
	if err := r.Set("/full", full); err != nil {
		t.Fatal(err)
	}
	// the file is a format of its own, which a deleted attribute's null and an empty one's "" are part of
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"version":1,"/full":{"uid":1,"gid":2,"mode":"0640","devtype":2,"devmajor":3,"devminor":4,"xattrs":{"user.a":"YQ==","user.empty":"","user.gone":null},"atime":"2001-02-03T04:05:06.000000789Z","mtime":"2002-03-04T05:06:07Z","link":"/other","whiteout":true,"opaque":true}}`; string(data) != want {
		t.Errorf("file = %s\nwant   %s", data, want)
	}
	again, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Get("/full"); !reflect.DeepEqual(got, full) {
		t.Errorf("reloaded = %+v, want %+v", got, full)
	}
	if got := full.clone(); !reflect.DeepEqual(got, full) {
		t.Errorf("clone = %+v, want %+v", got, full)
	}
}
