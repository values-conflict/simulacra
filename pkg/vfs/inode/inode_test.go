package inode

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// setupResidual creates a temp dir with a Residual file if content is non-empty.
func setupResidual(t *testing.T, content string) (dir, path string) {
	t.Helper()
	dir = t.TempDir()
	path = filepath.Join(dir, ResidualFileName)
	if content != "" {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir, path
}

func TestFilePermBitsJSON(t *testing.T) {
	tests := []struct {
		name string
		in   FilePermBits
		json string
	}{
		{"zero", 0, `"0000"`},
		{"regular", 0o644, `"0644"`},
		{"suid", 0o4755, `"4755"`},
		{"all", 0o7777, `"7777"`},
		{"padding", 0o64, `"0064"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := json.Marshal(tt.in)
			if err != nil {
				t.Fatal(err)
			}
			if string(b) != tt.json {
				t.Errorf("Marshal = %s, want %s", b, tt.json)
			}
			var out FilePermBits
			if err := json.Unmarshal([]byte(tt.json), &out); err != nil {
				t.Fatal(err)
			}
			if out != tt.in {
				t.Errorf("round-trip = %d, want %d", out, tt.in)
			}
		})
	}
}

func TestFilePermBitsUnmarshalErrors(t *testing.T) {
	var p FilePermBits
	// valid octal that exceeds 07777 (extra bits indicate a writer bug)
	if err := json.Unmarshal([]byte(`"017777"`), &p); err == nil {
		t.Error("expected error for value > 07777")
	}
	if err := json.Unmarshal([]byte(`"6a44"`), &p); err == nil {
		t.Error("expected error for non-octal string")
	}
	if err := json.Unmarshal([]byte(`"07778"`), &p); err == nil {
		t.Error("expected error for non-octal digit (8 is not octal)")
	}
	if err := json.Unmarshal([]byte(`42`), &p); err == nil {
		t.Error("expected error for non-string input")
	}
	if err := json.Unmarshal([]byte(`"0644"`), &p); err != nil {
		t.Fatal(err)
	}
	if p != 0o644 {
		t.Errorf("p = %d, want 0644", p)
	}
}

func TestNewFilePermBits(t *testing.T) {
	if _, err := NewFilePermBits(0o7777); err != nil {
		t.Errorf("07777 should be valid: %v", err)
	}
	if _, err := NewFilePermBits(0o7777 + 1); err == nil {
		t.Error("expected error for > 07777")
	}
	if _, err := NewFilePermBits(0o100000); err == nil {
		t.Error("expected error for S_IFREG bits")
	}
}

func TestLoadMissingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ResidualFileName)
	r, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Writable || len(r.Entries()) != 0 {
		t.Error("missing file should yield an empty writable Residual")
	}
}

func TestLoadValid(t *testing.T) {
	const content = `{"version": 1, "/etc/shadow": {"uid": 0, "gid": 42, "mode": "0640"}, "/tmp/deleted": {"whiteout": true}, "/tmp/replaced": {"whiteout": true, "opaque": true}, "/dev/mydev": {"devtype": 2, "devmajor": 7, "devminor": 11}, "/x": {"xattrs": {"user.foo": "aGVsbG8="}}}`
	_, path := setupResidual(t, content)

	r, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}

	shadow := r.Get("/etc/shadow")
	if shadow == nil {
		t.Fatal("/etc/shadow missing")
	}
	if shadow.UID == nil || *shadow.UID != 0 || shadow.GID == nil || *shadow.GID != 42 || shadow.Mode == nil || *shadow.Mode != 0o640 {
		t.Errorf("shadow = %+v", shadow)
	}

	del := r.Get("/tmp/deleted")
	if del == nil || !del.Whiteout {
		t.Error("/tmp/deleted should be a whiteout")
	}
	rep := r.Get("/tmp/replaced")
	if rep == nil || !rep.Whiteout || !rep.Opaque {
		t.Error("/tmp/replaced should be whiteout+opaque")
	}
	dev := r.Get("/dev/mydev")
	if dev == nil || dev.DevType == nil || *dev.DevType != DevTypeChar || dev.DevMajor == nil || *dev.DevMajor != 7 || dev.DevMinor == nil || *dev.DevMinor != 11 {
		t.Errorf("dev = %+v", dev)
	}
	x := r.Get("/x")
	if x == nil || x.Xattrs["user.foo"] == nil || string(x.Xattrs["user.foo"]) != "hello" {
		t.Errorf("x = %+v", x)
	}
}

func TestLoadVersionRefusal(t *testing.T) {
	_, path := setupResidual(t, `{"version": 2, "/x": {}}`)
	if _, err := Load(path, true); err == nil {
		t.Error("expected hard refusal of version 2")
	} else if !strings.Contains(err.Error(), "unsupported version 2") {
		t.Errorf("error = %v", err)
	}

	_, path = setupResidual(t, `{"version": 0, "/x": {}}`)
	if _, err := Load(path, true); err == nil {
		t.Error("expected hard refusal of version 0")
	}

	// missing version key = version 0 = refusal
	_, path = setupResidual(t, `{"/x": {}}`)
	if _, err := Load(path, true); err == nil {
		t.Error("expected hard refusal of missing version")
	}

	_, path = setupResidual(t, `{"version": "one", "/x": {}}`)
	if _, err := Load(path, true); err == nil {
		t.Error("expected error for non-numeric version")
	}
}

func TestLoadCorrupt(t *testing.T) {
	_, path := setupResidual(t, `{not json`)
	if _, err := Load(path, true); err == nil {
		t.Error("expected error for corrupt JSON")
	}

	_, path = setupResidual(t, `{"version": 1, "no-leading-slash": {}}`)
	if _, err := Load(path, true); err == nil {
		t.Error("expected error for non-path key")
	} else if !strings.Contains(err.Error(), "no-leading-slash") {
		t.Errorf("error = %v", err)
	}

	_, path = setupResidual(t, `{"version": 1, "/bad": {"mode": "xyz"}}`)
	if _, err := Load(path, true); err == nil {
		t.Error("expected error for bad entry value")
	}

	// unreadable file (path is a directory)
	dir := t.TempDir()
	if _, err := Load(dir, true); err == nil {
		t.Error("expected error for unreadable path")
	}
}

func TestMarshalOrder(t *testing.T) {
	r := New("", false)
	// insert out of order; marshal must emit version first, then keys in ascending byte order
	_ = r.Set("/z", &ResidualRecord{UID: uintp(1)}) // not writable: Set returns nil (no persist)
	_ = r.Set("/A", &ResidualRecord{GID: uintp(2)})
	_ = r.Set("/a", &ResidualRecord{Mode: ptr(FilePermBits(0o644))})

	b, err := r.marshalLocked()
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	want := `{"version":1,"/A":{"gid":2},"/a":{"mode":"0644"},"/z":{"uid":1}}`
	if s != want {
		t.Errorf("marshal = %s, want %s", s, want)
	}
}

func TestSetRemoveUpdate(t *testing.T) {
	_, path := setupResidual(t, "")
	r, _ := Load(path, true)

	rec := &ResidualRecord{UID: uintp(0)}
	if err := r.Set("/x", rec); err != nil {
		t.Fatal(err)
	}
	if !r.Has("/x") {
		t.Error("/x should exist after Set")
	}

	// persisted to disk and reloadable
	r2, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if r2.Get("/x") == nil || r2.Get("/x").UID == nil || *r2.Get("/x").UID != 0 {
		t.Error("reload lost the /x entry")
	}

	// Update with whole-record copy-up semantics
	err = r.Update("/x", func(cur *ResidualRecord) *ResidualRecord {
		if cur == nil {
			t.Fatal("cur should be non-nil")
		}
		cur.GID = uintp(5)
		return cur
	})
	if err != nil {
		t.Fatal(err)
	}
	x := r.Get("/x")
	if x.UID == nil || x.GID == nil || *x.GID != 5 {
		t.Errorf("after Update: %+v", x)
	}

	// Update-to-nil deletes
	if err := r.Update("/x", func(cur *ResidualRecord) *ResidualRecord { return nil }); err != nil {
		t.Fatal(err)
	}
	if r.Has("/x") {
		t.Error("/x should be gone")
	}

	// Remove (existing and non-existing)
	if err := r.Set("/y", &ResidualRecord{}); err != nil {
		t.Fatal(err)
	}
	if err := r.Remove("/y"); err != nil {
		t.Fatal(err)
	}
	if r.Has("/y") {
		t.Error("/y should be gone")
	}
	if err := r.Remove("/never-existed"); err != nil {
		t.Fatal(err)
	}
}

func TestMerge(t *testing.T) {
	base := &ResidualRecord{UID: uintp(1), GID: uintp(2), Mode: ptr(FilePermBits(0o600)), Xattrs: map[string][]byte{"a": []byte("1"), "keep": []byte("k")}}
	merge := base.Merge(&ResidualRecord{GID: uintp(9)})
	if *merge.UID != 1 || *merge.GID != 9 || *merge.Mode != 0o600 {
		t.Errorf("merge = %+v", merge)
	}
	// original untouched
	if *base.GID != 2 {
		t.Error("Merge must not mutate the base record")
	}
	// xattrs carry over
	merge2 := base.Merge(&ResidualRecord{Xattrs: map[string][]byte{"b": nil}})
	if merge2.Xattrs["keep"] == nil || merge2.Xattrs["b"] != nil {
		t.Errorf("xattr merge = %v", merge2.Xattrs)
	}
	// whiteout/opaque propagation
	merge3 := (&ResidualRecord{}).Merge(&ResidualRecord{Whiteout: true, Opaque: true})
	if !merge3.Whiteout || !merge3.Opaque {
		t.Error("whiteout/opaque should propagate")
	}

	// device fields: DevType/DevMajor/DevMinor copy through (nil stays nil, set replaces)
	dt, dmaj, dmin := DevTypeBlock, uint32(8), uint32(16)
	merge4 := (&ResidualRecord{}).Merge(&ResidualRecord{DevType: &dt, DevMajor: &dmaj, DevMinor: &dmin})
	if merge4.DevType == nil || *merge4.DevType != DevTypeBlock || merge4.DevMajor == nil || *merge4.DevMajor != 8 || merge4.DevMinor == nil || *merge4.DevMinor != 16 {
		t.Errorf("device merge = %+v", merge4)
	}
	if (&ResidualRecord{DevType: &dt}).Merge(&ResidualRecord{}).DevType == nil {
		t.Error("base-only device fields must survive a nil-field merge")
	}

	// the times the guest sees and the first name of a hard link carry over as copies: a later change to the source is not the merged record's
	at, mt := time.Unix(10, 5), time.Unix(20, 7)
	src := &ResidualRecord{Atime: &at, Mtime: &mt, Link: "/first"}
	merge6 := (&ResidualRecord{}).Merge(src)
	if merge6.Atime == nil || !merge6.Atime.Equal(at) || merge6.Mtime == nil || !merge6.Mtime.Equal(mt) || merge6.Link != "/first" {
		t.Errorf("times and link merge = %+v", merge6)
	}
	if merge6.Atime == src.Atime || merge6.Mtime == src.Mtime {
		t.Error("the merged times are the source's own, not copies")
	}

	// xattr map allocation: base has no xattrs, src does (the map must be created, not nil-dereferenced)
	merge5 := (&ResidualRecord{}).Merge(&ResidualRecord{Xattrs: map[string][]byte{"z": []byte("1")}})
	if merge5.Xattrs == nil || string(merge5.Xattrs["z"]) != "1" {
		t.Errorf("xattr map allocation = %v", merge5.Xattrs)
	}
}

func TestMarkWhiteout(t *testing.T) {
	_, path := setupResidual(t, "")
	r, _ := Load(path, true)

	if err := r.MarkWhiteout("/gone", false); err != nil {
		t.Fatal(err)
	}
	if rec := r.Get("/gone"); rec == nil || !rec.Whiteout || rec.Opaque {
		t.Errorf("whiteout = %+v", rec)
	}
	if err := r.MarkWhiteout("/gone2", true); err != nil {
		t.Fatal(err)
	}
	if rec := r.Get("/gone2"); rec == nil || !rec.Whiteout || !rec.Opaque {
		t.Errorf("whiteout+opaque = %+v", rec)
	}
}

func TestXattrs(t *testing.T) {
	r := New("", false)

	if v, present := r.XattrGet("/x", "user.a"); present {
		t.Errorf("absent: v=%v present=%v", v, present)
	}

	if err := r.XattrSet("/x", "user.a", []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if v, present := r.XattrGet("/x", "user.a"); !present || string(v) != "hello" {
		t.Errorf("get: v=%v present=%v", v, present)
	}

	// nil value = whiteout
	if err := r.XattrSet("/x", "user.a", nil); err != nil {
		t.Fatal(err)
	}
	if v, present := r.XattrGet("/x", "user.a"); !present || v != nil {
		t.Errorf("whiteout: v=%v present=%v", v, present)
	}

	names := r.XattrNames("/x")
	if len(names) != 1 || names[0] != "user.a" {
		t.Errorf("names = %v", names)
	}
	if n := r.XattrNames("/absent"); n != nil {
		t.Errorf("names for absent = %v", n)
	}
}

// a file that cannot be read fails the writes that would replace it, with EIO, for as long as it stays that way; reads carry on, and the write that follows the repair works
func TestUnreadableFileFailsWritesUntilRepaired(t *testing.T) {
	// the Residual path is itself a directory, so it cannot be read
	dir := t.TempDir()
	resPath := filepath.Join(dir, "sub")
	if err := os.Mkdir(resPath, 0o755); err != nil {
		t.Fatal(err)
	}
	r := New(resPath, true)

	for i, write := range []func() error{
		func() error { return r.Set("/x", &ResidualRecord{}) },
		func() error { return r.Update("/x", func(cur *ResidualRecord) *ResidualRecord { return cur }) },
		func() error { return r.Remove("/x") },
		r.Save,
	} {
		if err := write(); !errors.Is(err, syscall.EIO) {
			t.Errorf("write %d = %v, want EIO", i, err)
		}
	}
	if r.Problem() == nil || r.Has("/x") {
		t.Errorf("Problem = %v, Has(/x) = %v; want a problem, and no record that was not persisted", r.Problem(), r.Has("/x"))
	}
	if err := os.Remove(resPath); err != nil {
		t.Fatal(err)
	}
	if err := r.Set("/x", &ResidualRecord{}); err != nil {
		t.Errorf("Set after the repair = %v", err)
	}
	if r.Problem() != nil {
		t.Errorf("Problem after the repair = %v, want none", r.Problem())
	}
}

// a write that fails for want of a place to put it is tried again by the next, which works once there is one
func TestCreateTempFailureIsRetried(t *testing.T) {
	// parent dir missing entirely: CreateTemp fails (ENOENT)
	dir := t.TempDir()
	layer := filepath.Join(dir, "missing")
	r := New(filepath.Join(layer, ResidualFileName), true)
	if err := r.Set("/x", &ResidualRecord{}); !errors.Is(err, syscall.EIO) {
		t.Fatalf("Set = %v, want EIO", err)
	}
	if r.Problem() == nil {
		t.Error("Problem should be set")
	}
	if err := r.Set("/x", &ResidualRecord{}); !errors.Is(err, syscall.EIO) || r.Problem() == nil { // a second failure is no news
		t.Errorf("Set = %v, Problem = %v; want EIO again", err, r.Problem())
	}
	if err := os.Mkdir(layer, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := r.Set("/x", &ResidualRecord{}); err != nil {
		t.Errorf("Set once the directory exists = %v", err)
	}
	if r.Problem() != nil {
		t.Errorf("Problem = %v, want none after a write that worked", r.Problem())
	}
}

func TestReadOnlyResidualNoPersist(t *testing.T) {
	dir := t.TempDir()
	r := New(filepath.Join(dir, ResidualFileName), false)
	if err := r.Set("/x", &ResidualRecord{UID: uintp(1)}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ResidualFileName)); !os.IsNotExist(err) {
		t.Error("read-only Residual must not create the file")
	}
	if err := r.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ResidualFileName)); !os.IsNotExist(err) {
		t.Error("read-only Residual must not persist on Save")
	}
}

func TestInMemoryResidualNoPersist(t *testing.T) {
	// empty Path: purely in-memory Residual, nothing to persist
	r := New("", false)
	if err := r.Set("/x", &ResidualRecord{UID: uintp(3)}); err != nil {
		t.Fatal(err)
	}
	if r.Get("/x").UID == nil {
		t.Error("entry missing")
	}
	if err := r.Save(); err != nil {
		t.Fatal(err)
	}
}

func TestPathOf(t *testing.T) {
	if got := PathOf("/foo"); got != "/foo/"+ResidualFileName {
		t.Errorf("PathOf = %q", got)
	}
}

func TestFullCycle(t *testing.T) {
	// Set -> Save -> reload -> verify (the phase 2 coverage bar)
	_, path := setupResidual(t, "")
	r, _ := Load(path, true)

	uid, gid := uint32(0), uint32(0)
	mode := FilePermBits(0o4755)
	_ = r.Set("/bin/tool", &ResidualRecord{UID: &uid, GID: &gid, Mode: &mode})
	_ = r.MarkWhiteout("/old", true)
	_ = r.XattrSet("/bin/tool", "security.capability", []byte{0x01, 0x00})

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(data), `{"version":1`) {
		t.Errorf("file must start with the version key: %s", data)
	}

	r2, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	rec := r2.Get("/bin/tool")
	if rec == nil || rec.UID == nil || *rec.UID != 0 || rec.GID == nil || *rec.GID != 0 || rec.Mode == nil || *rec.Mode != 0o4755 {
		t.Errorf("reloaded /bin/tool = %+v", rec)
	}
	if rec.Xattrs["security.capability"] == nil {
		t.Error("xattr lost in round-trip")
	}
	if rec2 := r2.Get("/old"); rec2 == nil || !rec2.Whiteout {
		t.Error("whiteout lost in round-trip")
	}
}

// TestSetNilDeletes covers Set with a nil record (delete) and the Entries() snapshot.
func TestSetNilDeletes(t *testing.T) {
	_, path := setupResidual(t, "")
	r, _ := Load(path, true)
	uid := uint32(7)
	if err := r.Set("/a", &ResidualRecord{UID: &uid}); err != nil {
		t.Fatal(err)
	}
	if r.Get("/a") == nil {
		t.Fatal("/a missing after Set")
	}
	if err := r.Set("/a", nil); err != nil {
		t.Fatal(err)
	}
	if r.Get("/a") != nil {
		t.Error("/a must be gone after Set(nil)")
	}

	// Entries is a copy: mutating the snapshot must not leak into the live map
	_ = r.Set("/b", &ResidualRecord{UID: &uid})
	snap := r.Entries()
	if len(snap) != 1 || snap["/b"] == nil {
		t.Fatalf("Entries = %v", snap)
	}
	snap["/b"] = nil
	if r.Get("/b") == nil {
		t.Error("snapshot mutation must not affect the live Residual")
	}
}

func uintp(v uint32) *uint32 { return &v }

func ptr[T any](v T) *T { return &v }

// TestRecordMerge covers the whole-record copy-up merge: src fields win, unset src fields keep the base value, xattrs union with src winning per-key, and whiteout/opaque are sticky.
func TestRecordMerge(t *testing.T) {
	u32 := func(v uint32) *uint32 { return &v }
	mode := func(v FilePermBits) *FilePermBits { return &v }
	base := &ResidualRecord{
		UID:      u32(111),
		GID:      u32(222),
		Mode:     mode(0o640),
		DevMajor: u32(1),
		Xattrs:   map[string][]byte{"a": []byte("1"), "b": []byte("2")},
	}
	src := &ResidualRecord{
		UID:     u32(333),
		Mode:    mode(0o600),
		DevType: nil,
		Xattrs: map[string][]byte{
			"b":   []byte("3"), // overrides base
			"c":   nil,         // whiteout marker
			"new": []byte("x"),
		},
		Whiteout: true,
	}
	got := base.Merge(src)

	// src wins where set; base survives where unset
	if *got.UID != 333 {
		t.Errorf("UID = %d, want 333 (src wins)", *got.UID)
	}
	if *got.GID != 222 {
		t.Errorf("GID = %d, want 222 (base kept)", *got.GID)
	}
	if *got.Mode != 0o600 {
		t.Errorf("Mode = %v, want 0600 (src wins)", *got.Mode)
	}
	if got.DevMajor == nil || *got.DevMajor != 1 {
		t.Error("DevMajor must keep the base value")
	}
	// xattrs: a kept, b overridden, c whiteout (nil), new added
	if string(got.Xattrs["a"]) != "1" {
		t.Errorf("xattr a = %q, want 1", got.Xattrs["a"])
	}
	if string(got.Xattrs["b"]) != "3" {
		t.Errorf("xattr b = %q, want 3 (src wins)", got.Xattrs["b"])
	}
	if v, ok := got.Xattrs["c"]; !ok || v != nil {
		t.Error("xattr c must be present with a nil value (whiteout)")
	}
	if string(got.Xattrs["new"]) != "x" {
		t.Error("xattr new missing")
	}
	if !got.Whiteout {
		t.Error("Whiteout must stick")
	}
	// merging a plain record onto a whiteout keeps the whiteout
	if base2 := (&ResidualRecord{Whiteout: true}).Merge(&ResidualRecord{UID: u32(1)}); !base2.Whiteout {
		t.Error("whiteout on the base survives the merge")
	}
	// the base record is not mutated in place
	if *base.UID != 111 || len(base.Xattrs) != 2 {
		t.Error("Merge must not mutate the base record")
	}
}

// TestPersistFailurePaths covers the Residual write-error paths: a read-only parent directory fails the temp-file creation until it is writable again, and a Residual that does not persist cannot fail.
func TestPersistFailurePaths(t *testing.T) {
	u := uint32(1)

	// temp-creation failure: a read-only parent directory (skipped as root, where the mode bits do not bind)
	if os.Geteuid() != 0 {
		ro := t.TempDir()
		if err := os.Chmod(ro, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(ro, 0o700) }) //nolint:errcheck
		r := New(filepath.Join(ro, ResidualFileName), true)
		if err := r.Set("/b", &ResidualRecord{UID: &u}); !errors.Is(err, syscall.EIO) {
			t.Fatalf("Set in a read-only directory = %v, want EIO (temp-file creation)", err)
		}
		if r.Problem() == nil || r.Has("/b") {
			t.Errorf("Problem = %v, Has(/b) = %v; want a problem, and nothing kept", r.Problem(), r.Has("/b"))
		}
		if err := os.Chmod(ro, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := r.Set("/b", &ResidualRecord{UID: &u}); err != nil || r.Problem() != nil {
			t.Errorf("Set once the directory is writable = %v, Problem = %v; want both clear", err, r.Problem())
		}
	}

	// a read-only (non-writable) Residual never persists, regardless of mutation
	ro2 := New("", false)
	if err := ro2.Set("/c", &ResidualRecord{UID: &u}); err != nil {
		t.Errorf("in-memory Set must succeed: %v", err)
	}
	if ro2.Problem() != nil {
		t.Error("a non-writable Residual has no problem to have")
	}
}

// A Residual is a file of its own, which each save replaces as a whole: a path that has anything else at it (a symbolic link above all, which is read through but would be replaced at the first save, leaving what it points to as it was) is refused at the start, a dangling link as much as one that leads to a good file, and a FIFO is no wait.
func TestLoadRefusesWhatIsNotARegularFile(t *testing.T) {
	for _, tt := range []struct {
		name string
		make func(t *testing.T, dir, path string)
		want string
	}{
		{"a link to a good file", func(t *testing.T, dir, path string) {
			if err := os.WriteFile(filepath.Join(dir, "real.json"), []byte(`{"version":1}`), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("real.json", path); err != nil {
				t.Fatal(err)
			}
		}, "symbolic link"},
		{"a dangling link", func(t *testing.T, dir, path string) {
			if err := os.Symlink("nothing.json", path); err != nil {
				t.Fatal(err)
			}
		}, "symbolic link"},
		{"a directory", func(t *testing.T, dir, path string) {
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
		{"a FIFO", func(t *testing.T, dir, path string) {
			if err := syscall.Mkfifo(path, 0o644); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir, path := setupResidual(t, "")
			tt.make(t, dir, path)
			r, err := Load(path, true)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load = %v, %v; want an error that says %q", r, err, tt.want)
			}
		})
	}
	// and a file that is there is read, and none is the first run's empty one, as before
	_, path := setupResidual(t, `{"version":1}`)
	if _, err := Load(path, true); err != nil {
		t.Errorf("Load of a regular file: %v", err)
	}
	_, path = setupResidual(t, "")
	if r, err := Load(path, true); err != nil || r == nil {
		t.Errorf("Load of no file: %v, %v", r, err)
	}
}
