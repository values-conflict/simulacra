//go:build linux

package vfs

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/vfs/inode"
	"github.com/values-conflict/simulacra/pkg/vfs/upper"
	"golang.org/x/sys/unix"
)

func TestWriteTargetsOfADirectoryLayer(t *testing.T) {
	f := newDirFixtureOver(t, map[string]map[string]any{"/dir": {"uid": 4242, "gid": 4343, "mode": "0711"}})
	hostUID, hostGID := hostOwner(t, f.Upper)

	// a directory that only the host has is made in the upper layer first, as the host's is, with what the layers below recorded of it
	must(t, f.Low.XattrSet("/dir", "user.k", []byte("v")))
	target, err := f.V.CreateTarget("/dir/new", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if target.Mem != nil || target.Store == nil || target.Rel != "/dir/new" || target.Layer != 0 || target.Parent.Layer != 1 || target.Slash {
		t.Errorf("CreateTarget(/dir/new) = %+v, want a directory layer's, below a directory of the host", target)
	}
	if d := f.resolve(t, "/dir"); d.Layer != 0 || d.UID != 4242 || d.GID != 4343 || d.Mode != unix.S_IFDIR|0o711 {
		t.Errorf("/dir after it was made in the upper layer = layer %d %d:%d %o, want what the host's was seen as", d.Layer, d.UID, d.GID, d.Mode)
	}
	if v, ok := f.Res.XattrGet("/dir", "user.k"); !ok || string(v) != "v" {
		t.Errorf("attribute user.k of /dir = %q, %t, want what the host's directory had", v, ok)
	}
	if target, err = f.V.CreateTarget("/dir/new/", ResolveOpts{}); err != nil || !target.Slash || target.Rel != "/dir/new" {
		t.Errorf("CreateTarget(/dir/new/) = %+v, %v, want a slash noted", target, err)
	}
	if _, err := f.V.CreateTarget("/file1/x", ResolveOpts{}); err != syscall.ENOTDIR {
		t.Errorf("CreateTarget below a file = %v, want ENOTDIR", err)
	}
	if _, err := f.V.CreateTarget("/nowhere/x", ResolveOpts{}); err != syscall.ENOENT {
		t.Errorf("CreateTarget below nothing = %v, want ENOENT", err)
	}

	// an entry of the host: found, with the layer below it to be uncovered, and copied up to be changed
	e, err := f.V.FindEntry("/dir2", ResolveOpts{})
	if err != syscall.ENOENT {
		t.Fatalf("FindEntry of nothing = %+v, %v, want ENOENT", e, err)
	}
	must(t, os.Mkdir(filepath.Join(f.Lower, "ldir"), 0o755))
	must(t, os.Symlink("file1", filepath.Join(f.Lower, "ldir", "l")))
	must(t, unix.Mkfifo(filepath.Join(f.Lower, "ldir", "fifo"), 0o640))
	must(t, os.WriteFile(filepath.Join(f.Lower, "ldir", "reg"), []byte("data"), 0o644))
	e, err = f.V.FindEntry("/ldir/reg", ResolveOpts{})
	if err != nil || e.InTree || !e.Below || e.Mem != nil || e.Parent == nil || e.Parent.VPath != "/ldir" {
		t.Fatalf("FindEntry(/ldir/reg) = %+v, %v, want an entry of the host's, below the layer", e, err)
	}
	must(t, f.V.CopyUpEntry(e, true)) // only an owner or a mode is changed: the host's file is left
	if e.InTree {
		t.Error("CopyUpEntry for a change of the record copied the file")
	}
	if _, err := os.Lstat(filepath.Join(f.Upper, "ldir", "reg")); err == nil {
		t.Error("CopyUpEntry for a change of the record made a file")
	}
	for _, name := range []string{"/ldir", "/ldir/l", "/ldir/fifo", "/ldir/reg"} {
		e, err := f.V.FindEntry(name, ResolveOpts{})
		if err != nil {
			t.Fatal(err)
		}
		must(t, f.V.CopyUpEntry(e, false))
		if !e.InTree {
			t.Errorf("CopyUpEntry(%s) left it a layer below's", name)
		}
		must(t, f.V.CopyUpEntry(e, false)) // and again, which is nothing
	}
	if got := hostMode(t, filepath.Join(f.Upper, "ldir", "fifo")) & unix.S_IFMT; got != unix.S_IFIFO {
		t.Errorf("the copy of a FIFO is of type %o", got)
	}
	if got := f.resolve(t, "/ldir/l"); !got.IsSymlink || got.SymlinkTarget != "file1" {
		t.Errorf("the copy of a link = %+v", got)
	}
	if b, err := os.ReadFile(filepath.Join(f.Upper, "ldir", "reg")); err != nil || string(b) != "data" {
		t.Errorf("the copy of a file holds %q, %v", b, err)
	}
	if got := f.resolve(t, "/ldir/reg"); !got.Info.ModTime().Equal(mustInfo(t, filepath.Join(f.Lower, "ldir", "reg")).ModTime()) {
		t.Error("the copy of a file has another time than the host's")
	}

	// the root of a mount has no directory to be in
	root, err := f.V.FindEntry("/", ResolveOpts{})
	if err != nil || root.Parent != nil || !root.InTree {
		t.Errorf("FindEntry(/) = %+v, %v, want the root, with no parent, of the layer", root, err)
	}
	if _, err := f.V.FindEntry("/nowhere/x", ResolveOpts{}); err != syscall.ENOENT {
		t.Errorf("FindEntry(/nowhere/x) = %v, want ENOENT", err)
	}

	// removing: what a layer below has is hidden, and what only this layer has is gone
	must(t, f.S.Mkdir("/mine", 0o755, hostUID, hostGID))
	must(t, f.S.Mknod("/mine/f", unix.S_IFREG|0o644, 0, hostUID, hostGID))
	e, _ = f.V.FindEntry("/mine/f", ResolveOpts{})
	if e.Below || !e.InTree {
		t.Fatalf("/mine/f = %+v", e)
	}
	must(t, f.V.RemoveEntry(e))
	f.gone(t, "/mine/f")
	e, _ = f.V.FindEntry("/mine", ResolveOpts{})
	must(t, f.V.RemoveEntry(e)) // a directory
	f.gone(t, "/mine")
	e, _ = f.V.FindEntry("/hidden", ResolveOpts{})
	must(t, f.V.RemoveEntry(e))
	f.gone(t, "/hidden")
	if _, err := os.Lstat(filepath.Join(f.Upper, "hidden")); err == nil {
		t.Error("hiding a name of the host made a file")
	}
	if rec := f.Res.Get("/hidden"); rec == nil || !rec.Whiteout {
		t.Errorf("record of /hidden = %+v, want a whiteout", rec)
	}

	// a directory made where one was hidden hides what was in it
	must(t, f.S.Mkdir("/hidden", 0o755, hostUID, hostGID))
	must(t, f.S.Mkdir("/fresh", 0o755, hostUID, hostGID))
	must(t, f.V.MakeOpaqueIfBelow(f.M, f.S, 0, "/fresh")) // the host has nothing of that name
	if rec := f.Res.Get("/fresh"); rec != nil && rec.Opaque {
		t.Errorf("record of /fresh = %+v, want nothing hidden under it: there is nothing under it", rec)
	}
	must(t, f.V.MakeOpaqueIfBelow(f.M, f.S, 0, "/dir"))
	if rec := f.Res.Get("/dir"); rec == nil || !rec.Opaque {
		t.Errorf("record of /dir = %+v, want it opaque", rec)
	}
}

func mustInfo(t *testing.T, p string) os.FileInfo {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

func TestWriteTargetsOfADirectoryLayerOnTopOfDevices(t *testing.T) {
	lower, upperDir := t.TempDir(), t.TempDir()
	layerTree(t, lower)
	must(t, os.WriteFile(filepath.Join(lower, "chr"), nil, 0o644))
	v := buildTestVFS(t, lower, upperDir, map[string]map[string]any{"/chr": {"devtype": 2, "devmajor": 1, "devminor": 3}}, map[string]map[string]any{})
	e, err := v.V.FindEntry("/chr", ResolveOpts{})
	if err != nil || e.Entry.Mode&unix.S_IFMT != unix.S_IFCHR {
		t.Fatalf("FindEntry(/chr) = %+v, %v, want a device", e, err)
	}
	must(t, v.V.CopyUpEntry(e, false))
	if r, err := v.V.Resolve("/chr", ResolveOpts{}); err != nil || r.Layer != 0 || r.Mode&unix.S_IFMT != unix.S_IFCHR || r.RdevMajor() != 1 || r.RdevMinor() != 3 {
		t.Errorf("the copy of a device = %+v, %v, want a device of the same numbers, in the upper layer", r, err)
	}
}

// layersAreSeenThrough has three layers: what a layer in the middle hides is not there for the one under it.
func TestWhatALayerHidesIsNotThereForTheOnesBelow(t *testing.T) {
	top, mid, low := t.TempDir(), t.TempDir(), t.TempDir()
	must(t, os.WriteFile(filepath.Join(low, "x"), []byte("x"), 0o644))
	must(t, os.WriteFile(filepath.Join(low, "y"), []byte("y"), 0o644))
	build := func(d string, writable bool, res *inode.Residual) Layer {
		b, err := upper.New(d)
		must(t, err)
		return Layer{Backend: b, Residual: res, Writable: writable}
	}
	midRes := inode.New(filepath.Join(mid, inode.ResidualFileName), false)
	must(t, midRes.Set("/x", &inode.ResidualRecord{Whiteout: true}))
	m := &Mount{FSType: FSTypeBind, Target: "/", Layers: []Layer{build(top, true, inode.New(filepath.Join(top, inode.ResidualFileName), true)), build(mid, false, midRes), build(low, false, nil)}}
	v := New()
	v.AddMount(m)
	if m.layerBelowHas(0, "/x") {
		t.Error("layerBelowHas(/x) = true, want false: the layer in the middle hides it")
	}
	if !m.layerBelowHas(0, "/y") {
		t.Error("layerBelowHas(/y) = false, want true")
	}
	if _, err := v.FindEntry("/y", ResolveOpts{}); err != nil {
		t.Errorf("FindEntry(/y) = %v", err)
	}

	// a layer that cannot be changed above the one that can is not changed
	m2 := &Mount{FSType: FSTypeBind, Target: "/", Layers: []Layer{build(top, false, nil), build(mid, true, nil)}}
	v2 := New()
	v2.AddMount(m2)
	must(t, os.WriteFile(filepath.Join(top, "own"), nil, 0o644))
	if _, err := v2.FindEntry("/own", ResolveOpts{}); err != syscall.EROFS {
		t.Errorf("FindEntry of an entry above the layer that is changed = %v, want EROFS", err)
	}
	if _, err := v2.CreateTarget("/own/x", ResolveOpts{}); err != syscall.ENOTDIR && err != syscall.EROFS {
		t.Errorf("CreateTarget below an entry above the layer that is changed = %v", err)
	}
	must(t, os.Mkdir(filepath.Join(top, "tdir"), 0o755))
	if _, err := v2.CreateTarget("/tdir/x", ResolveOpts{}); err != syscall.EROFS {
		t.Errorf("CreateTarget in a directory above the layer that is changed = %v, want EROFS", err)
	}
}

// A name that an open with O_CREAT makes is where a link at its end leads, along as many as there are; a name that is made below a link to a directory is made in the directory.
func TestCreationPathFollowsTheLinksAtTheEnd(t *testing.T) {
	f := newDirFixture(t)
	must(t, f.S.Mkdir("/real", 0o755, 5, 5))
	must(t, f.S.Symlink("real", "/dirlink", 5, 5))
	must(t, f.S.Symlink("/real/made", "/abs", 5, 5)) // to a name that is not there, by an absolute path
	must(t, f.S.Symlink("abs", "/chain", 5, 5))      // and a link to that
	must(t, f.S.Symlink("loop2", "/loop1", 5, 5))
	must(t, f.S.Symlink("loop1", "/loop2", 5, 5))
	must(t, f.S.Mknod("/plain", unix.S_IFREG|0o644, 0, 5, 5))
	for name, want := range map[string]string{
		"/nothing":   "/nothing",   // not there: it is the name
		"/plain":     "/plain",     // a file: it is the name (the open finds it)
		"/abs":       "/real/made", // one link
		"/chain":     "/real/made", // two
		"/dirlink/x": "/dirlink/x", // a link in the middle is the resolution's, not this
	} {
		if got, err := f.V.CreationPath(name, ResolveOpts{}); err != nil || got != want {
			t.Errorf("CreationPath(%s) = %q, %v, want %q", name, got, err, want)
		}
	}
	if _, err := f.V.CreationPath("/loop1", ResolveOpts{}); err != syscall.ELOOP {
		t.Errorf("CreationPath of links that lead to each other = %v, want ELOOP", err)
	}
	// and a name made below a link to a directory is made in the directory
	target, err := f.V.CreateTarget("/dirlink/new", ResolveOpts{})
	if err != nil || target.Rel != "/real/new" {
		t.Errorf("CreateTarget(/dirlink/new) = %+v, %v, want the name in /real", target, err)
	}
	// where the limits say that a link is not followed, it is not
	if _, err := f.V.CreationPath("/abs", ResolveOpts{Limits: &Limits{NoSymlinks: true}}); err != syscall.ELOOP {
		t.Errorf("CreationPath of a link under NoSymlinks = %v, want ELOOP", err)
	}
}

// The kernel says where a file of the host is by its path, with " (deleted)" after the last one it had: DirLayerOf says whether it is in a layer that guests change, and where.
func TestDirLayerOfAHostPath(t *testing.T) {
	f := newDirFixture(t)
	for _, tc := range []struct {
		host    string
		rel     string
		deleted bool
		ok      bool
	}{
		{f.Upper + "/a/b", "/a/b", false, true},
		{f.Upper + "/a/b (deleted)", "/a/b", true, true},
		{f.Upper, "/", false, true},
		{f.Upper + "x/y", "", false, false}, // another directory that has the layer's for a prefix
		{f.Lower + "/file1", "", false, false},
		{"/memfd:x (deleted)", "", false, false},
	} {
		m, rel, deleted, ok := f.V.DirLayerOf(tc.host)
		if ok != tc.ok || rel != tc.rel || deleted != tc.deleted && ok {
			t.Errorf("DirLayerOf(%q) = %v, %q, %t, %t; want %q, deleted %t, %t", tc.host, m != nil, rel, deleted, ok, tc.rel, tc.deleted, tc.ok)
		}
		if ok && VPathOfRel(m, rel) != rel { // the mount is at /
			t.Errorf("VPathOfRel(%q) = %q", rel, VPathOfRel(m, rel))
		}
	}
}
