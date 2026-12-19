//go:build linux

package vfs

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"github.com/values-conflict/simulacra/pkg/vfs/upper"
	"golang.org/x/sys/unix"
)

// memVFS is the test tree of buildTestVFS with an in-memory tree mounted at /mnt, over a directory of the host: the host's /mnt/shadowed (a file) is under the tree's, and the tree's own entries are what is made in it here.
func memVFS(t *testing.T) (*VirtualFS, *mem.Backend) {
	t.Helper()
	lower := t.TempDir()
	layerTree(t, lower)
	tv := buildTestVFS(t, lower, "", nil, nil)
	mb, err := mem.New(mem.Options{Mode: 0o1777})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mb.Close() }) //nolint:errcheck
	tv.V.AddMount(&Mount{FSType: FSTypeTmpfs, Target: "/mnt", Layers: []Layer{{Mem: mb, Writable: true}}, SupervisorOwned: true})
	return tv.V, mb
}

func TestAnInMemoryLayerResolvesLikeAHostOne(t *testing.T) {
	v, mb := memVFS(t)
	if err := mb.Mkdir("/d", 0o750, 7, 8); err != nil {
		t.Fatal(err)
	}
	h, _, err := mb.Create("/d/f", 0o640, 7, 8, true)
	if err != nil {
		t.Fatal(err)
	}
	h.WriteAt([]byte("12345"), 0) //nolint:errcheck
	h.Close()                     //nolint:errcheck
	if err := mb.Symlink("f", "/d/rel", 7, 8); err != nil {
		t.Fatal(err)
	}
	if err := mb.Symlink("/mnt/d/f", "/abs", 7, 8); err != nil {
		t.Fatal(err)
	}
	if err := mb.Mknod("/null", unix.S_IFCHR|0o666, unix.Mkdev(1, 3), 0, 0); err != nil {
		t.Fatal(err)
	}

	root, err := v.Resolve("/mnt", ResolveOpts{Follow: true})
	if err != nil {
		t.Fatal(err)
	}
	if root.Mem == nil || root.Backend != nil || root.Mode != unix.S_IFDIR|0o1777 || root.HostPath != MemHostPath || !v.DirNeedsMerge(root) {
		t.Errorf("the tree's root = %+v: want a directory 01777 of the in-memory layer, with the host's root to open and a listing the supervisor serves", root)
	}

	f, err := v.Resolve("/mnt/d/f", ResolveOpts{Follow: true})
	if err != nil {
		t.Fatal(err)
	}
	if f.Mem == nil || f.Rel != "/d/f" || f.Mode != unix.S_IFREG|0o640 || f.UID != 7 || f.GID != 8 || f.HostPath != "" {
		t.Errorf("/mnt/d/f = %+v: want a regular file 0640 owned 7:8 with no host path", f)
	}
	st, err := f.StatT()
	if err != nil {
		t.Fatal(err)
	}
	if st.Size != 5 || st.Mode != unix.S_IFREG|0o640 || st.Uid != 7 || st.Gid != 8 || uint64(st.Nlink) != 1 || st.Ino == 0 || st.Blocks != 8 {
		t.Errorf("stat = %+v", st)
	}
	if sx, err := f.Statx(); err != nil || sx.Size != 5 || sx.Nlink != 1 {
		t.Errorf("statx = %+v, %v", sx, err)
	}

	// links are followed within the tree, and by an absolute target through the whole table
	for _, link := range []string{"/mnt/d/rel", "/mnt/abs"} {
		r, err := v.Resolve(link, ResolveOpts{Follow: true})
		if err != nil || r.VPath != "/mnt/d/f" {
			t.Errorf("%s resolves to %+v, %v, want /mnt/d/f", link, r, err)
		}
	}
	l, err := v.Resolve("/mnt/d/rel", ResolveOpts{})
	if err != nil || !l.IsSymlink || l.SymlinkTarget != "f" {
		t.Errorf("an unfollowed link = %+v, %v", l, err)
	}

	n, err := v.Resolve("/mnt/null", ResolveOpts{})
	if err != nil || n.Mode != unix.S_IFCHR|0o666 || n.RdevMajor() != 1 || n.RdevMinor() != 3 {
		t.Errorf("/mnt/null = %+v, %v: want a character device 1:3", n, err)
	}

	if _, err := v.Resolve("/mnt/d/f/below", ResolveOpts{Follow: true}); err != syscall.ENOTDIR {
		t.Errorf("below a file = %v, want ENOTDIR", err)
	}
	if _, err := v.Resolve("/mnt/nowhere", ResolveOpts{Follow: true}); err != syscall.ENOENT {
		t.Errorf("a missing name = %v, want ENOENT", err)
	}
	// the tree's directories need the owner's search permission, as a host directory's do
	if _, err := v.Resolve("/mnt/d/f", ResolveOpts{Follow: true, Creds: &Creds{EUID: 1, EGID: 1}}); err != syscall.EACCES {
		t.Errorf("through a directory 0750 owned by another = %v, want EACCES", err)
	}
	if _, err := v.Resolve("/mnt/d/f", ResolveOpts{Follow: true, Creds: &Creds{EUID: 1, EGID: 8}}); err != nil {
		t.Errorf("through it by its group = %v", err)
	}
}

func TestAnInMemoryLayerIsListed(t *testing.T) {
	v, mb := memVFS(t)
	for _, name := range []string{"b", "a"} {
		h, _, err := mb.Create("/"+name, 0o644, 1, 2, true)
		if err != nil {
			t.Fatal(err)
		}
		h.Close() //nolint:errcheck
	}
	if err := mb.Symlink("a", "/c", 1, 2); err != nil {
		t.Fatal(err)
	}
	if err := mb.Mkdir("/d", 0o755, 1, 2); err != nil {
		t.Fatal(err)
	}
	entries, err := v.ReadDirMerged("/mnt", nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name)
		switch e.Name {
		case "c":
			if e.Mode != unix.S_IFLNK|0o777 || e.SymlinkTarget != "a" {
				t.Errorf("link entry = %+v", e)
			}
		case "d":
			if e.Mode != unix.S_IFDIR|0o755 || e.UID != 1 || e.GID != 2 || e.Ino == 0 {
				t.Errorf("directory entry = %+v", e)
			}
		}
	}
	if len(names) != 4 || names[0] != "a" || names[1] != "b" || names[2] != "c" || names[3] != "d" {
		t.Errorf("listing = %v, want a b c d", names)
	}
	// a directory the tree has not got is an error as for a host one
	if _, err := v.ReadDirMerged("/mnt/a", nil); err != syscall.ENOTDIR {
		t.Errorf("listing a file = %v, want ENOTDIR", err)
	}
}

// the tree on top of a host directory shadows what is under it, and the two merge in a directory both have
func TestAnInMemoryLayerOverAHostOne(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	tv := buildTestVFS(t, lower, "", nil, nil)
	base := tv.V.MountForPath("/")
	mb, err := mem.New(mem.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer mb.Close() //nolint:errcheck
	base.Layers = append([]Layer{{Mem: mb, Writable: true}}, base.Layers...)

	if err := mb.Mkdir("/dir", 0o700, 0, 0); err != nil { // merges with the host's /dir
		t.Fatal(err)
	}
	h, _, err := mb.Create("/dir/new", 0o644, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	h.Close()                                                       //nolint:errcheck
	if err := mb.Symlink("elsewhere", "/file1", 0, 0); err != nil { // shadows the host's file1
		t.Fatal(err)
	}

	r, err := tv.V.Resolve("/file1", ResolveOpts{})
	if err != nil || !r.IsSymlink || r.Mem == nil {
		t.Errorf("/file1 = %+v, %v: want the tree's link, which shadows the host's file", r, err)
	}
	r, err = tv.V.Resolve("/hidden", ResolveOpts{})
	if err != nil || r.Mem != nil || r.HostPath == "" {
		t.Errorf("/hidden = %+v, %v: want the host's file, which the tree does not have", r, err)
	}
	d, err := tv.V.Resolve("/dir", ResolveOpts{})
	if err != nil || d.Mem == nil || d.Mode&0o777 != 0o700 || !tv.V.DirNeedsMerge(d) {
		t.Errorf("/dir = %+v, %v: want the tree's directory, merged", d, err)
	}
	entries, err := tv.V.ReadDirMerged("/dir", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 || entries[0].Name != "inner" || entries[1].Name != "link" || entries[2].Name != "new" {
		t.Errorf("/dir lists %+v, want inner, link (the host's) and new (the tree's)", entries)
	}
	// the host directory is still found below the tree's through its own name
	if inner, err := tv.V.Resolve("/dir/inner", ResolveOpts{}); err != nil || inner.Mem != nil {
		t.Errorf("/dir/inner = %+v, %v: want the host's", inner, err)
	}
}

func TestMemInfoModes(t *testing.T) {
	for _, tt := range []struct {
		mode uint32
		want fs.FileMode
	}{
		{unix.S_IFREG | 0o644, 0o644},
		{unix.S_IFDIR | 0o1755, fs.ModeDir | fs.ModeSticky | 0o755},
		{unix.S_IFLNK | 0o777, fs.ModeSymlink | 0o777},
		{unix.S_IFIFO | 0o600, fs.ModeNamedPipe | 0o600},
		{unix.S_IFSOCK | 0o600, fs.ModeSocket | 0o600},
		{unix.S_IFCHR | 0o666, fs.ModeDevice | fs.ModeCharDevice | 0o666},
		{unix.S_IFBLK | 0o660, fs.ModeDevice | 0o660},
		{unix.S_IFREG | 0o6755, fs.ModeSetuid | fs.ModeSetgid | 0o755},
	} {
		if got := (memInfo{info: mem.Info{Mode: tt.mode}}).Mode(); got != tt.want {
			t.Errorf("Mode of %#o = %v, want %v", tt.mode, got, tt.want)
		}
	}
	i := memInfo{name: "x", info: mem.Info{Mode: unix.S_IFDIR | 0o755, Size: 40}}
	if i.Name() != "x" || i.Size() != 40 || !i.IsDir() || !i.ModTime().IsZero() {
		t.Errorf("accessors disagree with what they were given: %+v", i)
	}
}

func TestLayerWithNoHostDirectory(t *testing.T) {
	mb, err := mem.New(mem.Options{})
	if err != nil {
		t.Fatal(err)
	}
	l := Layer{Mem: mb}
	if !l.IsMem() || l.hostDir() != "" || l.hostPath("/x", memInfo{info: mem.Info{Mode: unix.S_IFREG}}) != "" || l.hostPath("/x", memInfo{info: mem.Info{Mode: unix.S_IFDIR}}) != MemHostPath || l.hostPath("/x", memInfo{info: mem.Info{Mode: unix.S_IFIFO, Backing: "/real/fifo"}}) != "/real/fifo" {
		t.Errorf("an in-memory layer has a host path")
	}
	if err := l.close(); err != nil {
		t.Errorf("close = %v", err)
	}
	if _, err := l.lstat("/"); err == nil {
		// the tree answers after it is closed only as an empty one: Close frees the files, not the names
		t.Log("the tree still answers lstat after close")
	}
	if _, err := l.readDir("/nowhere"); err != syscall.ENOENT {
		t.Errorf("readDir of a missing directory = %v", err)
	}
	if _, err := l.readlink("/nowhere"); err != syscall.ENOENT {
		t.Errorf("readlink of a missing name = %v", err)
	}
	if _, err := l.lstat("/nowhere"); err != syscall.ENOENT {
		t.Errorf("lstat of a missing name = %v", err)
	}
}

func TestCreateTarget(t *testing.T) {
	// a tmpfs of its own, and the host's tree under an in-memory layer
	v, mb := memVFS(t)
	if err := mb.Mkdir("/d", 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	if h, _, err := mb.Create("/file", 0o644, 0, 0, true); err != nil {
		t.Fatal(err)
	} else {
		h.Close() //nolint:errcheck
	}
	opts := ResolveOpts{}
	target, err := v.CreateTarget("/mnt/d/new", opts)
	if err != nil || target.Mem != mb || target.Rel != "/d/new" || target.Parent.VPath != "/mnt/d" || target.Mount.Target != "/mnt" {
		t.Errorf("CreateTarget = %+v, %v, want /d/new of the tree, below /mnt/d", target, err)
	}
	if target, err = v.CreateTarget("/mnt/new", opts); err != nil || target.Rel != "/new" || target.Parent.VPath != "/mnt" {
		t.Errorf("CreateTarget in the root of the tree = %+v, %v", target, err)
	}
	for _, tt := range []struct {
		name, vpath string
		want        syscall.Errno
	}{
		{"a directory that is not there", "/mnt/nowhere/new", syscall.ENOENT},
		{"below a file", "/mnt/file/new", syscall.ENOTDIR},
		{"a host directory's writes, which are not served", "/dir/new", syscall.EROFS},
		{"below a device of the synthetic /dev", "/dev/null/x", syscall.ENOTDIR},
	} {
		if _, err := v.CreateTarget(tt.vpath, opts); err != tt.want {
			t.Errorf("%s: CreateTarget(%s) = %v, want %v", tt.name, tt.vpath, err, tt.want)
		}
	}
}

func TestCreateTargetCopiesDirectoriesUpFromBelow(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower) // /dir/inner and the rest
	tv := buildTestVFS(t, lower, "", nil, nil)
	base := tv.V.MountForPath("/")
	mb, err := mem.New(mem.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer mb.Close() //nolint:errcheck
	base.Layers = append([]Layer{{Mem: mb, Writable: true}}, base.Layers...)

	target, err := tv.V.CreateTarget("/dir/new", ResolveOpts{})
	if err != nil || target.Rel != "/dir/new" {
		t.Fatalf("CreateTarget = %+v, %v", target, err)
	}
	info, err := mb.Lstat("/dir")
	if err != nil || !info.IsDir() || info.Mode&0o777 != 0o755 {
		t.Errorf("the tree's /dir = %+v, %v, want the host's directory copied up with its mode", info, err)
	}
	// below a file of a lower layer there is no directory to copy
	if _, err := tv.V.CreateTarget("/file1/new", ResolveOpts{}); err != syscall.ENOTDIR {
		t.Errorf("below a file = %v, want ENOTDIR", err)
	}
	// and a file in the tree where a directory of the lower layers is
	if h, _, err := mb.Create("/hidden2", 0o644, 0, 0, true); err == nil {
		h.Close() //nolint:errcheck
	}
	if err := tv.V.copyUpDirs(base, memStore{mb}, 0, "/hidden2/x"); err != syscall.ENOTDIR {
		t.Errorf("copying a directory up below a file of the tree = %v, want ENOTDIR", err)
	}
	// a directory the lower layers do not have either
	if err := tv.V.copyUpDirs(base, memStore{mb}, 0, "/nowhere/x"); err != syscall.ENOENT {
		t.Errorf("copying a directory up that is nowhere = %v, want ENOENT", err)
	}
	// ... or has as a file
	if err := tv.V.copyUpDirs(base, memStore{mb}, 0, "/file1/x"); err != syscall.ENOTDIR {
		t.Errorf("copying a directory up that is a file below = %v, want ENOTDIR", err)
	}
}

func TestCreateTargetOnAReadOnlyTree(t *testing.T) {
	v, _ := memVFS(t)
	v.MountForPath("/mnt").Layers[0].Writable = false
	if _, err := v.CreateTarget("/mnt/new", ResolveOpts{}); err != syscall.EROFS {
		t.Errorf("CreateTarget on a read-only tmpfs = %v, want EROFS", err)
	}
}

func TestFindMemEntry(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	tv := buildTestVFS(t, lower, "", nil, nil)
	base := tv.V.MountForPath("/")
	mb, err := mem.New(mem.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer mb.Close() //nolint:errcheck
	base.Layers = append([]Layer{{Mem: mb, Writable: true}}, base.Layers...)
	if err := mb.Mkdir("/dir", 0o755, 0, 0); err != nil { // over the host's /dir
		t.Fatal(err)
	}
	if err := mb.Mkdir("/mine", 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := mb.Symlink("/dir", "/l", 0, 0); err != nil {
		t.Fatal(err)
	}

	mine, err := tv.V.FindEntry("/mine", ResolveOpts{})
	if err != nil || mine.Mem != mb || mine.Rel != "/mine" || !mine.InTree || mine.Below || mine.Parent.VPath != "/" {
		t.Errorf("FindEntry(/mine) = %+v, %v", mine, err)
	}
	shadowing, err := tv.V.FindEntry("/dir", ResolveOpts{})
	if err != nil || !shadowing.InTree || !shadowing.Below {
		t.Errorf("FindEntry(/dir) = %+v, %v, want the tree's, with the host's under it", shadowing, err)
	}
	// a link is the entry, not what it leads to
	link, err := tv.V.FindEntry("/l", ResolveOpts{})
	if err != nil || !link.Entry.IsSymlink {
		t.Errorf("FindEntry(/l) = %+v, %v, want the link itself", link, err)
	}
	fromHost, err := tv.V.FindEntry("/file1", ResolveOpts{})
	if err != nil || fromHost.InTree || !fromHost.Below {
		t.Errorf("FindEntry(/file1) = %+v, %v, want an entry of the host's, which the tree could be given a copy of", fromHost, err)
	}
	if _, err := tv.V.FindEntry("/nowhere", ResolveOpts{}); err != syscall.ENOENT {
		t.Errorf("a missing entry = %v, want ENOENT", err)
	}
	if _, err := tv.V.FindEntry("/mine/gone/x", ResolveOpts{}); err != syscall.ENOENT {
		t.Errorf("below a missing directory = %v, want ENOENT", err)
	}
	root, err := tv.V.FindEntry("/", ResolveOpts{})
	if err != nil || root.Parent != nil || root.Rel != "/" {
		t.Errorf("FindEntry(/) = %+v, %v, want the root, with no parent", root, err)
	}
	// a layer that is not the one writes go to
	base.Layers[0].Writable = false
	if _, err := tv.V.FindEntry("/mine", ResolveOpts{}); err != syscall.EROFS {
		t.Errorf("an entry of a read-only layer = %v, want EROFS", err)
	}
}

// overVFS is the test tree of buildTestVFS (a directory with file1, shadow, hidden, dir/inner, dir/link, link2, with shadow owned by 500) with an in-memory layer on top, and that layer's tree.
func overVFS(t *testing.T) (*VirtualFS, *mem.Backend) {
	t.Helper()
	lower := t.TempDir()
	layerTree(t, lower)
	tv := buildTestVFS(t, lower, "", nil, nil)
	base := tv.V.MountForPath("/")
	mb, err := mem.New(mem.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mb.Close() }) //nolint:errcheck
	base.Layers = append([]Layer{{Mem: mb, Writable: true}}, base.Layers...)
	return tv.V, mb
}

func TestCopyUpToTree(t *testing.T) {
	v, mb := overVFS(t)
	// a file: its data, owner and mode, and the host's file stays as it was
	e, err := v.FindEntry("/dir/inner", ResolveOpts{})
	if err != nil || e.InTree {
		t.Fatalf("FindEntry(/dir/inner) = %+v, %v", e, err)
	}
	if err := v.CopyUpEntry(e, false); err != nil || !e.InTree {
		t.Fatalf("CopyUpEntry = %v, InTree %t", err, e.InTree)
	}
	h, err := mb.Open("/dir/inner")
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if n, _ := h.ReadAt(buf, 0); string(buf[:n]) != "in" {
		t.Errorf("the copy holds %q, want in", buf[:n])
	}
	h.Close() //nolint:errcheck
	if info, err := mb.Lstat("/dir"); err != nil || !info.IsDir() {
		t.Errorf("the directory it is in was not copied up: %+v, %v", info, err)
	}
	if err := v.CopyUpEntry(e, false); err != nil { // already
		t.Errorf("CopyUpEntry of an entry that is the tree's = %v", err)
	}
	// the copy is what the guest sees, and a change to it is not undone by the host's record
	r, err := v.Resolve("/dir/inner", ResolveOpts{})
	if err != nil || r.Mem == nil {
		t.Errorf("/dir/inner = %+v, %v, want the tree's", r, err)
	}

	// a link, and a directory
	for _, name := range []string{"/link2", "/dir/link"} {
		e, err := v.FindEntry(name, ResolveOpts{})
		if err != nil {
			t.Fatal(err)
		}
		if err := v.CopyUpEntry(e, false); err != nil {
			t.Errorf("CopyUpEntry(%s) = %v", name, err)
		}
	}
	if target, err := mb.Readlink("/link2"); err != nil || target != "file1" {
		t.Errorf("the copy of the link leads to %q, %v", target, err)
	}
	// a file the copy of which cannot be read
	e, _ = v.FindEntry("/hidden", ResolveOpts{})
	e.Entry.HostPath = "/nonexistent/for/this/test"
	if err := v.CopyUpEntry(e, false); err == nil {
		t.Error("CopyUpEntry of a file that cannot be read succeeded")
	}
	if _, err := mb.Lstat("/hidden"); err == nil {
		t.Error("a file that could not be copied is there")
	}
}

func TestCopyUpToTreeOfAFileThatDoesNotFit(t *testing.T) {
	v, _ := overVFS(t)
	small, err := mem.New(mem.Options{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close() //nolint:errcheck
	base := v.MountForPath("/")
	base.Layers[0].Mem = small
	e, err := v.FindEntry("/file1", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.CopyUpEntry(e, false); err != syscall.ENOSPC {
		t.Errorf("CopyUpEntry over the limit = %v, want ENOSPC", err)
	}
	if _, err := small.Lstat("/file1"); err == nil {
		t.Error("the part of a file that fitted was left")
	}
}

func TestCopyUpToTreeOfSpecialFiles(t *testing.T) {
	v, mb := overVFS(t)
	// a directory, and a device (given as one by the host's record of it)
	e, err := v.FindEntry("/dir", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.CopyUpEntry(e, false); err != nil {
		t.Fatal(err)
	}
	if info, _ := mb.Lstat("/dir"); !info.IsDir() || info.Mode&0o777 != 0o755 {
		t.Errorf("the copy of the directory = %+v", info)
	}
	e, _ = v.FindEntry("/hidden", ResolveOpts{})
	e.Entry.Mode = unix.S_IFCHR | 0o666
	if err := v.CopyUpEntry(e, false); err != nil {
		t.Fatal(err)
	}
	if info, _ := mb.Lstat("/hidden"); info.Mode&unix.S_IFMT != unix.S_IFCHR {
		t.Errorf("the copy of a device = %+v", info)
	}
}

func TestRemovingTheHostsEntriesWithWhiteouts(t *testing.T) {
	v, mb := overVFS(t)
	// an entry that only the host has: a whiteout hides it, and its name is gone from the listing
	e, err := v.FindEntry("/hidden", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.RemoveEntry(e); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Resolve("/hidden", ResolveOpts{}); err != syscall.ENOENT {
		t.Errorf("/hidden after removing it = %v, want ENOENT", err)
	}
	entries, err := v.ReadDirMerged("/", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, de := range entries {
		if de.Name == "hidden" {
			t.Error("a deleted name is listed")
		}
	}
	if _, err := v.Resolve("/hidden/below", ResolveOpts{}); err != syscall.ENOENT {
		t.Errorf("below a deleted name = %v, want ENOENT", err)
	}
	// the name can be made again: a file over the whiteout, and a directory that is opaque
	h, _, err := mb.Create("/hidden", 0o600, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	h.Close() //nolint:errcheck
	if r, err := v.Resolve("/hidden", ResolveOpts{}); err != nil || r.Mem == nil || r.Mode&unix.S_IFMT != unix.S_IFREG {
		t.Errorf("/hidden made again = %+v, %v", r, err)
	}

	// an entry of the tree with the host's under it
	if err := mb.Mkdir("/dir", 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	e, _ = v.FindEntry("/dir", ResolveOpts{})
	if !e.Below {
		t.Fatal("the host's directory is not found under the tree's")
	}
	if err := v.RemoveEntry(e); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Resolve("/dir", ResolveOpts{}); err != syscall.ENOENT {
		t.Errorf("/dir after removing the tree's and the host's = %v", err)
	}
	// made again, it hides what the host had in it
	if err := mb.Mkdir("/dir", 0o700, 0, 0); err != nil {
		t.Fatal(err)
	}
	m := v.MountForPath("/")
	if err := v.MakeOpaqueIfBelow(m, memStore{mb}, 0, "/dir"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Resolve("/dir/inner", ResolveOpts{}); err != syscall.ENOENT {
		t.Errorf("the host's /dir/inner under an opaque directory = %v, want ENOENT", err)
	}
	if entries, err := v.ReadDirMerged("/dir", nil); err != nil || len(entries) != 0 {
		t.Errorf("an opaque directory lists %+v, %v, want nothing of the host's", entries, err)
	}
	// ... and when nothing is below the name, there is nothing to hide
	if err := mb.Mkdir("/fresh", 0o700, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := v.MakeOpaqueIfBelow(m, memStore{mb}, 0, "/fresh"); err != nil {
		t.Fatal(err)
	}
	if info, _ := mb.Lstat("/fresh"); info.Opaque {
		t.Error("a directory with nothing below it was made opaque")
	}

	// a plain removal where nothing is below
	if err := mb.Mkdir("/only", 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	h, _, _ = mb.Create("/onlyfile", 0o644, 0, 0, true)
	h.Close() //nolint:errcheck
	for _, name := range []string{"/only", "/onlyfile"} {
		e, err := v.FindEntry(name, ResolveOpts{})
		if err != nil || e.Below {
			t.Fatalf("FindEntry(%s) = %+v, %v", name, e, err)
		}
		if err := v.RemoveEntry(e); err != nil {
			t.Errorf("RemoveEntry(%s) = %v", name, err)
		}
		if _, err := mb.Lstat(name); err != syscall.ENOENT {
			t.Errorf("%s is still in the tree: %v", name, err)
		}
	}
}

// a file that is held says what it is as a resolution would, whatever name it has
func TestHeldResolved(t *testing.T) {
	mb, err := mem.New(mem.Options{Dev: unix.Mkdev(0, 77)})
	if err != nil {
		t.Fatal(err)
	}
	defer mb.Close() //nolint:errcheck
	h, err := mb.CreateTemp(0o640, 7, 8, false)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close() //nolint:errcheck
	if _, err := h.WriteAt([]byte("hello"), 0); err != nil {
		t.Fatal(err)
	}
	info, err := h.Info()
	if err != nil {
		t.Fatal(err)
	}
	r := HeldResolved(info)
	st, err := r.StatT()
	if err != nil {
		t.Fatal(err)
	}
	if st.Size != 5 || st.Uid != 7 || st.Gid != 8 || st.Mode != unix.S_IFREG|0o640 || st.Dev != unix.Mkdev(0, 77) || uint64(st.Nlink) != 0 {
		t.Errorf("stat %+v", st)
	}
	if !r.HasAccessPerm(&Creds{EUID: 7, EGID: 8}, 0o444) || r.HasAccessPerm(&Creds{EUID: 9, EGID: 9}, 0o444) {
		t.Error("the permissions are not the file's")
	}
	if x, err := r.Statx(); err != nil || x.Size != 5 || x.Dev_minor != 77 {
		t.Errorf("statx %+v, %v", x, err)
	}
}

// a tree's entry that has no real one behind it has no host path, whatever it is a name for, and one that is no tree's says none
func TestHostPathOfAnEntryWithNoBacking(t *testing.T) {
	mb, err := mem.New(mem.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer mb.Close() //nolint:errcheck
	l := Layer{Mem: mb}
	if got := l.hostPath("/x", memInfo{info: mem.Info{Mode: unix.S_IFSOCK}}); got != "" {
		t.Errorf("hostPath of a socket with no real one = %q", got)
	}
	if got := l.hostPath("/x", fakeInfo{}); got != "" {
		t.Errorf("hostPath of what is not the tree's = %q", got)
	}
}

type fakeInfo struct{ fs.FileInfo }

func (fakeInfo) IsDir() bool { return false }

// a remount puts a new mount where the old was, with its ID, and says so if the old is not there
func TestReplaceMount(t *testing.T) {
	v := New()
	base := v.AddMount(&Mount{FSType: FSTypeBind, Target: "/"})
	m := v.AddMount(&Mount{FSType: FSTypeTmpfs, Target: "/m", NoSUID: false})
	next := &Mount{FSType: FSTypeTmpfs, Target: "/m", NoSUID: true}
	if !v.ReplaceMount(m, next) {
		t.Fatal("ReplaceMount of a mount that is there = false")
	}
	if next.ID != m.ID || next.ID == base.ID {
		t.Errorf("ID %d, want the old one's %d", next.ID, m.ID)
	}
	got := v.Mounts()
	if len(got) != 2 || got[0] != base || got[1] != next {
		t.Errorf("table %v, want the base and the new mount", got)
	}
	if v.MountForPath("/m/x") != next {
		t.Error("the resolver does not find the new mount")
	}
	if v.ReplaceMount(m, &Mount{}) {
		t.Error("ReplaceMount of a mount that is gone = true")
	}
}

// a file that the supervisor may not read is copied up if it is empty (a lock file that root made, which a program opens for writing to lock), and refused if it has data, which the guest could not have read
func TestCopyUpOfAFileThatCannotBeRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads whatever its mode")
	}
	lower := t.TempDir()
	layerTree(t, lower)
	for name, data := range map[string]string{"empty": "", "secret": "data"} {
		if err := os.WriteFile(filepath.Join(lower, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(lower, name), 0); err != nil {
			t.Fatal(err)
		}
	}
	tv := buildTestVFS(t, lower, "", nil, nil)
	base := tv.V.MountForPath("/")
	mb, err := mem.New(mem.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mb.Close() }) //nolint:errcheck
	base.Layers = append([]Layer{{Mem: mb, Writable: true}}, base.Layers...)

	e, err := tv.V.FindEntry("/empty", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if err := tv.V.CopyUpEntry(e, false); err != nil || !e.InTree {
		t.Fatalf("CopyUpEntry of an empty file that cannot be read = %v, InTree %t", err, e.InTree)
	}
	if info, err := mb.Lstat("/empty"); err != nil || info.Size != 0 || info.Mode&0o7777 != 0 {
		t.Errorf("the copy: %+v, %v", info, err)
	}
	e, err = tv.V.FindEntry("/secret", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if err := tv.V.CopyUpEntry(e, false); err != syscall.EACCES {
		t.Errorf("CopyUpEntry of a file with data that cannot be read = %v, want EACCES", err)
	}
	if _, err := mb.Lstat("/secret"); err == nil {
		t.Error("a part of it was left")
	}
}

// the host's device of a kind that the synthetic /dev has is what a device node of that kind is opened as, and any other has none
func TestDeviceHostPath(t *testing.T) {
	for _, tt := range []struct {
		major, minor uint32
		host         string
		ok           bool
	}{{1, 3, "/dev/null", true}, {1, 5, "/dev/zero", true}, {1, 9, "/dev/urandom", true}, {5, 0, "/dev/tty", true}, {1, 11, "/dev/null", true}, {250, 7, "", false}, {1, 99, "", false}} {
		if host, ok := DeviceHostPath(tt.major, tt.minor); host != tt.host || ok != tt.ok {
			t.Errorf("DeviceHostPath(%d, %d) = %q, %t, want %q, %t", tt.major, tt.minor, host, ok, tt.host, tt.ok)
		}
	}
	mb, err := mem.New(mem.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer mb.Close() //nolint:errcheck
	l := Layer{Mem: mb}
	null := memInfo{info: mem.Info{Mode: unix.S_IFCHR, Rdev: unix.Mkdev(1, 3)}}
	odd := memInfo{info: mem.Info{Mode: unix.S_IFCHR, Rdev: unix.Mkdev(250, 7)}}
	if got := l.hostPath("/n", null); got != "/dev/null" {
		t.Errorf("hostPath of a null device node = %q", got)
	}
	if got := l.hostPath("/n", odd); got != "" {
		t.Errorf("hostPath of a device node that nothing is behind = %q", got)
	}
}

func TestMemStoreSaysWhatTheTreeHas(t *testing.T) {
	v, mb := memVFS(t)
	_ = v
	s := memStore{mb}
	must(t, mb.Mkdir("/d", 0o755, 0, 0))
	must(t, mb.Whiteout("/gone", 0, 0))
	if mode, err := s.Kind("/d"); err != nil || mode&unix.S_IFMT != unix.S_IFDIR {
		t.Errorf("Kind(/d) = %o, %v, want a directory", mode, err)
	}
	if _, err := s.Kind("/gone"); err != syscall.ENOENT {
		t.Errorf("Kind of a deleted name = %v, want ENOENT", err)
	}
	if _, err := s.Kind("/nothing"); err != syscall.ENOENT {
		t.Errorf("Kind of nothing = %v, want ENOENT", err)
	}
}

func TestCopyUpToATreeThatCannotTakeIt(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	lb, err := upper.New(lower)
	must(t, err)
	tree, err := mem.New(mem.Options{MaxInodes: 1})
	must(t, err)
	v := New()
	v.AddMount(&Mount{FSType: FSTypeBind, Target: "/", Layers: []Layer{{Mem: tree, Writable: true}, {Backend: lb}}})
	e, err := v.FindEntry("/file1", ResolveOpts{})
	must(t, err)
	if err := v.CopyUpEntry(e, false); err != syscall.ENOSPC {
		t.Errorf("CopyUpEntry into a tree with no inode to spare = %v, want ENOSPC", err)
	}

	// a file that cannot be read from is not left half copied
	tree2, err := mem.New(mem.Options{})
	must(t, err)
	r := &Resolved{HostPath: "/proc/self/mem", Mode: unix.S_IFREG | 0o644, Info: fakeInfo{}}
	if err := copyFileUp(tree2, "/x", r); err == nil {
		t.Error("copyFileUp of a file that cannot be read succeeded")
	}
	if _, err := tree2.Lstat("/x"); err == nil {
		t.Error("a copy that could not be read was left")
	}
}
