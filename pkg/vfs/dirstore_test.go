//go:build linux

package vfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/internal/scaling"
	"github.com/values-conflict/simulacra/pkg/vfs/inode"
	"github.com/values-conflict/simulacra/pkg/vfs/upper"
	"golang.org/x/sys/unix"
)

// dirFixture is a host directory with the standard test tree (layerTree), and a writable directory over it that keeps a Residual: what a guest's changes go to.
type dirFixture struct {
	V            *VirtualFS
	Lower, Upper string
	Res, Low     *inode.Residual // the upper layer's, and the host directory's if it has any
	M            *Mount
	S            *dirStore
}

func newDirFixture(t testing.TB) *dirFixture { return newDirFixtureOver(t, nil) }

// newDirFixtureOver is a dirFixture whose host directory has the records lowerRes.
func newDirFixtureOver(t testing.TB, lowerRes map[string]map[string]any) *dirFixture {
	t.Helper()
	lower, upperDir := t.TempDir(), t.TempDir()
	layerTree(t, lower)
	v := buildTestVFS(t, lower, upperDir, lowerRes, map[string]map[string]any{})
	m := v.V.MountForPath("/")
	return &dirFixture{V: v.V, Lower: lower, Upper: upperDir, Res: v.Upper, Low: v.Lower, M: m, S: v.V.storeOf(m, 0).(*dirStore)}
}

// hostOwner is who owns what is made in dir, and in which group.
func hostOwner(t testing.TB, dir string) (uid, gid uint32) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	uid, gid = uint32(os.Geteuid()), uint32(os.Getegid())
	if st.Mode&unix.S_ISGID != 0 {
		gid = st.Gid
	}
	return uid, gid
}

func (f *dirFixture) resolve(t *testing.T, p string) *Resolved {
	t.Helper()
	r, err := f.V.Resolve(p, ResolveOpts{})
	if err != nil {
		t.Fatalf("Resolve(%s) = %v", p, err)
	}
	return r
}

func (f *dirFixture) gone(t *testing.T, p string) {
	t.Helper()
	if r, err := f.V.Resolve(p, ResolveOpts{}); err != syscall.ENOENT {
		t.Errorf("Resolve(%s) = %+v, %v, want ENOENT", p, r, err)
	}
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErrno(t *testing.T, what string, err error, want syscall.Errno) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s = %v, want %v", what, err, want)
	}
}

// hostMode is the permission and type bits of the host's file at p.
func hostMode(t *testing.T, p string) uint32 {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		t.Fatal(err)
	}
	return st.Mode
}

func TestDirStoreMakesEntries(t *testing.T) {
	f := newDirFixture(t)
	hostUID, hostGID := hostOwner(t, f.Upper)
	other := hostUID + 7

	// a directory: its owner and the bits the host does not carry are the record's, and the host's own mode keeps the owner's access
	must(t, f.S.Mkdir("/d", 0o2750, other, other))
	r := f.resolve(t, "/d")
	if r.UID != other || r.GID != other || r.Mode != unix.S_IFDIR|0o2750 {
		t.Errorf("/d is %d:%d %o, want %d:%d %o", r.UID, r.GID, r.Mode, other, other, unix.S_IFDIR|0o2750)
	}
	if got := hostMode(t, filepath.Join(f.Upper, "d")) & 0o7777; got != 0o750 {
		t.Errorf("the host's /d has mode %o, want 750 (no setgid bit of the host's)", got)
	}
	// and a mode that leaves the owner no access is kept by the record, with the host's file left usable
	must(t, f.S.Mkdir("/shut", 0o070, other, other))
	if got := hostMode(t, filepath.Join(f.Upper, "shut")) & 0o700; got != 0o700 {
		t.Errorf("the host's /shut has mode %o, want the owner's access: the supervisor's user has to be able to use it", got)
	}
	if rec := f.Res.Get("/shut"); rec == nil || rec.Mode == nil || *rec.Mode != 0o070 {
		t.Errorf("record of /shut = %+v, want mode 0070", rec)
	}

	// what the host says already is not recorded
	must(t, f.S.Mkdir("/same", 0o755, hostUID, hostGID))
	if rec := f.Res.Get("/same"); rec != nil {
		t.Errorf("record of /same = %+v, want none: the host's file says it all", rec)
	}

	// links, and the kinds of file
	must(t, f.S.Symlink("target", "/sym", other, other))
	if r := f.resolve(t, "/sym"); !r.IsSymlink || r.SymlinkTarget != "target" || r.UID != other {
		t.Errorf("/sym = %+v", r)
	}
	if rec := f.Res.Get("/sym"); rec == nil || rec.Mode != nil {
		t.Errorf("record of /sym = %+v, want an owner and no mode (a link has none)", rec)
	}
	for name, kind := range map[string]uint32{"/reg": unix.S_IFREG, "/fifo": unix.S_IFIFO, "/sock": unix.S_IFSOCK} {
		must(t, f.S.Mknod(name, kind|0o640, 0, other, other))
		if got := f.resolve(t, name).Mode; got != kind|0o640 {
			t.Errorf("%s has mode %o, want %o", name, got, kind|0o640)
		}
		if got := hostMode(t, filepath.Join(f.Upper, name)) & unix.S_IFMT; got != kind {
			t.Errorf("the host's %s is of type %o, want %o", name, got, kind)
		}
	}
	must(t, f.S.Mknod("/untyped", 0o600, 0, other, other)) // no type bits is a regular file
	if got := f.resolve(t, "/untyped").Mode; got != unix.S_IFREG|0o600 {
		t.Errorf("a node of no type has mode %o, want a regular file", got)
	}
	// a device is a regular file of the host's, which the record says is one
	must(t, f.S.Mknod("/tty", unix.S_IFCHR|0o620, unix.Mkdev(4, 1), 0, 0))
	must(t, f.S.Mknod("/disk", unix.S_IFBLK|0o660, unix.Mkdev(8, 2), 0, 0))
	for name, want := range map[string]struct {
		mode         uint32
		major, minor uint32
	}{"/tty": {unix.S_IFCHR | 0o620, 4, 1}, "/disk": {unix.S_IFBLK | 0o660, 8, 2}} {
		r := f.resolve(t, name)
		if r.Mode != want.mode || r.RdevMajor() != want.major || r.RdevMinor() != want.minor {
			t.Errorf("%s = mode %o device %d:%d, want %o %d:%d", name, r.Mode, r.RdevMajor(), r.RdevMinor(), want.mode, want.major, want.minor)
		}
		if got := hostMode(t, filepath.Join(f.Upper, name)) & unix.S_IFMT; got != unix.S_IFREG {
			t.Errorf("the host's %s is of type %o, want a regular file", name, got)
		}
	}

	// the shape of the tree
	wantErrno(t, "Mkdir of a name that is taken", f.S.Mkdir("/d", 0o755, 0, 0), syscall.EEXIST)
	wantErrno(t, "Mkdir below nothing", f.S.Mkdir("/nowhere/x", 0o755, 0, 0), syscall.ENOENT)
	wantErrno(t, "Mknod of a directory", f.S.Mknod("/x", unix.S_IFDIR|0o755, 0, 0, 0), syscall.EINVAL)
	if _, err := os.Lstat(filepath.Join(f.Upper, "x")); err == nil {
		t.Error("a node of a type that cannot be made was made")
	}
}

func TestDirStoreMakingReplacesWhatWasRecorded(t *testing.T) {
	f := newDirFixture(t)
	// the host has /file1; hiding it, and making the name again, leaves no whiteout over the new file, and no memory of the deleted one's below
	must(t, f.S.Whiteout("/file1", 0, 0))
	f.gone(t, "/file1")
	must(t, f.S.Mknod("/file1", unix.S_IFREG|0o600, 0, 0, 0))
	if r := f.resolve(t, "/file1"); r.Layer != 0 || r.Mode != unix.S_IFREG|0o600 || r.Info.Size() != 0 {
		t.Errorf("/file1 = layer %d mode %o size %d, want the new file of the upper layer", r.Layer, r.Mode, r.Info.Size())
	}
	// the new file is virtual root's, which is a record unless the supervisor is root too: then the host's file is already what it should be
	if rec := f.Res.Get("/file1"); rec == nil && os.Geteuid() != 0 || rec != nil && rec.Whiteout {
		t.Errorf("record of /file1 = %+v, want the new file's, with no whiteout", rec)
	}

	// a directory that is hidden had records under it (the names in it that were), which hiding it makes no use of
	must(t, f.Res.Set("/dir/inner", &inode.ResidualRecord{Whiteout: true}))
	must(t, f.S.Whiteout("/dir", 0, 0))
	if got := f.Res.Entries(); got["/dir/inner"] != nil || got["/dir"] == nil || !got["/dir"].Whiteout {
		t.Errorf("records after hiding /dir = %+v, want /dir hidden and nothing under it", got)
	}
}

func TestDirStoreRemoves(t *testing.T) {
	f := newDirFixture(t)
	must(t, f.S.Mknod("/f", unix.S_IFREG|0o644, 0, 5, 5))
	must(t, f.S.Mkdir("/d", 0o755, 5, 5))
	must(t, f.S.Mkdir("/d/e", 0o755, 5, 5))
	wantErrno(t, "Rmdir of a directory with something in it", f.S.Rmdir("/d"), syscall.ENOTEMPTY)
	must(t, f.S.Rmdir("/d/e"))
	if f.Res.Get("/d/e") != nil {
		t.Error("the record of a directory that was removed is kept")
	}
	must(t, f.S.Rmdir("/d"))
	must(t, f.S.Unlink("/f"))
	if got := f.Res.Entries(); len(got) != 0 {
		t.Errorf("records after removing everything = %+v, want none", got)
	}
	wantErrno(t, "Unlink of nothing", f.S.Unlink("/f"), syscall.ENOENT)
	wantErrno(t, "Rmdir of nothing", f.S.Rmdir("/d"), syscall.ENOENT)

	// a name only a layer below has is hidden by a record, and what the layer had of it is removed
	must(t, f.S.Whiteout("/file1", 0, 0))
	if rec := f.Res.Get("/file1"); rec == nil || !rec.Whiteout {
		t.Errorf("record of /file1 = %+v, want a whiteout", rec)
	}
	must(t, f.S.Mknod("/mine", unix.S_IFREG|0o644, 0, 5, 5))
	must(t, f.S.Whiteout("/mine", 0, 0))
	if _, err := os.Lstat(filepath.Join(f.Upper, "mine")); err == nil {
		t.Error("hiding a name left the layer's own file of it")
	}

	// the mark that hides what a layer below has of a directory
	must(t, f.S.Mkdir("/dir", 0o755, 0, 0))
	must(t, f.S.SetOpaque("/dir", true))
	if rec := f.Res.Get("/dir"); rec == nil || !rec.Opaque {
		t.Errorf("record of /dir = %+v, want it opaque", rec)
	}
	must(t, f.S.SetOpaque("/dir", false))
	if rec := f.Res.Get("/dir"); rec != nil && rec.Opaque {
		t.Errorf("record of /dir = %+v, want it no longer opaque", rec)
	}
	must(t, f.S.SetOpaque("/nothing-recorded", false)) // nothing to unmark, and nothing is written

	// Kind: what the layer has of the name, not what is below it, and not what it hides
	if mode, err := f.S.Kind("/dir"); err != nil || mode&unix.S_IFMT != unix.S_IFDIR {
		t.Errorf("Kind(/dir) = %o, %v, want a directory", mode, err)
	}
	if _, err := f.S.Kind("/file1"); err != syscall.ENOENT {
		t.Errorf("Kind of a name the layer hides = %v, want ENOENT", err)
	}
	if _, err := f.S.Kind("/shadow"); err == nil {
		t.Error("Kind of a name only the host has says there is an entry")
	}
}

func TestDirStoreRenames(t *testing.T) {
	f := newDirFixture(t)
	must(t, f.S.Mkdir("/a", 0o755, 5, 5))
	must(t, f.S.Mkdir("/a/b", 0o700, 6, 6))
	must(t, f.S.Mknod("/a/b/f", unix.S_IFREG|0o644, 0, 7, 7))
	must(t, f.S.Mknod("/target", unix.S_IFREG|0o644, 0, 8, 8))

	must(t, f.S.Rename("/a", "/a", 0)) // onto itself: nothing is lost
	if rec := f.Res.Get("/a/b/f"); rec == nil || rec.UID == nil || *rec.UID != 7 && hostUID(t, f.Upper) != 7 {
		t.Errorf("record of /a/b/f after a move onto itself = %+v", rec)
	}
	wantErrno(t, "an exchange that may not replace", f.S.Rename("/a", "/target", unix.RENAME_EXCHANGE|unix.RENAME_NOREPLACE), syscall.EINVAL)
	wantErrno(t, "a flag there is none of", f.S.Rename("/a", "/target", 1<<20), syscall.EINVAL)
	wantErrno(t, "an exchange with nothing", f.S.Rename("/a", "/nothing", unix.RENAME_EXCHANGE), syscall.ENOENT)
	wantErrno(t, "a move that may not replace, to a name that is taken", f.S.Rename("/a", "/target", unix.RENAME_NOREPLACE), syscall.EEXIST)
	wantErrno(t, "a move of nothing", f.S.Rename("/nothing", "/x", 0), syscall.ENOENT)

	// the records of a directory go with it, and replace those of what it replaces
	must(t, f.S.Mkdir("/dest", 0o755, 9, 9))
	must(t, f.S.Mknod("/dest/old", unix.S_IFREG|0o644, 0, 9, 9))
	must(t, f.S.Unlink("/dest/old"))
	must(t, f.S.Rmdir("/dest"))
	must(t, f.S.Rename("/a", "/dest", unix.RENAME_NOREPLACE))
	for name, uid := range map[string]uint32{"/dest": 5, "/dest/b": 6, "/dest/b/f": 7} {
		r := f.resolve(t, name)
		if r.UID != uid {
			t.Errorf("%s is owned by %d after the move, want %d", name, r.UID, uid)
		}
	}
	for _, name := range []string{"/a", "/a/b", "/a/b/f"} {
		if f.Res.Get(name) != nil {
			t.Errorf("the record of %s is kept after the move", name)
		}
	}
	// replacing a file takes its record with it
	must(t, f.S.Mknod("/src", unix.S_IFREG|0o600, 0, 11, 11))
	must(t, f.S.Rename("/src", "/target", 0))
	if r := f.resolve(t, "/target"); r.UID != 11 || r.Mode != unix.S_IFREG|0o600 {
		t.Errorf("/target after being replaced = %d %o, want what was moved onto it", r.UID, r.Mode)
	}
}

// A directory moved over an empty one, and a file over a directory or a directory over a file, are what the kernel says (os.Root.Rename says EEXIST for any directory that is there).
func TestDirStoreRenamesAsTheKernelDoes(t *testing.T) {
	f := newDirFixture(t)
	must(t, f.S.Mkdir("/src", 0o755, 5, 5))
	must(t, f.S.Mkdir("/empty", 0o755, 6, 6))
	must(t, f.S.Mkdir("/full", 0o755, 7, 7))
	must(t, f.S.Mknod("/full/x", unix.S_IFREG|0o644, 0, 7, 7))
	must(t, f.S.Mknod("/file", unix.S_IFREG|0o644, 0, 8, 8))
	wantErrno(t, "a directory over one that has something in it", f.S.Rename("/src", "/full", 0), syscall.ENOTEMPTY)
	wantErrno(t, "a file over a directory", f.S.Rename("/file", "/empty", 0), syscall.EISDIR)
	wantErrno(t, "a directory over a file", f.S.Rename("/src", "/file", 0), syscall.ENOTDIR)
	wantErrno(t, "a directory into itself", f.S.Rename("/full", "/full/in", 0), syscall.EINVAL)
	must(t, f.S.Rename("/src", "/empty", 0))
	if r := f.resolve(t, "/empty"); r.UID != 5 {
		t.Errorf("/empty is owned by %d after a directory was moved onto it, want 5: the moved directory's record", r.UID)
	}
	if f.Res.Get("/src") != nil {
		t.Error("the record of /src is kept after it was moved")
	}
}

// Two names exchanged have each other's records, and what is under them if they are directories, and the names of one file that pointed to a name point to where the file is now.
func TestDirStoreExchanges(t *testing.T) {
	f := newDirFixture(t)
	must(t, f.S.Mkdir("/d", 0o755, 5, 5))
	must(t, f.S.Mknod("/d/f", unix.S_IFREG|0o644, 0, 7, 7))
	must(t, f.S.Mknod("/g", unix.S_IFREG|0o600, 0, 8, 8))
	must(t, f.S.Link("/g", "/g2"))
	must(t, f.S.Rename("/d", "/g", unix.RENAME_EXCHANGE))
	for name, want := range map[string]struct {
		uid  uint32
		kind uint32
	}{"/g": {5, unix.S_IFDIR}, "/g/f": {7, unix.S_IFREG}, "/d": {8, unix.S_IFREG}, "/g2": {8, unix.S_IFREG}} {
		if r := f.resolve(t, name); r.UID != want.uid || r.Mode&unix.S_IFMT != want.kind {
			t.Errorf("%s after the exchange: owner %d, type %o, want %d, %o", name, r.UID, r.Mode&unix.S_IFMT, want.uid, want.kind)
		}
	}
	if rec := f.Res.Get("/g2"); rec == nil || rec.Link != "/d" {
		t.Errorf("the name that was a link to /g is %+v, want a link to /d, where the file is", rec)
	}
}

// A name that is another name of a file under a directory that is exchanged points to the file where it is now.
func TestDirStoreExchangeMovesTheLinksUnderAName(t *testing.T) {
	f := newDirFixture(t)
	must(t, f.S.Mkdir("/d", 0o755, 5, 5))
	must(t, f.S.Mknod("/d/f", unix.S_IFREG|0o644, 0, 7, 7))
	must(t, f.S.Link("/d/f", "/d/f2"))
	must(t, f.S.Mkdir("/g", 0o755, 5, 5))
	must(t, f.S.Rename("/d", "/g", unix.RENAME_EXCHANGE))
	if rec := f.Res.Get("/g/f2"); rec == nil || rec.Link != "/g/f" {
		t.Errorf("the other name of /d/f, now /g/f2, is %+v, want a link to /g/f, where the file is", rec)
	}
}

// A file whose other name the host made (no record points to it) has no record to give when its name goes: it is removed as any file is, and the other name is the host's file.
func TestDirStoreRemovesAFileThatTheHostLinked(t *testing.T) {
	f := newDirFixture(t)
	hostUID, hostGID := hostOwner(t, f.Upper)
	must(t, f.S.Mknod("/x", unix.S_IFREG|0o644, 0, hostUID, hostGID))
	must(t, os.Link(filepath.Join(f.Upper, "x"), filepath.Join(f.Upper, "y")))
	must(t, f.S.Unlink("/x"))
	f.gone(t, "/x")
	if r := f.resolve(t, "/y"); nlink(t, r) != 1 {
		t.Errorf("/y has %d names after /x was removed, want 1", nlink(t, r))
	}
}

// hostUID is the owner of what is made in dir.
func hostUID(t *testing.T, dir string) uint32 {
	t.Helper()
	uid, _ := hostOwner(t, dir)
	return uid
}

func TestDirStoreChangesAttributes(t *testing.T) {
	f := newDirFixture(t)
	hostUID, hostGID := hostOwner(t, f.Upper)
	other := hostUID + 3

	// a file of the layer: the host's file is changed as far as it can be, and the record has the rest
	must(t, f.S.Mknod("/f", unix.S_IFREG|0o644, 0, hostUID, hostGID))
	must(t, f.S.Chmod("/f", 0o4755))
	r := f.resolve(t, "/f")
	if r.Mode != unix.S_IFREG|0o4755 || hostMode(t, filepath.Join(f.Upper, "f"))&0o7777 != 0o755 {
		t.Errorf("/f after chmod 4755 = %o, host's %o, want the guest's setuid and the host's 755", r.Mode, hostMode(t, filepath.Join(f.Upper, "f"))&0o7777)
	}
	must(t, f.S.Chmod("/f", 0o000))
	if got := hostMode(t, filepath.Join(f.Upper, "f")) & 0o7777; got != 0o600 {
		t.Errorf("the host's /f after chmod 0 has mode %o, want 600", got)
	}
	must(t, f.S.Chown("/f", other, ^uint32(0)))
	if r := f.resolve(t, "/f"); r.UID != other || r.GID != hostGID || r.Mode != unix.S_IFREG {
		t.Errorf("/f after chown = %d:%d %o", r.UID, r.GID, r.Mode)
	}
	must(t, f.S.Chown("/f", ^uint32(0), other))
	if r := f.resolve(t, "/f"); r.UID != other || r.GID != other {
		t.Errorf("/f after chgrp = %d:%d", r.UID, r.GID)
	}
	must(t, f.S.Chown("/f", hostUID, hostGID)) // back to what the host says
	must(t, f.S.Chmod("/f", 0o644))
	if rec := f.Res.Get("/f"); rec != nil {
		t.Errorf("record of /f after everything was put back = %+v, want none", rec)
	}

	// an entry that only a layer below has: the record says it all, and the host's file stays where it is
	must(t, f.S.Chmod("/dir", 0o1700))
	must(t, f.S.Chown("/dir", other, other))
	if r := f.resolve(t, "/dir"); r.Layer != 1 || r.Mode != unix.S_IFDIR|0o1700 || r.UID != other {
		t.Errorf("/dir = layer %d %o uid %d, want the host's directory seen as 1700 and owned by %d", r.Layer, r.Mode, r.UID, other)
	}
	if _, err := os.Lstat(filepath.Join(f.Upper, "dir")); err == nil {
		t.Error("changing the owner and mode of a directory of the host made one in the upper layer")
	}
	must(t, f.S.Chown("/link2", other, other)) // a link has an owner and no mode
	if rec := f.Res.Get("/link2"); rec == nil || rec.Mode != nil || rec.UID == nil || *rec.UID != other {
		t.Errorf("record of /link2 = %+v, want an owner and no mode", rec)
	}
	wantErrno(t, "Chmod of nothing", f.S.Chmod("/nothing", 0o644), syscall.ENOENT)
	wantErrno(t, "Chown of nothing", f.S.Chown("/nothing", 0, 0), syscall.ENOENT)

	// times and size are the host's file's
	atime, mtime := time.Unix(1000000000, 0), time.Unix(1100000000, 5)
	must(t, f.S.Mknod("/t", unix.S_IFREG|0o644, 0, hostUID, hostGID))
	must(t, f.S.Utimens("/t", &atime, &mtime))
	if r := f.resolve(t, "/t"); !r.Info.ModTime().Equal(mtime) {
		t.Errorf("mtime of /t = %v, want %v", r.Info.ModTime(), mtime)
	}
	must(t, f.S.Utimens("/t", nil, &atime)) // the other is left alone
	if r := f.resolve(t, "/t"); !r.Info.ModTime().Equal(atime) {
		t.Errorf("mtime of /t = %v, want %v", r.Info.ModTime(), atime)
	}
	must(t, f.S.Truncate("/t", 7))
	if r := f.resolve(t, "/t"); r.Info.Size() != 7 {
		t.Errorf("size of /t = %d, want 7", r.Info.Size())
	}
	must(t, f.S.Symlink("t", "/tl", hostUID, hostGID))
	must(t, f.S.Utimens("/tl", &atime, &mtime)) // the link's own
	must(t, f.S.Mkdir("/up", 0o755, hostUID, hostGID))
	wantErrno(t, "Truncate of a directory", f.S.Truncate("/up", 1), syscall.EISDIR)
	wantErrno(t, "Utimens of nothing", f.S.Utimens("/nothing", &atime, &mtime), syscall.ENOENT)
}

func TestDirStoreAttributesAreTheRecords(t *testing.T) {
	f := newDirFixture(t)
	must(t, f.S.Mknod("/f", unix.S_IFREG|0o644, 0, 0, 0))

	must(t, f.S.Setxattr("/f", "user.a", []byte("1"), unix.XATTR_CREATE))
	wantErrno(t, "Setxattr create of one there", f.S.Setxattr("/f", "user.a", []byte("2"), unix.XATTR_CREATE), syscall.EEXIST)
	wantErrno(t, "Setxattr replace of one that is not", f.S.Setxattr("/f", "user.b", []byte("2"), unix.XATTR_REPLACE), syscall.ENODATA)
	must(t, f.S.Setxattr("/f", "user.a", []byte("22"), unix.XATTR_REPLACE))
	must(t, f.S.Setxattr("/f", "user.empty", nil, 0))
	if v, ok := f.Res.XattrGet("/f", "user.a"); !ok || string(v) != "22" {
		t.Errorf("attribute user.a = %q, %t, want 22", v, ok)
	}
	if v, ok := f.Res.XattrGet("/f", "user.empty"); !ok || v == nil || len(v) != 0 {
		t.Errorf("attribute user.empty = %#v, %t, want an empty value that is not a deletion", v, ok)
	}
	must(t, f.S.Removexattr("/f", "user.a"))
	must(t, f.S.Removexattr("/f", "user.empty"))
	wantErrno(t, "Removexattr of one that is gone", f.S.Removexattr("/f", "user.a"), syscall.ENODATA)
	if rec := f.Res.Get("/f"); rec != nil && len(rec.Xattrs) != 0 {
		t.Errorf("record of /f after removing its attributes = %+v", rec)
	}
	wantErrno(t, "Setxattr of nothing", f.S.Setxattr("/nothing", "user.a", nil, 0), syscall.ENOENT)
	wantErrno(t, "Removexattr of nothing", f.S.Removexattr("/nothing", "user.a"), syscall.ENOENT)

	// what the host's file has is not deleted from it: it is hidden, and shows again with the record gone
	if err := unix.Setxattr(filepath.Join(f.Lower, "file1"), "user.real", []byte("r"), 0); err != nil {
		t.Skipf("the temporary directory has no user attributes: %v", err)
	}
	must(t, f.S.Removexattr("/file1", "user.real"))
	if v, ok := f.Res.XattrGet("/file1", "user.real"); !ok || v != nil {
		t.Errorf("user.real of /file1 = %#v, %t, want a hidden name", v, ok)
	}
	wantErrno(t, "Removexattr of one that is hidden", f.S.Removexattr("/file1", "user.real"), syscall.ENODATA)
	wantErrno(t, "Setxattr replace of one that is hidden", f.S.Setxattr("/file1", "user.real", []byte("x"), unix.XATTR_REPLACE), syscall.ENODATA)
	must(t, f.S.Setxattr("/file1", "user.real", []byte("again"), unix.XATTR_CREATE)) // hidden is not there
	if got, _ := f.Res.XattrGet("/file1", "user.real"); string(got) != "again" {
		t.Errorf("user.real = %q, want again", got)
	}
	if _, err := os.Lstat(filepath.Join(f.Upper, "file1")); err == nil {
		t.Error("changing the attributes of a file of the host copied it up")
	}
	// a name that has it in the host's file and not in a record is there
	must(t, f.S.Mknod("/f2", unix.S_IFREG|0o644, 0, 0, 0))
	wantErrno(t, "Setxattr create of one the host's file has", f.S.Setxattr("/shadow", "user.real", []byte("x"), unix.XATTR_REPLACE), syscall.ENODATA)
}

func TestDirStoreCopiesFilesUp(t *testing.T) {
	f := newDirFixture(t)
	hostUID, _ := hostOwner(t, f.Upper)
	other := hostUID + 5
	rec := &inode.ResidualRecord{}
	_ = rec

	// the owner and mode the guest sees are recorded, and the data is the host's, with its time
	must(t, f.S.Chown("/file1", other, other))
	must(t, f.S.Chmod("/file1", 0o640))
	r := f.resolve(t, "/file1")
	must(t, f.S.CopyFile("/file1", r))
	if err := f.S.CopyFile("/file1", r); err != nil { // another copy of one that is there is what an overlay would do too
		t.Errorf("CopyFile over a copy = %v", err)
	}
	copied := f.resolve(t, "/file1")
	if copied.Layer != 0 || copied.UID != other || copied.Mode != unix.S_IFREG|0o640 || copied.Info.Size() != 5 {
		t.Errorf("the copy of /file1 = layer %d, %d, %o, size %d, want the upper layer's file with what the guest saw of it", copied.Layer, copied.UID, copied.Mode, copied.Info.Size())
	}
	if b, err := os.ReadFile(filepath.Join(f.Upper, "file1")); err != nil || string(b) != "hello" {
		t.Errorf("the copy holds %q, %v", b, err)
	}

	// a file the host does not let its user write is copied so that the guest's kernel can
	if err := os.Chmod(filepath.Join(f.Lower, "hidden"), 0o444); err != nil {
		t.Fatal(err)
	}
	must(t, f.S.CopyFile("/hidden", f.resolve(t, "/hidden")))
	if got := hostMode(t, filepath.Join(f.Upper, "hidden")) & 0o7777; got != 0o644 {
		t.Errorf("the copy of a read-only file has mode %o, want 644", got)
	}
	if r := f.resolve(t, "/hidden"); r.Mode != unix.S_IFREG|0o444 {
		t.Errorf("the copy of a read-only file is seen as %o, want 444", r.Mode)
	}
	// what cannot be read is not copied, unless it is empty and there is nothing to read
	secret := filepath.Join(f.Lower, "secret")
	must(t, os.WriteFile(secret, []byte("s"), 0o000))
	if os.Geteuid() != 0 {
		wantErrno(t, "CopyFile of a file that cannot be read", f.S.CopyFile("/secret", f.resolve(t, "/secret")), syscall.EACCES)
		if _, err := os.Lstat(filepath.Join(f.Upper, "secret")); err == nil {
			t.Error("a file that could not be copied was left")
		}
		empty := filepath.Join(f.Lower, "empty")
		must(t, os.WriteFile(empty, nil, 0o000))
		must(t, f.S.CopyFile("/empty", f.resolve(t, "/empty")))
		if r := f.resolve(t, "/empty"); r.Layer != 0 || r.Info.Size() != 0 || r.Mode != unix.S_IFREG {
			t.Errorf("the copy of an empty file that cannot be read = layer %d size %d %o", r.Layer, r.Info.Size(), r.Mode)
		}
	}
	wantErrno(t, "CopyFile below nothing", f.S.CopyFile("/nowhere/f", f.resolve(t, "/shadow")), syscall.ENOENT)

	// the attributes of the copied one go with it
	must(t, f.Res.Set("/shadow", &inode.ResidualRecord{Xattrs: map[string][]byte{"user.k": []byte("v"), "user.gone": nil}}))
	shadow := f.resolve(t, "/shadow")
	must(t, f.S.CopyFile("/shadow", shadow))
	must(t, f.S.Adopt("/shadow", shadow.Record))
	if v, ok := f.Res.XattrGet("/shadow", "user.k"); !ok || string(v) != "v" {
		t.Errorf("attribute user.k of the copy = %q, %t, want v", v, ok)
	}
	must(t, f.S.Adopt("/shadow", nil))                             // nothing to carry
	must(t, f.S.Adopt("/shadow", &inode.ResidualRecord{UID: nil})) // nothing but an owner, which was seen to
}

func TestDirStoreWithNoResidual(t *testing.T) {
	lower, upperDir := t.TempDir(), t.TempDir()
	layerTree(t, lower)
	v := buildTestVFS(t, lower, upperDir, nil, nil) // a layer that says residual=off
	if v.Upper != nil {
		t.Fatal("the fixture has a Residual")
	}
	s := v.V.storeOf(v.V.MountForPath("/"), 0).(*dirStore)
	hostUID, hostGID := hostOwner(t, upperDir)

	// what the host's file says is all there is: made with an owner it cannot hold, it is the host's
	must(t, s.Mkdir("/d", 0o755, hostUID+1, hostGID+1))
	must(t, s.Mknod("/f", unix.S_IFREG|0o644, 0, hostUID+1, hostGID))
	wantErrno(t, "Mknod of a device", s.Mknod("/dev", unix.S_IFCHR|0o644, unix.Mkdev(1, 3), 0, 0), syscall.EPERM)
	if _, err := os.Lstat(filepath.Join(upperDir, "dev")); err == nil {
		t.Error("a device that could not be recorded was left")
	}
	must(t, s.Rename("/f", "/g", 0))
	must(t, s.Unlink("/g"))
	must(t, s.Rmdir("/d"))
	must(t, s.SetOpaque("/d", false))
	wantErrno(t, "SetOpaque", s.SetOpaque("/d", true), syscall.EPERM)
	wantErrno(t, "Whiteout", s.Whiteout("/file1", 0, 0), syscall.EPERM)
	wantErrno(t, "Chmod", s.Chmod("/file1", 0o600), syscall.EPERM)
	wantErrno(t, "Chown", s.Chown("/file1", 0, 0), syscall.EPERM)
	wantErrno(t, "Setxattr", s.Setxattr("/file1", "user.a", nil, 0), syscall.EPERM)
	wantErrno(t, "Removexattr", s.Removexattr("/file1", "user.a"), syscall.EPERM)
	must(t, s.Mknod("/h", unix.S_IFREG|0o644, 0, hostUID, hostGID))
	atime := time.Unix(5, 0)
	must(t, s.Utimens("/h", &atime, &atime))
	must(t, s.Truncate("/h", 1))
}

func TestDirStoreResidualThatCannotBeWritten(t *testing.T) {
	f := newDirFixture(t)
	hostUID, hostGID := hostOwner(t, f.Upper)
	if os.Geteuid() == 0 {
		t.Skip("root writes where it is told not to")
	}
	// the layer's Residual cannot be replaced: nothing that needs a record is left half done
	must(t, os.Chmod(f.Upper, 0o500))
	defer os.Chmod(f.Upper, 0o700) //nolint:errcheck // the directory is removed after
	if err := f.S.Mkdir("/d", 0o755, hostUID+1, hostGID); err == nil {
		t.Error("Mkdir succeeded where its record cannot be written")
	}
	if _, err := os.Lstat(filepath.Join(f.Upper, "d")); err == nil {
		t.Error("a directory whose record could not be written was left")
	}
	// the directory itself is unwritable too, so it takes the failing call of its own first
	must(t, os.Chmod(f.Upper, 0o700))
	must(t, f.S.Mknod("/f", unix.S_IFREG|0o644, 0, hostUID, hostGID))
	f.Res.Path = filepath.Join(f.Upper, "no-such-directory", inode.ResidualFileName)
	if err := f.S.Mknod("/g", unix.S_IFREG|0o644, 0, hostUID+1, hostGID); err == nil {
		t.Error("Mknod succeeded where its record cannot be written")
	}
	if _, err := os.Lstat(filepath.Join(f.Upper, "g")); err == nil {
		t.Error("a file whose record could not be written was left")
	}
	// a change of the file's mode that cannot be recorded puts the mode back
	if err := f.S.Chmod("/f", 0o4700); err == nil {
		t.Error("Chmod succeeded where its record cannot be written")
	}
	if got := hostMode(t, filepath.Join(f.Upper, "f")) & 0o7777; got != 0o644 {
		t.Errorf("the host's /f has mode %o after a chmod that failed, want 644 as it was", got)
	}
}

var _ = upper.New

func TestDirStoreEdges(t *testing.T) {
	f := newDirFixture(t)
	hostUID, hostGID := hostOwner(t, f.Upper)

	// a directory with something in it is not hidden over what it holds
	must(t, f.S.Mkdir("/d", 0o755, hostUID, hostGID))
	must(t, f.S.Mknod("/d/f", unix.S_IFREG|0o644, 0, hostUID, hostGID))
	wantErrno(t, "Whiteout of a directory that has something in it", f.S.Whiteout("/d", 0, 0), syscall.ENOTEMPTY)

	// a link that leads nowhere has no mode of the host's to change, and the change that fails is not recorded
	must(t, f.S.Symlink("nowhere", "/dangling", hostUID, hostGID))
	wantErrno(t, "Chmod of a link that leads nowhere", f.S.Chmod("/dangling", 0o600), syscall.ENOENT)
	if rec := f.Res.Get("/dangling"); rec != nil {
		t.Errorf("record of /dangling = %+v after a change that failed", rec)
	}

	// a record that has only attributes is gone with them
	must(t, f.S.Mknod("/g", unix.S_IFREG|0o644, 0, hostUID, hostGID))
	must(t, f.S.Setxattr("/g", "user.a", []byte("1"), 0))
	if f.Res.Get("/g") == nil {
		t.Fatal("no record of an attribute")
	}
	must(t, f.S.Removexattr("/g", "user.a"))
	if rec := f.Res.Get("/g"); rec != nil {
		t.Errorf("record of /g = %+v, want none: it has nothing to say", rec)
	}

	// the attributes of what was copied cannot be carried where there is no Residual to carry them in
	lower, upperDir := t.TempDir(), t.TempDir()
	layerTree(t, lower)
	bare := buildTestVFS(t, lower, upperDir, nil, nil)
	s := bare.V.storeOf(bare.V.MountForPath("/"), 0).(*dirStore)
	wantErrno(t, "Adopt with no Residual", s.Adopt("/file1", &inode.ResidualRecord{Xattrs: map[string][]byte{"user.a": nil}}), syscall.EPERM)
}

func TestDirStoreCopyThatCannotBeRecordedIsNotLeft(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes where it is told not to")
	}
	f := newDirFixture(t)
	r := f.resolve(t, "/file1")
	f.Res.Path = filepath.Join(f.Upper, "no-such-directory", inode.ResidualFileName)
	if err := f.S.CopyFile("/file1", r); err == nil {
		t.Error("CopyFile succeeded where its record cannot be written")
	}
	if _, err := os.Lstat(filepath.Join(f.Upper, "file1")); err == nil {
		t.Error("a copy whose record could not be written was left")
	}
}

func TestEntriesOfALayerThatCannotBeWrittenAreNotMade(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes where it is told not to")
	}
	f := newDirFixture(t)
	must(t, os.Chmod(f.Upper, 0o500)) // the directories of the layer cannot be made in
	defer os.Chmod(f.Upper, 0o700)    //nolint:errcheck // the directory is removed after
	if _, err := f.V.CreateTarget("/dir/new", ResolveOpts{}); err == nil {
		t.Error("CreateTarget made a directory in a layer that cannot be written")
	}
	e, err := f.V.FindEntry("/dir/inner", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.V.CopyUpEntry(e, false); err == nil || e.InTree {
		t.Errorf("CopyUpEntry into a layer that cannot be written = %v, InTree %t", err, e.InTree)
	}
}

func TestAFileThatIsNotTheSupervisorsKeepsItsHostMode(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("everything is root's own to change")
	}
	b, err := upper.New("/etc") // /etc/passwd is root's: the supervisor's user may not change it, and a guest that is virtual root may
	must(t, err)
	v := New()
	v.AddMount(&Mount{FSType: FSTypeBind, Target: "/", Layers: []Layer{{Backend: b, Residual: inode.New("", true), Writable: true}}})
	s := v.storeOf(v.MountForPath("/"), 0)
	before := hostMode(t, "/etc/passwd")
	must(t, s.Chmod("/passwd", 0o600))
	must(t, s.Chown("/passwd", 77, 78))
	r, err := v.Resolve("/passwd", ResolveOpts{})
	if err != nil || r.Mode&0o7777 != 0o600 || r.UID != 77 || r.GID != 78 {
		t.Errorf("/passwd = %+v, %v, want it seen as 600 and owned by 77:78", r, err)
	}
	if got := hostMode(t, "/etc/passwd"); got != before {
		t.Errorf("the host's /etc/passwd has mode %o, was %o", got, before)
	}
}

func TestACopyOfAFileThatAnotherTaskMadeFirstIsNotReplaced(t *testing.T) {
	f := newDirFixture(t)
	r := f.resolve(t, "/file1")
	must(t, f.S.CopyFile("/file1", r))
	must(t, os.WriteFile(filepath.Join(f.Upper, "file1"), []byte("written since"), 0o644)) // by the task that has it open
	must(t, f.S.CopyFile("/file1", r))                                                     // the other task, which found the file below when it looked
	if b, err := os.ReadFile(filepath.Join(f.Upper, "file1")); err != nil || string(b) != "written since" {
		t.Errorf("the copy holds %q, %v after another copy-up, want what was written to it", b, err)
	}
}

// raceStore is a Store whose layer is made a directory by another task between looking and making it.
type raceStore struct {
	Store
	looked bool
}

func (s *raceStore) Kind(rel string) (uint32, error) {
	if !s.looked {
		s.looked = true
		return 0, syscall.ENOENT
	}
	return s.Store.Kind(rel)
}

func TestADirectoryThatAnotherTaskMadeFirstIsTheirs(t *testing.T) {
	f := newDirFixture(t)
	must(t, os.Mkdir(filepath.Join(f.Upper, "dir"), 0o755))
	if err := f.V.copyUpDirs(f.M, &raceStore{Store: f.S}, 0, "/dir"); err != nil {
		t.Errorf("copyUpDirs of a directory that was made meanwhile = %v", err)
	}
	// but a name that is taken by what is no directory is the error it is
	must(t, os.WriteFile(filepath.Join(f.Upper, "plain"), nil, 0o644))
	must(t, os.Mkdir(filepath.Join(f.Lower, "plain-dir"), 0o755))
	if err := f.V.copyUpDirs(f.M, &raceStore{Store: f.S}, 0, "/plain"); err != syscall.ENOTDIR {
		t.Errorf("copyUpDirs over a file = %v, want ENOTDIR", err)
	}
}

func TestTheTimesOfAFileThatIsNotTheSupervisorsAreRecorded(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("everything is root's own to change")
	}
	b, err := upper.New("/etc") // /etc/passwd is root's
	must(t, err)
	v := New()
	v.AddMount(&Mount{FSType: FSTypeBind, Target: "/", Layers: []Layer{{Backend: b, Residual: inode.New("", true), Writable: true}}})
	s := v.storeOf(v.MountForPath("/"), 0)
	before := mustInfo(t, "/etc/passwd").ModTime()
	atime, mtime := time.Unix(1000000000, 7), time.Unix(1100000000, 9)
	must(t, s.Utimens("/passwd", &atime, &mtime))
	r, err := v.Resolve("/passwd", ResolveOpts{})
	if err != nil {
		t.Fatal(err)
	}
	st, err := r.StatT()
	if err != nil || st.Atim.Sec != 1000000000 || st.Atim.Nsec != 7 || st.Mtim.Sec != 1100000000 || st.Mtim.Nsec != 9 {
		t.Errorf("times of /passwd = %v, %v, %v, want what was set", st.Atim, st.Mtim, err)
	}
	if got := mustInfo(t, "/etc/passwd").ModTime(); !got.Equal(before) {
		t.Errorf("the host's /etc/passwd has the time %v, was %v", got, before)
	}
	must(t, s.Utimens("/passwd", nil, &atime)) // one of them
	if r, _ := v.Resolve("/passwd", ResolveOpts{}); r.Record.Mtime == nil || !r.Record.Mtime.Equal(atime) || r.Record.Atime == nil || !r.Record.Atime.Equal(atime) {
		t.Errorf("record = %+v, want the one time set and the other kept", r.Record)
	}
	wantErrno(t, "Utimens of nothing", s.Utimens("/nothing", &atime, &mtime), syscall.ENOENT)

	// and a layer with no Residual cannot hold them
	bare := New()
	bare.AddMount(&Mount{FSType: FSTypeBind, Target: "/", Layers: []Layer{{Backend: b, Writable: true}}})
	wantErrno(t, "Utimens with no Residual", bare.storeOf(bare.MountForPath("/"), 0).Utimens("/passwd", &atime, &mtime), syscall.EPERM)
}

// nlink is the number of names the host says a resolved file has.
func nlink(t *testing.T, r *Resolved) uint64 {
	t.Helper()
	st, err := r.StatT()
	if err != nil {
		t.Fatal(err)
	}
	return uint64(st.Nlink)
}

func TestDirStoreHardLinks(t *testing.T) {
	f := newDirFixture(t)
	hostUID, hostGID := hostOwner(t, f.Upper)
	other := hostUID + 11

	// the names are one file: its link count and inode are the host's, and what is recorded of it is every name's
	must(t, f.S.Mknod("/a", unix.S_IFREG|0o640, 0, other, other))
	must(t, f.S.Link("/a", "/b"))
	a, b := f.resolve(t, "/a"), f.resolve(t, "/b")
	if nlink(t, a) != 2 || nlink(t, b) != 2 || a.Info.Sys().(*syscall.Stat_t).Ino != b.Info.Sys().(*syscall.Stat_t).Ino {
		t.Errorf("/a and /b are not one file with two names")
	}
	if b.UID != other || b.Mode != unix.S_IFREG|0o640 || b.Record == nil {
		t.Errorf("/b = %d %o record %+v, want what /a is", b.UID, b.Mode, b.Record)
	}
	if rec := f.Res.Get("/b"); rec == nil || rec.Link != "/a" || rec.UID != nil {
		t.Errorf("record of /b = %+v, want only that it is another name of /a", rec)
	}
	must(t, f.S.Chown("/b", other+1, ^uint32(0)))
	must(t, f.S.Chmod("/b", 0o4755))
	must(t, f.S.Setxattr("/b", "user.k", []byte("v"), 0))
	atime, mtime := time.Unix(1000000000, 0), time.Unix(1100000000, 0)
	must(t, f.S.Utimens("/b", &atime, &mtime))
	if a := f.resolve(t, "/a"); a.UID != other+1 || a.Mode != unix.S_IFREG|0o4755 || a.Record == nil || string(a.Record.Xattrs["user.k"]) != "v" {
		t.Errorf("/a after changes made by its other name = %d %o %+v, want them", a.UID, a.Mode, a.Record)
	}
	if rec := f.Res.Get("/b"); rec == nil || rec.Link != "/a" || rec.UID != nil || rec.Mode != nil || rec.Xattrs != nil {
		t.Errorf("record of /b after being changed = %+v, want it still only a pointer", rec)
	}
	must(t, f.S.Removexattr("/a", "user.k"))
	if b := f.resolve(t, "/b"); b.Record != nil && len(b.Record.Xattrs) != 0 {
		t.Errorf("/b still has an attribute that /a lost: %+v", b.Record)
	}

	// the first name goes: the next has what is recorded, and the others follow it
	must(t, f.S.Link("/b", "/c"))
	must(t, f.S.Link("/c", "/d"))
	must(t, f.S.Unlink("/a"))
	if b := f.resolve(t, "/b"); b.UID != other+1 || b.Mode != unix.S_IFREG|0o4755 || nlink(t, b) != 3 {
		t.Errorf("/b after /a was removed = %d %o links %d", b.UID, b.Mode, nlink(t, b))
	}
	if rec := f.Res.Get("/b"); rec == nil || rec.Link != "" || rec.UID == nil {
		t.Errorf("record of /b = %+v, want the file's record", rec)
	}
	for _, name := range []string{"/c", "/d"} {
		if rec := f.Res.Get(name); rec == nil || rec.Link != "/b" {
			t.Errorf("record of %s = %+v, want a pointer to /b", name, rec)
		}
	}
	f.gone(t, "/a")

	// a name that is only a pointer goes with its pointer
	must(t, f.S.Unlink("/d"))
	if f.Res.Get("/d") != nil || nlink(t, f.resolve(t, "/b")) != 2 {
		t.Errorf("record of /d = %+v after it was removed", f.Res.Get("/d"))
	}

	// moving the first name moves what points to it
	must(t, f.S.Rename("/b", "/b2", 0))
	if rec := f.Res.Get("/c"); rec == nil || rec.Link != "/b2" {
		t.Errorf("record of /c = %+v, want a pointer to /b2", rec)
	}
	must(t, f.S.Chown("/c", other+2, ^uint32(0)))
	if b2 := f.resolve(t, "/b2"); b2.UID != other+2 {
		t.Errorf("/b2 is owned by %d after /c was changed", b2.UID)
	}
	// a file moved onto another name of itself is left as it is: both names stay
	must(t, f.S.Rename("/b2", "/c", 0))
	must(t, f.S.Rename("/c", "/b2", 0))
	if f.resolve(t, "/b2").UID != other+2 || f.resolve(t, "/c").UID != other+2 || f.Res.Get("/c") == nil {
		t.Errorf("a move of a file onto its other name changed it")
	}
	// a name that is replaced by a move gives its record to the others
	must(t, f.S.Mknod("/z", unix.S_IFREG|0o600, 0, other+9, other+9))
	must(t, f.S.Rename("/z", "/b2", 0))
	if c := f.resolve(t, "/c"); c.UID != other+2 || nlink(t, c) != 1 {
		t.Errorf("/c after /b2 was replaced = %d, links %d, want it its own, as it was", c.UID, nlink(t, c))
	}
	if rec := f.Res.Get("/c"); rec == nil || rec.Link != "" || rec.UID == nil || *rec.UID != other+2 {
		t.Errorf("record of /c = %+v, want the record it was pointing to", rec)
	}
	if b2 := f.resolve(t, "/b2"); b2.UID != other+9 {
		t.Errorf("/b2 = %d, want the file that was moved onto it", b2.UID)
	}

	// a directory that holds the first name moves it, and the pointers to what is in it
	must(t, f.S.Mkdir("/dir", 0o755, hostUID, hostGID))
	must(t, f.S.Mknod("/dir/first", unix.S_IFREG|0o600, 0, other+5, other+5))
	must(t, f.S.Link("/dir/first", "/outside"))
	must(t, f.S.Rename("/dir", "/moved", 0))
	if rec := f.Res.Get("/outside"); rec == nil || rec.Link != "/moved/first" {
		t.Errorf("record of /outside = %+v, want a pointer to /moved/first", rec)
	}
	if o := f.resolve(t, "/outside"); o.UID != other+5 {
		t.Errorf("/outside = %d after its first name moved, want %d", o.UID, other+5)
	}

	// a name that was hidden is made a name again
	must(t, f.S.Whiteout("/file1", 0, 0))
	must(t, f.S.Link("/outside", "/file1"))
	if r := f.resolve(t, "/file1"); r.UID != other+5 || r.Layer != 0 {
		t.Errorf("/file1 = layer %d %d, want a name of /outside", r.Layer, r.UID)
	}
	// and one that is hidden has no records under it to keep, nor does the first name leave a pointer behind when it is the last
	must(t, f.S.Whiteout("/outside", 0, 0))
	must(t, f.S.Whiteout("/moved/first", 0, 0))
	if rec := f.Res.Get("/file1"); rec == nil || rec.Link != "" {
		t.Errorf("record of /file1 = %+v, want it the first name now", rec)
	}
	wantErrno(t, "Link of nothing", f.S.Link("/nothing", "/x"), syscall.ENOENT)
	wantErrno(t, "Link to a name that is taken", f.S.Link("/file1", "/file1"), syscall.EEXIST)
	wantErrno(t, "Link of a directory", f.S.Link("/moved", "/dirlink"), syscall.EPERM)
}

func TestDirStoreHardLinksWithNoResidual(t *testing.T) {
	lower, upperDir := t.TempDir(), t.TempDir()
	layerTree(t, lower)
	bare := buildTestVFS(t, lower, upperDir, nil, nil)
	s := bare.V.storeOf(bare.V.MountForPath("/"), 0).(*dirStore)
	hostUID, hostGID := hostOwner(t, upperDir)
	must(t, s.Mknod("/a", unix.S_IFREG|0o644, 0, hostUID, hostGID))
	must(t, s.Link("/a", "/b"))
	must(t, s.Unlink("/a"))
	must(t, s.Rename("/b", "/c", 0))
	if r, err := bare.V.Resolve("/c", ResolveOpts{}); err != nil || nlink(t, r) != 1 {
		t.Errorf("/c = %+v, %v", r, err)
	}
}

func TestALinkThatCannotBeRecordedIsNotLeft(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes where it is told not to")
	}
	f := newDirFixture(t)
	hostUID, hostGID := hostOwner(t, f.Upper)
	must(t, f.S.Mknod("/a", unix.S_IFREG|0o644, 0, hostUID, hostGID))
	f.Res.Path = filepath.Join(f.Upper, "no-such-directory", inode.ResidualFileName)
	if err := f.S.Link("/a", "/b"); err == nil {
		t.Error("Link succeeded where its record cannot be written")
	}
	if _, err := os.Lstat(filepath.Join(f.Upper, "b")); err == nil {
		t.Error("a name whose record could not be written was left")
	}
}

// forcedCaps is a set of the supervisor's capabilities that a test says it has.
type forcedCaps uint64

func (f forcedCaps) Has(c int) bool { return c >= 0 && c < 64 && f&(1<<uint(c)) != 0 }

func TestWhereTheSupervisorMayGiveFilesTheHostSaysWhoseTheyAre(t *testing.T) {
	f := newDirFixture(t)
	hostUID, hostGID := hostOwner(t, f.Upper)
	f.V.SetCaps(forcedCaps(1<<unix.CAP_CHOWN | 1<<unix.CAP_FOWNER))
	if os.Geteuid() == 0 {
		t.Skip("root can give anything to anyone, which has no failed case")
	}

	// a group that the supervisor's user is in, which the host lets it give a file to: nothing is recorded of it
	groups, err := os.Getgroups()
	must(t, err)
	var other uint32
	found := false
	for _, g := range groups {
		if uint32(g) != hostGID {
			other, found = uint32(g), true
			break
		}
	}
	if found {
		must(t, f.S.Mkdir("/g", 0o755, hostUID, other))
		if rec := f.Res.Get("/g"); rec != nil {
			t.Errorf("record of /g = %+v, want none: the host's file has the group", rec)
		}
		if st := hostStat(t, filepath.Join(f.Upper, "g")); st.Gid != other {
			t.Errorf("the host's /g is of group %d, want %d", st.Gid, other)
		}
		must(t, f.S.Mknod("/h", unix.S_IFREG|0o644, 0, hostUID, hostGID))
		must(t, f.S.Chown("/h", ^uint32(0), other))
		if rec := f.Res.Get("/h"); rec != nil || hostStat(t, filepath.Join(f.Upper, "h")).Gid != other {
			t.Errorf("after chgrp: record %+v, host's group %d, want none, and %d", rec, hostStat(t, filepath.Join(f.Upper, "h")).Gid, other)
		}
		must(t, f.S.CopyFile("/file1", f.resolve(t, "/file1")))
		must(t, f.S.Chown("/file1", hostUID, other))
		if st := hostStat(t, filepath.Join(f.Upper, "file1")); st.Gid != other {
			t.Errorf("the host's copy is of group %d, want %d", st.Gid, other)
		}
	}
	// and what the host refuses, a user that is another, is the record's
	must(t, f.S.Mkdir("/u", 0o755, hostUID+1, hostGID))
	if rec := f.Res.Get("/u"); rec == nil || rec.UID == nil || *rec.UID != hostUID+1 {
		t.Errorf("record of /u = %+v, want the owner the host would not take", rec)
	}
	must(t, f.S.Chown("/u", hostUID+2, ^uint32(0)))
	if r := f.resolve(t, "/u"); r.UID != hostUID+2 {
		t.Errorf("/u is owned by %d, want %d", r.UID, hostUID+2)
	}
	must(t, f.S.Symlink("x", "/s", hostUID+1, hostGID))
	must(t, f.S.Claim("/s", unix.S_IFLNK|0o777, hostUID+3, hostGID))
	if r := f.resolve(t, "/s"); r.UID != hostUID+3 {
		t.Errorf("/s is owned by %d after being claimed, want %d", r.UID, hostUID+3)
	}
}

func hostStat(t *testing.T, p string) *unix.Stat_t {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		t.Fatal(err)
	}
	return &st
}

func TestClaimTakesWhatTheKernelMade(t *testing.T) {
	f := newDirFixture(t)
	hostUID, hostGID := hostOwner(t, f.Upper)
	// a file that the kernel made with a mode that leaves the supervisor's user nothing
	must(t, os.WriteFile(filepath.Join(f.Upper, "node"), nil, 0o000))
	must(t, os.Chmod(filepath.Join(f.Upper, "node"), 0o000))
	must(t, f.S.Claim("/node", unix.S_IFSOCK, hostUID+1, hostGID))
	if got := hostMode(t, filepath.Join(f.Upper, "node")) & 0o700; got != 0o600 {
		t.Errorf("the host's node has the owner's access %o, want 600", got)
	}
	if r := f.resolve(t, "/node"); r.UID != hostUID+1 || r.Mode&0o7777 != 0 {
		t.Errorf("/node = %d %o, want the owner and mode the guest sees", r.UID, r.Mode&0o7777)
	}
	wantErrno(t, "Claim of nothing", f.S.Claim("/nothing", unix.S_IFSOCK|0o755, 0, 0), syscall.ENOENT)
}

// A layer with no Residual (residual=off, and the host's own files that a bare run changes) has only the host's file to say what an entry is: a change is made to it, and the host's answer is the guest's, as it is to any task.  What only a record could hold (a setuid bit) is refused, and so is a change of an entry of a layer below, which has no file here.
func TestDirStoreWithNoResidualChangesTheHostsFile(t *testing.T) {
	lower, upperDir := t.TempDir(), t.TempDir()
	layerTree(t, lower)
	v := buildTestVFS(t, lower, upperDir, nil, nil)
	s := v.V.storeOf(v.V.MountForPath("/"), 0).(*dirStore)
	hostUID, hostGID := hostOwner(t, upperDir)
	must(t, s.Mknod("/f", unix.S_IFREG|0o644, 0, hostUID, hostGID))

	must(t, s.Chmod("/f", 0o600))
	if fi, err := os.Stat(filepath.Join(upperDir, "f")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the host's file is %v, %v, want the mode 0600 that it was given", fi, err)
	}
	wantErrno(t, "Chmod to setuid", s.Chmod("/f", 0o4755), syscall.EPERM)
	wantErrno(t, "Chmod of nothing", s.Chmod("/nothing", 0o600), syscall.ENOENT)
	wantErrno(t, "Chmod of an entry below", s.Chmod("/file1", 0o600), syscall.EPERM)

	must(t, s.Chown("/f", hostUID, hostGID)) // to itself
	must(t, s.Chown("/f", ^uint32(0), ^uint32(0)))
	wantErrno(t, "Chown of an entry below", s.Chown("/file1", hostUID, hostGID), syscall.EPERM)
	if os.Geteuid() != 0 { // a user gives a file to no one: the host says so
		wantErrno(t, "Chown to another", s.Chown("/f", hostUID+1, ^uint32(0)), syscall.EPERM)
	}

	// a directory is given the sticky and setgid bits, as its owner may; a file the sticky one only, since the setgid bit of a file (like the setuid bit) is what another user's run of it would have the owner's rights by
	defer unix.Umask(unix.Umask(0))
	must(t, s.Mkdir("/sd", 0o2775, hostUID, hostGID))
	must(t, s.Mkdir("/td", 0o1777, hostUID, hostGID))
	for _, tt := range []struct {
		name string
		want os.FileMode
	}{{"sd", os.ModeDir | os.ModeSetgid | 0o775}, {"td", os.ModeDir | os.ModeSticky | 0o777}} {
		if fi, err := os.Stat(filepath.Join(upperDir, tt.name)); err != nil || fi.Mode() != tt.want {
			t.Errorf("the host's %s is %v, %v, want %v", tt.name, fi, err, tt.want)
		}
	}
	must(t, s.Chmod("/sd", 0o1755))
	if fi, err := os.Stat(filepath.Join(upperDir, "sd")); err != nil || fi.Mode() != os.ModeDir|os.ModeSticky|0o755 {
		t.Errorf("the host's sd is %v, %v, want the sticky bit given and the setgid bit taken", fi, err)
	}
	wantErrno(t, "Chmod of a file to setgid", s.Chmod("/f", 0o2755), syscall.EPERM)
	must(t, s.Chmod("/f", 0o1644))

	// a file that is setuid or setgid on the host (made so by the host's user, outside) keeps the bit through a chmod that leaves it, as `chmod g+w` does, and loses it to one that takes it; a bit that it does not have is never given
	for _, bit := range []struct {
		name string
		mode uint32
		fm   os.FileMode
	}{{"setuid", 0o4000, os.ModeSetuid}, {"setgid", 0o2000, os.ModeSetgid}} {
		host := filepath.Join(upperDir, "f")
		must(t, os.Chmod(host, 0o755|bit.fm))
		must(t, s.Chmod("/f", bit.mode|0o775))
		if fi, err := os.Stat(host); err != nil || fi.Mode() != 0o775|bit.fm {
			t.Errorf("the host's file is %v, %v after a chmod that keeps the %s bit, want it kept with the new mode", fi, err, bit.name)
		}
		must(t, s.Chmod("/f", bit.mode|0o775)) // what it has already
		must(t, s.Chmod("/f", 0o775))
		if fi, err := os.Stat(host); err != nil || fi.Mode() != 0o775 {
			t.Errorf("the host's file is %v, %v after a chmod that takes the %s bit, want it taken", fi, err, bit.name)
		}
		wantErrno(t, "Chmod to give back the "+bit.name+" bit", s.Chmod("/f", bit.mode|0o775), syscall.EPERM)
	}

	// and a regular file that the first open is to use is made with its owner's access, and given the mode that was asked for once it has
	must(t, s.Mknod("/ro", unix.S_IFREG|0o444, 0, hostUID, hostGID))
	target := &WriteTarget{Store: s, Rel: "/ro"}
	after := target.AfterOpen(0o444)
	if after == nil {
		t.Fatal("a file of mode 0444 in a layer with no Residual has nothing to be done after its open")
	}
	if fi, err := os.Stat(filepath.Join(upperDir, "ro")); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("the host's ro is %v, %v, want 0644 until its open is done", fi, err)
	}
	after()
	if fi, err := os.Stat(filepath.Join(upperDir, "ro")); err != nil || fi.Mode().Perm() != 0o444 {
		t.Errorf("the host's ro is %v, %v, want 0444 once its open is done", fi, err)
	}
	for name, perm := range map[string]uint32{"the owner's access is there": 0o644, "a setuid bit": 0o4444} {
		if target.AfterOpen(perm) != nil {
			t.Errorf("%s: there is something to be done after the open", name)
		}
	}
	if (&WriteTarget{Store: devStore{}}).AfterOpen(0o444) != nil {
		t.Error("the store of a tree has something to be done after an open")
	}
}

// A layer with a Residual says the mode of a file itself, so that nothing is done after the open that made it.
func TestAfterOpenIsNothingWhereAResidualSaysTheMode(t *testing.T) {
	f := newDirFixture(t)
	if (&WriteTarget{Store: f.S, Rel: "/ro"}).AfterOpen(0o444) != nil {
		t.Error("a layer with a Residual has something to be done after an open")
	}
}

// BenchmarkDirectoryLayer is what a create and a removal in a directory layer cost, and a lookup of a name that has a record, when the layer keeps n records (what a guest that made a lot of files has, each with an owner that the host's files cannot have): a host directory, the Residual's part, and the lookup through the layers.  None may grow with n: a look at every record of the layer at each create made one of 40000 files take twice as long as the run of 20000 (the Residual alone is BenchmarkCreateAndRemove in the inode package).
func BenchmarkDirectoryLayer(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		b.Run(fmt.Sprintf("records=%d", n), func(b *testing.B) {
			for _, op := range directoryLayerOps {
				b.Run(op.name, func(b *testing.B) {
					do := op.build(b, n)
					b.ReportAllocs()
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						if err := do(); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		})
	}
}

// directoryLayerOps are what BenchmarkDirectoryLayer times, each made for a layer of n records.
var directoryLayerOps = []struct {
	name  string
	build scaling.Build
}{
	{"create-and-remove", func(tb testing.TB, n int) scaling.Op {
		f, other := layerOf(tb, n)
		return func() error {
			if err := f.S.Mknod("/d0/new", unix.S_IFREG|0o644, 0, other, other); err != nil {
				return err
			}
			return f.S.Unlink("/d0/new")
		}
	}},
	{"resolve", func(tb testing.TB, n int) scaling.Op {
		f, _ := layerOf(tb, n)
		return func() error {
			_, err := f.V.Resolve("/d0/f1", ResolveOpts{})
			return err
		}
	}},
}

// layerOf is a directory layer that keeps n records, each of a file with an owner that the host's files cannot have, and that owner.
func layerOf(tb testing.TB, n int) (*dirFixture, uint32) {
	f := newDirFixture(tb)
	f.Res.SetDelay(100 * time.Millisecond) // as a run has it: changes are written in bursts, and not each
	// before the directory is removed (cleanups run last to first), as the write of a burst that waits would put the file back in it
	tb.Cleanup(func() {
		if err := f.Res.Close(); err != nil {
			tb.Error(err)
		}
	})
	hostUID, _ := hostOwner(tb, f.Upper)
	other := hostUID + 7
	for i := 0; i < n; i++ {
		dir := fmt.Sprintf("/d%d", i/100)
		if i%100 == 0 {
			must(tb, f.S.Mkdir(dir, 0o755, other, other))
		}
		must(tb, f.S.Mknod(fmt.Sprintf("%s/f%d", dir, i), unix.S_IFREG|0o644, 0, other, other))
	}
	return f, other
}

// What BenchmarkDirectoryLayer shows, as a test: a create and a removal, and a lookup, cost the same in a layer of ten times the records, to within what the cache of a larger one costs (a look at every record of the layer is ten times as much).
func TestDirectoryLayerDoesNotGrowWithItsRecords(t *testing.T) {
	for _, op := range directoryLayerOps {
		t.Run(op.name, func(t *testing.T) { scaling.Level(t, 1000, 10000, 5, op.build) })
	}
}
