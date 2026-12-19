//go:build linux

package vfs

import (
	"reflect"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestDevStoreMakesAndRemoves(t *testing.T) {
	fs := NewDevFS()
	s := devStore{fs}

	// what a default has is there, and a name that is taken is EEXIST
	if mode, err := s.Kind("/null"); err != nil || mode != unix.S_IFCHR|0o666 {
		t.Errorf("Kind(/null) = %o, %v", mode, err)
	}
	wantErrno(t, "Mkdir of a default", s.Mkdir("/null", 0o755, 0, 0), syscall.EEXIST)
	must(t, s.Mkdir("/d", 0o750, 5, 6))
	must(t, s.Mkdir("/d/e", 0o700, 5, 6))
	must(t, s.Symlink("d", "/ln", 7, 8))
	must(t, s.Mknod("/c", unix.S_IFCHR|0o640, unix.Mkdev(10, 200), 1, 2))
	must(t, s.Mknod("/b", unix.S_IFBLK|0o660, unix.Mkdev(7, 3), 1, 2))
	for rel, want := range map[string]DevEntry{
		"/d": {Kind: DevDir, Mode: unix.S_IFDIR | 0o750, UID: 5, GID: 6}, "/ln": {Kind: DevSymlink, Mode: unix.S_IFLNK | 0o777, UID: 7, GID: 8, Symlink: "d"},
		"/c": {Kind: DevChar, Mode: unix.S_IFCHR | 0o640, UID: 1, GID: 2, Major: 10, Minor: 200}, "/b": {Kind: DevBlock, Mode: unix.S_IFBLK | 0o660, UID: 1, GID: 2, Major: 7, Minor: 3},
	} {
		if got, err := s.find(rel); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %+v, %v, want %+v", rel, got, err, want)
		}
	}
	wantErrno(t, "Mknod of a FIFO", s.Mknod("/f", unix.S_IFIFO|0o600, 0, 0, 0), syscall.EPERM)
	wantErrno(t, "Mknod of a file", s.Mknod("/f", unix.S_IFREG|0o600, 0, 0, 0), syscall.EPERM)
	wantErrno(t, "Link", s.Link("/c", "/c2"), syscall.EPERM)
	wantErrno(t, "CopyFile", s.CopyFile("/c", nil), syscall.EPERM)
	must(t, s.Adopt("/c", nil))
	must(t, s.SetOpaque("/d", true))
	if _, err := s.Kind("/nothing"); err != syscall.ENOENT {
		t.Errorf("Kind of nothing = %v", err)
	}

	// removing: a name only the table has is gone, one a default has is hidden, a directory has to be empty, and each is what it is
	wantErrno(t, "Rmdir of a directory with something in it", s.Rmdir("/d"), syscall.ENOTEMPTY)
	wantErrno(t, "Unlink of a directory", s.Unlink("/d/e"), syscall.EISDIR)
	wantErrno(t, "Rmdir of a node", s.Rmdir("/c"), syscall.ENOTDIR)
	must(t, s.Rmdir("/d/e"))
	must(t, s.Rmdir("/d"))
	must(t, s.Unlink("/c"))
	wantErrno(t, "Unlink of what is gone", s.Unlink("/c"), syscall.ENOENT)
	must(t, s.Unlink("/null"))
	if _, err := s.find("/null"); err != syscall.ENOENT {
		t.Errorf("/null after Unlink = %v, want hidden", err)
	}
	must(t, s.Mknod("/null", unix.S_IFCHR|0o600, unix.Mkdev(1, 3), 0, 0)) // a name that is hidden is free
	must(t, s.Unlink("/null"))                                            // and the guest's own of a name that a default has hides it again
	must(t, s.Mkdir("/w", 0o755, 0, 0))
	must(t, s.Mkdir("/w/x", 0o755, 0, 0))
	must(t, s.Whiteout("/w", 0, 0))
	if _, err := s.find("/w/x"); err != syscall.ENOENT || fs.hasEntry("w/x") {
		t.Errorf("/w/x after /w was hidden = %v, %t", err, fs.hasEntry("w/x"))
	}
	wantErrno(t, "Whiteout of nothing", s.Whiteout("/nothing", 0, 0), syscall.ENOENT)
}

func TestDevStoreChangesAndMoves(t *testing.T) {
	fs := NewDevFS()
	s := devStore{fs}
	atime := time.Unix(5, 0)

	// a default that is changed becomes the table's own, as changed
	must(t, s.Chmod("/zero", 0o640))
	must(t, s.Chown("/zero", 5, ^uint32(0)))
	must(t, s.Chown("/zero", ^uint32(0), 6))
	if e, _ := s.find("/zero"); e.Mode != unix.S_IFCHR|0o640 || e.UID != 5 || e.GID != 6 || e.Major != 1 || e.Minor != 5 || !fs.hasEntry("zero") {
		t.Errorf("/zero = %+v, want a copy of the default, changed", e)
	}
	must(t, s.Utimens("/zero", &atime, &atime))
	must(t, s.Truncate("/zero", 0))
	for name, err := range map[string]error{"Chmod": s.Chmod("/nothing", 0), "Chown": s.Chown("/nothing", 0, 0), "Utimens": s.Utimens("/nothing", nil, nil), "Truncate": s.Truncate("/nothing", 0), "Setxattr": s.Setxattr("/nothing", "user.a", nil, 0), "Removexattr": s.Removexattr("/nothing", "user.a")} {
		wantErrno(t, name+" of nothing", err, syscall.ENOENT)
	}
	wantErrno(t, "Setxattr", s.Setxattr("/zero", "user.a", nil, 0), syscall.EOPNOTSUPP)
	wantErrno(t, "Removexattr", s.Removexattr("/zero", "user.a"), syscall.EOPNOTSUPP)

	// moving takes what is below with it, hides the name a default had, and replaces what it is allowed to
	must(t, s.Mkdir("/d", 0o755, 0, 0))
	must(t, s.Mknod("/d/n", unix.S_IFCHR|0o600, unix.Mkdev(4, 4), 0, 0))
	must(t, s.Rename("/d", "/d", 0)) // onto itself
	must(t, s.Rename("/d", "/e", 0))
	if e, err := s.find("/e/n"); err != nil || e.Minor != 4 {
		t.Errorf("/e/n after /d was moved = %+v, %v", e, err)
	}
	if _, err := s.find("/d/n"); err != syscall.ENOENT {
		t.Errorf("/d/n is still there: %v", err)
	}
	must(t, s.Rename("/zero", "/z", 0))
	if _, err := s.find("/zero"); err != syscall.ENOENT {
		t.Errorf("/zero after being moved away = %v, want it hidden", err)
	}
	wantErrno(t, "Rename onto a name that is taken, without replacing", s.Rename("/z", "/null", unix.RENAME_NOREPLACE), syscall.EEXIST)
	wantErrno(t, "an exchange", s.Rename("/z", "/null", unix.RENAME_EXCHANGE), syscall.EINVAL)
	wantErrno(t, "Rename of nothing", s.Rename("/nothing", "/x", 0), syscall.ENOENT)
	wantErrno(t, "Rename of a node onto a directory", s.Rename("/z", "/e", 0), syscall.EISDIR)
	wantErrno(t, "Rename of a directory onto a node", s.Rename("/e", "/z", 0), syscall.ENOTDIR)
	must(t, s.Mkdir("/f", 0o755, 0, 0))
	wantErrno(t, "Rename of a directory onto one that has something in it", s.Rename("/f", "/e", 0), syscall.ENOTEMPTY)
	must(t, s.Rename("/z", "/null", 0)) // over a default, which is the node now
	if e, _ := s.find("/null"); e.Minor != 5 {
		t.Errorf("/null = %+v, want the node that was moved onto it", e)
	}
}

func TestDevListsADirectoryItself(t *testing.T) {
	fs := NewDevFS()
	s := devStore{fs}
	must(t, s.Mkdir("/d", 0o755, 0, 0))
	must(t, s.Mknod("/d/n", unix.S_IFCHR|0o600, unix.Mkdev(4, 4), 0, 0))
	must(t, s.Mknod("/m", unix.S_IFCHR|0o600, unix.Mkdev(4, 5), 0, 0))
	names := func(dir string) (out []string) {
		for _, e := range fs.list(dir) {
			out = append(out, e.name)
		}
		return out
	}
	if got := names("d"); len(got) != 1 || got[0] != "n" {
		t.Errorf("list(d) = %v, want n alone, and none of the defaults", got)
	}
	top := names("")
	for _, want := range []string{"null", "d", "m"} {
		found := false
		for _, name := range top {
			found = found || name == want
			if name == "n" || name == "d/n" {
				t.Errorf("list() has %s, which is below a directory", name)
			}
		}
		if !found {
			t.Errorf("list() = %v, want %s", top, want)
		}
	}
	must(t, s.Unlink("/m"))
	for _, name := range names("") {
		if name == "m" {
			t.Error("list() has a name that was removed")
		}
	}
	if fs.hasBelow("d") != true || fs.hasBelow("m") {
		t.Errorf("hasBelow(d) = %t, hasBelow(m) = %t", fs.hasBelow("d"), fs.hasBelow("m"))
	}
}

func TestTheGuestFindsWhatItMadeInDev(t *testing.T) {
	lower := t.TempDir()
	layerTree(t, lower)
	v := buildTestVFS(t, lower, "", nil, nil)
	target, err := v.V.CreateTarget("/dev/new", ResolveOpts{})
	if err != nil || target.Mem != nil || target.Rel != "/new" || target.Layer != -1 {
		t.Fatalf("CreateTarget(/dev/new) = %+v, %v", target, err)
	}
	must(t, target.Store.Mknod(target.Rel, unix.S_IFCHR|0o666, unix.Mkdev(1, 5), 3, 4))
	e, err := v.V.FindEntry("/dev/new", ResolveOpts{})
	if err != nil || !e.InTree || e.Below || e.Rel != "/new" || e.Parent == nil || e.Entry.UID != 3 {
		t.Fatalf("FindEntry(/dev/new) = %+v, %v, want the guest's own, with nothing below", e, err)
	}
	if r, err := v.V.Resolve("/dev/new", ResolveOpts{}); err != nil || r.HostPath != "/dev/zero" {
		t.Errorf("/dev/new = %+v, %v, want the host's zero for its numbers", r, err)
	}
	d, err := v.V.FindEntry("/dev/null", ResolveOpts{})
	if err != nil || d.InTree || !d.Below {
		t.Fatalf("FindEntry(/dev/null) = %+v, %v, want a default", d, err)
	}
	must(t, v.V.CopyUpEntry(d, true)) // only its owner is changed: nothing is copied
	must(t, v.V.CopyUpEntry(d, false))
	if !d.InTree {
		t.Error("CopyUpEntry did not make the default the table's own")
	}
	must(t, v.V.RemoveEntry(d))
	v.V.refreshResiduals()
	if _, err := v.V.Resolve("/dev/null", ResolveOpts{}); err != syscall.ENOENT {
		t.Errorf("/dev/null after RemoveEntry = %v, want hidden", err)
	}
	root, err := v.V.FindEntry("/dev", ResolveOpts{})
	if err != nil || root.Parent != nil || root.Rel != "/" {
		t.Errorf("FindEntry(/dev) = %+v, %v, want the root of the mount", root, err)
	}
}
