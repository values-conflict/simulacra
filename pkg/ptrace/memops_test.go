//go:build linux

package ptrace

import (
	"syscall"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

func creds(uid, gid uint32, groups ...uint32) vfs.ResolveOpts {
	return vfs.ResolveOpts{Creds: &vfs.Creds{RUID: uid, EUID: uid, RGID: gid, EGID: gid, Groups: groups}}
}

var root = creds(0, 0)

// tmpfsVFS is the host's tree with a tmpfs at /mnt (and an in-memory layer over all of it when overAll), and the tree of the tmpfs, for making what the ops are to meet.
func tmpfsVFS(t *testing.T, overAll bool) (*vfs.VirtualFS, *mem.Backend) {
	t.Helper()
	v, err := simulation.BuildVFS(simulation.Config{InMemory: overAll, Mounts: []simulation.MountSpec{simulation.TmpfsMount("/mnt")}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Close() }) //nolint:errcheck
	return v, v.MountForPath("/mnt").Layers[0].Mem
}

func mustMem(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mustFile(t *testing.T, b *mem.Backend, path string, perm, uid, gid uint32) {
	t.Helper()
	h, _, err := b.Create(path, perm, uid, gid, true)
	mustMem(t, err)
	h.Close() //nolint:errcheck
}

// do runs op, expecting it to be handled, with errno want.
func do(t *testing.T, v *vfs.VirtualFS, who vfs.ResolveOpts, op memOp, want syscall.Errno) {
	t.Helper()
	handled, errno := serveMemOp(v, who, 0o022, op)
	if !handled || errno != want {
		t.Errorf("%+v: handled %t, errno %v; want handled, %v", op, handled, errno, want)
	}
}

// notServed runs op, expecting it not to be handled: the path is not in a tree that can be changed.
func notServed(t *testing.T, v *vfs.VirtualFS, who vfs.ResolveOpts, op memOp) {
	t.Helper()
	if handled, errno := serveMemOp(v, who, 0o022, op); handled {
		t.Errorf("%+v was handled, with %v; want it left to be refused", op, errno)
	}
}

func TestStickyDirectoriesAndTheEntriesOfOthers(t *testing.T) {
	v, b := tmpfsVFS(t, false)
	user, other := creds(1000, 1000), creds(2000, 2000)
	mustFile(t, b, "/rootfile", 0o644, 0, 0)
	mustFile(t, b, "/userfile", 0o644, 1000, 1000)
	mustMem(t, b.Mkdir("/userdir", 0o1777, 1000, 1000))
	mustFile(t, b, "/userdir/rootfile", 0o644, 0, 0)

	do(t, v, user, memOp{kind: opUnlink, path: "/mnt/rootfile"}, syscall.EPERM)  // the root of the tmpfs is sticky
	do(t, v, other, memOp{kind: opUnlink, path: "/mnt/userfile"}, syscall.EPERM) // and so are its files others'
	do(t, v, user, memOp{kind: opUnlink, path: "/mnt/userdir/rootfile"}, 0)      // the owner of a sticky directory removes what is in it
	do(t, v, other, memOp{kind: opRename, path: "/mnt/userfile", path2: "/mnt/x"}, syscall.EPERM)
	mustFile(t, b, "/mnt-target", 0o644, 2000, 2000) // (not under /mnt/, to stay clear of the ones above)
	mustFile(t, b, "/userdir/theirs", 0o644, 2000, 2000)
	do(t, v, user, memOp{kind: opRename, path: "/mnt/userfile", path2: "/mnt/userdir/theirs"}, 0) // the owner of the directory replaces what is in it
	do(t, v, root, memOp{kind: opUnlink, path: "/mnt/rootfile"}, 0)
}

func TestChangesOfAttributes(t *testing.T) {
	v, b := tmpfsVFS(t, false)
	owner, group, stranger := creds(1000, 1000), creds(3000, 2000, 2000), creds(4000, 4000)
	mustFile(t, b, "/f", 0o664, 1000, 2000)
	mustMem(t, b.Chmod("/f", 0o2755))

	// chmod: the owner and root; and a group the changer is not in is not given its bit
	do(t, v, stranger, memOp{kind: opChmod, path: "/mnt/f", follow: true, mode: 0o600}, syscall.EPERM)
	do(t, v, owner, memOp{kind: opChmod, path: "/mnt/f", follow: true, mode: 0o2755}, 0)
	if info, _ := b.Lstat("/f"); info.Mode&unix.S_ISGID != 0 {
		t.Errorf("mode %#o, want the setgid bit dropped for an owner who is not in the group", info.Mode)
	}
	do(t, v, root, memOp{kind: opChmod, path: "/mnt/f", follow: true, mode: 0o4755}, 0)
	do(t, v, creds(1000, 2000), memOp{kind: opChmod, path: "/mnt/f", follow: true, mode: 0o2755}, 0)
	if info, _ := b.Lstat("/f"); info.Mode&0o7777 != 0o2755 {
		t.Errorf("mode %#o, want 02755 for an owner in the group", info.Mode&0o7777)
	}

	// chown
	none := ^uint32(0)
	do(t, v, stranger, memOp{kind: opChown, path: "/mnt/f", follow: true, uid: none, gid: none}, syscall.EPERM)
	do(t, v, owner, memOp{kind: opChown, path: "/mnt/f", follow: true, uid: 5, gid: none}, syscall.EPERM)
	do(t, v, owner, memOp{kind: opChown, path: "/mnt/f", follow: true, uid: none, gid: 77}, syscall.EPERM)
	do(t, v, creds(1000, 1000, 77), memOp{kind: opChown, path: "/mnt/f", follow: true, uid: none, gid: 77}, 0) // to a group of its own
	do(t, v, owner, memOp{kind: opChown, path: "/mnt/f", follow: true, uid: 1000, gid: none}, 0)               // to the owner it has
	do(t, v, root, memOp{kind: opChown, path: "/mnt/f", follow: true, uid: 9, gid: 9}, 0)
	if info, _ := b.Lstat("/f"); info.UID != 9 || info.GID != 9 || info.Mode&(unix.S_ISUID|unix.S_ISGID) != 0 {
		t.Errorf("after chown: %+v, want 9:9 and no setuid or setgid", info)
	}

	// times: the time now is for the owner and for anyone who may write the file; chosen ones for the owner alone
	mustMem(t, b.Chmod("/f", 0o664))
	mustMem(t, b.Chown("/f", 1000, 2000))
	at := time.Unix(50, 0)
	do(t, v, group, memOp{kind: opUtimens, path: "/mnt/f", follow: true}, 0)
	do(t, v, stranger, memOp{kind: opUtimens, path: "/mnt/f", follow: true}, syscall.EACCES)
	do(t, v, group, memOp{kind: opUtimens, path: "/mnt/f", follow: true, times: []*time.Time{&at, &at}}, syscall.EPERM)
	do(t, v, owner, memOp{kind: opUtimens, path: "/mnt/f", follow: true, times: []*time.Time{&at, &at}, omit: [2]bool{true, false}}, 0)
	if info, _ := b.Lstat("/f"); info.Atime.Equal(at) || !info.Mtime.Equal(at) {
		t.Errorf("times %v, %v: want the access time as it was and the modification time chosen", info.Atime, info.Mtime)
	}
	do(t, v, owner, memOp{kind: opUtimens, path: "/mnt/f", follow: true, times: []*time.Time{nil, nil}, omit: [2]bool{true, true}}, 0) // nothing, as UTIME_OMIT twice

	// truncate
	do(t, v, stranger, memOp{kind: opTruncate, path: "/mnt/f", follow: true, length: 1}, syscall.EACCES)
	do(t, v, owner, memOp{kind: opTruncate, path: "/mnt/f", follow: true, length: -1}, syscall.EINVAL)
	do(t, v, owner, memOp{kind: opTruncate, path: "/mnt/f", follow: true, length: 4}, 0)
	do(t, v, root, memOp{kind: opTruncate, path: "/mnt", follow: true, length: 4}, syscall.EISDIR)
	mustMem(t, b.Symlink("f", "/l", 0, 0))
	do(t, v, root, memOp{kind: opTruncate, path: "/mnt/l", length: 4}, syscall.EINVAL)  // the link itself
	do(t, v, root, memOp{kind: opTruncate, path: "/mnt/l", follow: true, length: 4}, 0) // what it leads to
}

func TestExtendedAttributes(t *testing.T) {
	v, b := tmpfsVFS(t, false)
	owner, stranger := creds(1000, 1000), creds(4000, 4000)
	mustFile(t, b, "/f", 0o644, 1000, 1000)
	mustMem(t, b.Symlink("f", "/l", 1000, 1000))
	mustMem(t, b.Mknod("/fifo", unix.S_IFIFO|0o644, 0, 1000, 1000))

	do(t, v, owner, memOp{kind: opSetxattr, path: "/mnt/f", follow: true, name: "user.a", value: []byte("1")}, 0)
	do(t, v, stranger, memOp{kind: opSetxattr, path: "/mnt/f", follow: true, name: "user.b", value: []byte("1")}, syscall.EACCES)
	do(t, v, owner, memOp{kind: opSetxattr, path: "/mnt/l", name: "user.a", value: []byte("1")}, syscall.EPERM)    // the link itself
	do(t, v, owner, memOp{kind: opSetxattr, path: "/mnt/fifo", name: "user.a", value: []byte("1")}, syscall.EPERM) // a special file
	do(t, v, owner, memOp{kind: opSetxattr, path: "/mnt/f", follow: true, name: "security.x", value: nil}, syscall.EPERM)
	do(t, v, root, memOp{kind: opSetxattr, path: "/mnt/f", follow: true, name: "trusted.x", value: nil}, 0)
	do(t, v, owner, memOp{kind: opSetxattr, path: "/mnt/f", follow: true, name: "system.posix_acl_access", value: nil}, syscall.EOPNOTSUPP)
	do(t, v, owner, memOp{kind: opSetxattr, path: "/mnt/f", follow: true, name: "user.a", value: nil, flags: mem.XattrCreate}, syscall.EEXIST)
	do(t, v, owner, memOp{kind: opRemovexattr, path: "/mnt/f", follow: true, name: "user.a"}, 0)
	do(t, v, owner, memOp{kind: opRemovexattr, path: "/mnt/f", follow: true, name: "user.a"}, syscall.ENODATA)
	do(t, v, owner, memOp{kind: opRemovexattr, path: "/mnt/nowhere", name: "user.a"}, syscall.ENOENT)
}

func TestMakingEntries(t *testing.T) {
	v, b := tmpfsVFS(t, false)
	user := creds(1000, 1000)
	mustMem(t, b.Mkdir("/sg", 0o2777, 5, 5))
	mustMem(t, b.Mkdir("/dir", 0o777, 0, 0))

	// a directory made in a setgid directory is in its group, and setgid too
	do(t, v, user, memOp{kind: opMkdir, path: "/mnt/sg/d", mode: 0o755}, 0)
	if info, _ := b.Lstat("/sg/d"); info.GID != 5 || info.UID != 1000 || info.Mode&0o7777 != 0o2755 {
		t.Errorf("made in a setgid directory: %+v", info)
	}
	do(t, v, user, memOp{kind: opMknod, path: "/mnt/sg/f", mode: unix.S_IFREG | 0o666}, 0)
	if info, _ := b.Lstat("/sg/f"); info.GID != 5 || info.Mode&0o7777 != 0o644 {
		t.Errorf("a file made in a setgid directory, mode 0666 less the umask: %+v", info)
	}
	do(t, v, user, memOp{kind: opMknod, path: "/mnt/dir/f0", mode: 0o600}, 0) // no type: a regular file
	do(t, v, user, memOp{kind: opMknod, path: "/mnt/dir/sock", mode: unix.S_IFSOCK | 0o600}, 0)
	do(t, v, user, memOp{kind: opMknod, path: "/mnt/dir/dev", mode: unix.S_IFBLK | 0o600}, syscall.EPERM)
	do(t, v, root, memOp{kind: opMknod, path: "/mnt/dir/blk", mode: unix.S_IFBLK | 0o600, dev: 0x801}, 0)
	do(t, v, root, memOp{kind: opMknod, path: "/mnt/dir/d", mode: unix.S_IFDIR | 0o600}, syscall.EINVAL)
	do(t, v, user, memOp{kind: opSymlink, path: "/mnt/dir/l", target: "x"}, 0)
	do(t, v, user, memOp{kind: opMkdir, path: "/mnt/dir/d", mode: 0o1777}, 0) // the sticky bit is kept
	if info, _ := b.Lstat("/dir/d"); info.Mode&0o7777 != 0o1755 {
		t.Errorf("mkdir 01777 under umask 022: %#o, want 01755", info.Mode&0o7777)
	}
	do(t, v, user, memOp{kind: opMkdir, path: "/mnt/dir/d", mode: 0o755}, syscall.EEXIST)
	do(t, v, user, memOp{kind: opSymlink, path: "/mnt/dir/d", target: "x"}, syscall.EEXIST)
	do(t, v, user, memOp{kind: opMkdir, path: "/mnt/missing/d", mode: 0o755}, syscall.ENOENT)
	do(t, v, user, memOp{kind: opMkdir, path: "/mnt/dir/f0/d", mode: 0o755}, syscall.ENOTDIR)
	do(t, v, user, memOp{kind: opMkdir, path: "/mnt/.simulacra-residual.json", mode: 0o755}, syscall.EACCES)
	notServed(t, v, user, memOp{kind: opMkdir, path: "/tmp/not-in-memory", mode: 0o755}) // a host directory
}

func TestLinksAndRenamesBetweenFilesystems(t *testing.T) {
	v, b := tmpfsVFS(t, false)
	mustFile(t, b, "/f", 0o644, 0, 0)
	mustMem(t, b.Mkdir("/d", 0o755, 0, 0))
	// a link to a file of the host, or from it, is across filesystems; so is a rename
	do(t, v, root, memOp{kind: opLink, path: "/etc/passwd", path2: "/mnt/p"}, syscall.EXDEV)
	do(t, v, root, memOp{kind: opRename, path: "/etc/passwd", path2: "/mnt/p"}, syscall.EXDEV)
	notServed(t, v, root, memOp{kind: opLink, path: "/mnt/f", path2: "/etc/f"})
	notServed(t, v, root, memOp{kind: opRename, path: "/mnt/f", path2: "/etc/f"})
	notServed(t, v, root, memOp{kind: opRename, path: "/mnt/f", path2: "/etc/passwd"}) // onto an entry that is not the tree's
	do(t, v, root, memOp{kind: opLink, path: "/nowhere", path2: "/mnt/p"}, syscall.ENOENT)
	do(t, v, root, memOp{kind: opRename, path: "/nowhere", path2: "/mnt/p"}, syscall.ENOENT)
	do(t, v, root, memOp{kind: opLink, path: "/mnt/d", path2: "/mnt/d2"}, syscall.EPERM)
	do(t, v, root, memOp{kind: opLink, path: "/mnt/f", path2: "/mnt/missing/f2"}, syscall.ENOENT)
	do(t, v, root, memOp{kind: opRename, path: "/mnt/f", path2: "/mnt/missing/f2"}, syscall.ENOENT)
	do(t, v, root, memOp{kind: opRename, path: "/mnt", path2: "/mnt/x"}, syscall.EBUSY)
	do(t, v, root, memOp{kind: opRename, path: "/mnt/f", path2: "/mnt"}, syscall.EBUSY)
	do(t, v, root, memOp{kind: opRename, path: "/mnt/f", path2: "/mnt/g", flags: 1 << 5}, syscall.EINVAL)
	// the permission to make an entry in the directory is needed on both sides
	mustMem(t, b.Mkdir("/closed", 0o555, 0, 0))
	user := creds(1000, 1000)
	do(t, v, user, memOp{kind: opLink, path: "/mnt/f", path2: "/mnt/closed/f"}, syscall.EACCES)
	do(t, v, user, memOp{kind: opRename, path: "/mnt/f", path2: "/mnt/closed/f"}, syscall.EACCES)
	// a link, followed or not
	mustMem(t, b.Symlink("f", "/l", 0, 0))
	do(t, v, root, memOp{kind: opLink, path: "/mnt/l", path2: "/mnt/l2"}, 0)
	do(t, v, root, memOp{kind: opLink, path: "/mnt/l", path2: "/mnt/l3", follow: true}, 0)
	if info, _ := b.Lstat("/l3"); info.Mode&unix.S_IFMT != unix.S_IFREG {
		t.Errorf("a link made following the symbolic link is %#o, want the file's", info.Mode)
	}
	// removal
	do(t, v, root, memOp{kind: opUnlink, path: "/mnt"}, syscall.EISDIR)
	do(t, v, root, memOp{kind: opRmdir, path: "/mnt"}, syscall.EBUSY)
	do(t, v, root, memOp{kind: opRmdir, path: "/mnt/f"}, syscall.ENOTDIR)
	do(t, v, root, memOp{kind: opUnlink, path: "/mnt/d"}, syscall.EISDIR)
	do(t, v, user, memOp{kind: opUnlink, path: "/mnt/closed/x"}, syscall.ENOENT)
	do(t, v, user, memOp{kind: opRmdir, path: "/mnt/closed"}, syscall.EPERM) // root's, in the sticky root of the tmpfs
	notServed(t, v, root, memOp{kind: opUnlink, path: "/etc/passwd"})
}

// An entry that has another of the same name under it, in a layer below, is not removed or replaced: that needs a whiteout, which nothing serves yet.
func TestEntriesThatShadowThoseBelow(t *testing.T) {
	v, err := simulation.BuildVFS(simulation.Config{InMemory: true})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()                                                        //nolint:errcheck
	do(t, v, root, memOp{kind: opMkdir, path: "/etc/new", mode: 0o755}, 0) // /etc is copied up into the tree to hold it
	notServed(t, v, root, memOp{kind: opRmdir, path: "/etc"})              // which the host's /etc is under
	notServed(t, v, root, memOp{kind: opRename, path: "/etc", path2: "/etc2"})
	notServed(t, v, root, memOp{kind: opRename, path: "/etc/new", path2: "/etc"})    // onto a directory that shadows
	do(t, v, root, memOp{kind: opLink, path: "/etc", path2: "/etc3"}, syscall.EPERM) // no directory has two names
	notServed(t, v, root, memOp{kind: opUnlink, path: "/etc/passwd"})                // an entry of the host's
	// a file of the tree that has the host's file of its name under it
	h, _, err := v.MountForPath("/").Layers[0].Mem.Create("/etc/passwd", 0o644, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	h.Close() //nolint:errcheck
	notServed(t, v, root, memOp{kind: opUnlink, path: "/etc/passwd"})
	notServed(t, v, root, memOp{kind: opLink, path: "/etc/passwd", path2: "/etc/passwd2"})
	notServed(t, v, root, memOp{kind: opRename, path: "/etc/passwd", path2: "/etc/passwd3"})
	notServed(t, v, root, memOp{kind: opRename, path: "/etc/new", path2: "/etc/passwd"}) // onto it
	do(t, v, root, memOp{kind: opRmdir, path: "/etc/new"}, 0)
}

func TestNoOpIsUnserved(t *testing.T) {
	v, _ := tmpfsVFS(t, false)
	if handled, _ := serveMemOp(v, root, 0o022, memOp{kind: opKind(99), path: "/mnt"}); handled {
		t.Error("an op of no kind was handled")
	}
}

// Two tmpfs mounts are two filesystems: nothing is linked or renamed from one to the other.
func TestTwoTreesAreTwoFilesystems(t *testing.T) {
	v, err := simulation.BuildVFS(simulation.Config{Mounts: []simulation.MountSpec{simulation.TmpfsMount("/a"), simulation.TmpfsMount("/b")}})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close() //nolint:errcheck
	a := v.MountForPath("/a").Layers[0].Mem
	mustFile(t, a, "/f", 0o644, 0, 0)
	mustFile(t, v.MountForPath("/b").Layers[0].Mem, "/g", 0o644, 0, 0)
	do(t, v, root, memOp{kind: opLink, path: "/a/f", path2: "/b/f"}, syscall.EXDEV)
	do(t, v, root, memOp{kind: opRename, path: "/a/f", path2: "/b/f"}, syscall.EXDEV)
	do(t, v, root, memOp{kind: opRename, path: "/a/f", path2: "/b/g"}, syscall.EXDEV)
	do(t, v, root, memOp{kind: opLink, path: "/a/f", path2: "/a/f"}, syscall.EEXIST)
}

// What may be done in a directory the caller cannot write, or one that is sticky, is checked for the entry that is replaced as for the one that moves.
func TestRemovalAndReplacementNeedTheDirectory(t *testing.T) {
	v, b := tmpfsVFS(t, false)
	user := creds(1000, 1000)
	mustMem(t, b.Mkdir("/ro", 0o555, 1000, 1000))
	mustFile(t, b, "/ro/f", 0o644, 1000, 1000)
	mustMem(t, b.Mkdir("/open", 0o777, 1000, 1000))
	mustFile(t, b, "/open/f", 0o644, 1000, 1000)
	mustMem(t, b.Mkdir("/sticky", 0o1777, 0, 0))
	mustFile(t, b, "/sticky/theirs", 0o644, 2000, 2000)
	mustFile(t, b, "/sticky/mine", 0o644, 1000, 1000)
	do(t, v, user, memOp{kind: opMkdir, path: "/mnt/ro/d", mode: 0o755}, syscall.EACCES)
	do(t, v, user, memOp{kind: opUnlink, path: "/mnt/ro/f"}, syscall.EACCES)
	do(t, v, user, memOp{kind: opRename, path: "/mnt/open/f", path2: "/mnt/ro/f"}, syscall.EACCES)
	do(t, v, user, memOp{kind: opRename, path: "/mnt/sticky/mine", path2: "/mnt/sticky/theirs"}, syscall.EPERM)
}
