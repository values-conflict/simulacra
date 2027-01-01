//go:build linux

package ptrace

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// creds is the identity uid and gid, with the capabilities of a root for uid 0 and none for any other.
func creds(uid, gid uint32, groups ...uint32) vfs.ResolveOpts {
	c := &vfs.Creds{RUID: uid, EUID: uid, RGID: gid, EGID: gid, Groups: groups}
	if uid == 0 {
		c.Caps = uint64(simulation.AllCaps)
	}
	return vfs.ResolveOpts{Creds: c}
}

var root = creds(0, 0)

// tmpfsVFS is the host's tree with a tmpfs at /mnt (and an in-memory layer over all of it when overAll), and the tree of the tmpfs, for making what the ops are to meet.
func tmpfsVFS(t *testing.T, overAll bool) (*vfs.VirtualFS, *mem.Backend) {
	t.Helper()
	v, err := simulation.BuildVFS(simulation.Config{ReadOnly: true, InMemory: overAll, Mounts: []simulation.MountSpec{simulation.TmpfsMount("/mnt")}})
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
func do(t *testing.T, v *vfs.VirtualFS, who vfs.ResolveOpts, op layerOp, want syscall.Errno) {
	t.Helper()
	handled, errno := serveLayerOp(v, who, 0o022, op)
	if !handled || errno != want {
		t.Errorf("%+v: handled %t, errno %v; want handled, %v", op, handled, errno, want)
	}
}

// notServed runs op, expecting it not to be handled: the path is not in a tree that can be changed.
func notServed(t *testing.T, v *vfs.VirtualFS, who vfs.ResolveOpts, op layerOp) {
	t.Helper()
	if handled, errno := serveLayerOp(v, who, 0o022, op); handled {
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

	do(t, v, user, layerOp{kind: opUnlink, path: "/mnt/rootfile"}, syscall.EPERM)  // the root of the tmpfs is sticky
	do(t, v, other, layerOp{kind: opUnlink, path: "/mnt/userfile"}, syscall.EPERM) // and so are its files others'
	do(t, v, user, layerOp{kind: opUnlink, path: "/mnt/userdir/rootfile"}, 0)      // the owner of a sticky directory removes what is in it
	do(t, v, other, layerOp{kind: opRename, path: "/mnt/userfile", path2: "/mnt/x"}, syscall.EPERM)
	mustFile(t, b, "/mnt-target", 0o644, 2000, 2000) // (not under /mnt/, to stay clear of the ones above)
	mustFile(t, b, "/userdir/theirs", 0o644, 2000, 2000)
	do(t, v, user, layerOp{kind: opRename, path: "/mnt/userfile", path2: "/mnt/userdir/theirs"}, 0) // the owner of the directory replaces what is in it
	do(t, v, root, layerOp{kind: opUnlink, path: "/mnt/rootfile"}, 0)
}

func TestChangesOfAttributes(t *testing.T) {
	v, b := tmpfsVFS(t, false)
	owner, group, stranger := creds(1000, 1000), creds(3000, 2000, 2000), creds(4000, 4000)
	mustFile(t, b, "/f", 0o664, 1000, 2000)
	mustMem(t, b.Chmod("/f", 0o2755))

	// chmod: the owner and root; and a group the changer is not in is not given its bit
	do(t, v, stranger, layerOp{kind: opChmod, path: "/mnt/f", follow: true, mode: 0o600}, syscall.EPERM)
	do(t, v, owner, layerOp{kind: opChmod, path: "/mnt/f", follow: true, mode: 0o2755}, 0)
	if info, _ := b.Lstat("/f"); info.Mode&unix.S_ISGID != 0 {
		t.Errorf("mode %#o, want the setgid bit dropped for an owner who is not in the group", info.Mode)
	}
	do(t, v, root, layerOp{kind: opChmod, path: "/mnt/f", follow: true, mode: 0o4755}, 0)
	do(t, v, creds(1000, 2000), layerOp{kind: opChmod, path: "/mnt/f", follow: true, mode: 0o2755}, 0)
	if info, _ := b.Lstat("/f"); info.Mode&0o7777 != 0o2755 {
		t.Errorf("mode %#o, want 02755 for an owner in the group", info.Mode&0o7777)
	}

	// chown
	none := ^uint32(0)
	do(t, v, stranger, layerOp{kind: opChown, path: "/mnt/f", follow: true, uid: none, gid: none}, syscall.EPERM)
	do(t, v, owner, layerOp{kind: opChown, path: "/mnt/f", follow: true, uid: 5, gid: none}, syscall.EPERM)
	do(t, v, owner, layerOp{kind: opChown, path: "/mnt/f", follow: true, uid: none, gid: 77}, syscall.EPERM)
	do(t, v, creds(1000, 1000, 77), layerOp{kind: opChown, path: "/mnt/f", follow: true, uid: none, gid: 77}, 0) // to a group of its own
	do(t, v, owner, layerOp{kind: opChown, path: "/mnt/f", follow: true, uid: 1000, gid: none}, 0)               // to the owner it has
	do(t, v, root, layerOp{kind: opChown, path: "/mnt/f", follow: true, uid: 9, gid: 9}, 0)
	if info, _ := b.Lstat("/f"); info.UID != 9 || info.GID != 9 || info.Mode&(unix.S_ISUID|unix.S_ISGID) != 0 {
		t.Errorf("after chown: %+v, want 9:9 and no setuid or setgid", info)
	}

	// times: the time now is for the owner and for anyone who may write the file; chosen ones for the owner alone
	mustMem(t, b.Chmod("/f", 0o664))
	mustMem(t, b.Chown("/f", 1000, 2000))
	at := time.Unix(50, 0)
	do(t, v, group, layerOp{kind: opUtimens, path: "/mnt/f", follow: true}, 0)
	do(t, v, stranger, layerOp{kind: opUtimens, path: "/mnt/f", follow: true}, syscall.EACCES)
	do(t, v, group, layerOp{kind: opUtimens, path: "/mnt/f", follow: true, times: []*time.Time{&at, &at}}, syscall.EPERM)
	do(t, v, owner, layerOp{kind: opUtimens, path: "/mnt/f", follow: true, times: []*time.Time{&at, &at}, omit: [2]bool{true, false}}, 0)
	if info, _ := b.Lstat("/f"); info.Atime.Equal(at) || !info.Mtime.Equal(at) {
		t.Errorf("times %v, %v: want the access time as it was and the modification time chosen", info.Atime, info.Mtime)
	}
	do(t, v, owner, layerOp{kind: opUtimens, path: "/mnt/f", follow: true, times: []*time.Time{nil, nil}, omit: [2]bool{true, true}}, 0) // nothing, as UTIME_OMIT twice

	// truncate
	do(t, v, stranger, layerOp{kind: opTruncate, path: "/mnt/f", follow: true, length: 1}, syscall.EACCES)
	do(t, v, owner, layerOp{kind: opTruncate, path: "/mnt/f", follow: true, length: -1}, syscall.EINVAL)
	do(t, v, owner, layerOp{kind: opTruncate, path: "/mnt/f", follow: true, length: 4}, 0)
	do(t, v, root, layerOp{kind: opTruncate, path: "/mnt", follow: true, length: 4}, syscall.EISDIR)
	mustMem(t, b.Symlink("f", "/l", 0, 0))
	do(t, v, root, layerOp{kind: opTruncate, path: "/mnt/l", length: 4}, syscall.EINVAL)  // the link itself
	do(t, v, root, layerOp{kind: opTruncate, path: "/mnt/l", follow: true, length: 4}, 0) // what it leads to
}

func TestExtendedAttributes(t *testing.T) {
	v, b := tmpfsVFS(t, false)
	owner, stranger := creds(1000, 1000), creds(4000, 4000)
	mustFile(t, b, "/f", 0o644, 1000, 1000)
	mustMem(t, b.Symlink("f", "/l", 1000, 1000))
	mustMem(t, b.Mknod("/fifo", unix.S_IFIFO|0o644, 0, 1000, 1000))

	do(t, v, owner, layerOp{kind: opSetxattr, path: "/mnt/f", follow: true, name: "user.a", value: []byte("1")}, 0)
	do(t, v, stranger, layerOp{kind: opSetxattr, path: "/mnt/f", follow: true, name: "user.b", value: []byte("1")}, syscall.EACCES)
	do(t, v, owner, layerOp{kind: opSetxattr, path: "/mnt/l", name: "user.a", value: []byte("1")}, syscall.EPERM)    // the link itself
	do(t, v, owner, layerOp{kind: opSetxattr, path: "/mnt/fifo", name: "user.a", value: []byte("1")}, syscall.EPERM) // a special file
	do(t, v, owner, layerOp{kind: opSetxattr, path: "/mnt/f", follow: true, name: "security.x", value: nil}, syscall.EPERM)
	do(t, v, root, layerOp{kind: opSetxattr, path: "/mnt/f", follow: true, name: "trusted.x", value: nil}, 0)
	do(t, v, owner, layerOp{kind: opSetxattr, path: "/mnt/f", follow: true, name: "system.posix_acl_access", value: nil}, syscall.EOPNOTSUPP)
	do(t, v, owner, layerOp{kind: opSetxattr, path: "/mnt/f", follow: true, name: "user.a", value: nil, flags: mem.XattrCreate}, syscall.EEXIST)
	do(t, v, owner, layerOp{kind: opRemovexattr, path: "/mnt/f", follow: true, name: "user.a"}, 0)
	do(t, v, owner, layerOp{kind: opRemovexattr, path: "/mnt/f", follow: true, name: "user.a"}, syscall.ENODATA)
	do(t, v, owner, layerOp{kind: opRemovexattr, path: "/mnt/nowhere", name: "user.a"}, syscall.ENOENT)
}

func TestMakingEntries(t *testing.T) {
	v, b := tmpfsVFS(t, false)
	user := creds(1000, 1000)
	mustMem(t, b.Mkdir("/sg", 0o2777, 5, 5))
	mustMem(t, b.Mkdir("/dir", 0o777, 0, 0))

	// a directory made in a setgid directory is in its group, and setgid too
	do(t, v, user, layerOp{kind: opMkdir, path: "/mnt/sg/d", mode: 0o755}, 0)
	if info, _ := b.Lstat("/sg/d"); info.GID != 5 || info.UID != 1000 || info.Mode&0o7777 != 0o2755 {
		t.Errorf("made in a setgid directory: %+v", info)
	}
	do(t, v, user, layerOp{kind: opMknod, path: "/mnt/sg/f", mode: unix.S_IFREG | 0o666}, 0)
	if info, _ := b.Lstat("/sg/f"); info.GID != 5 || info.Mode&0o7777 != 0o644 {
		t.Errorf("a file made in a setgid directory, mode 0666 less the umask: %+v", info)
	}
	do(t, v, user, layerOp{kind: opMknod, path: "/mnt/dir/f0", mode: 0o600}, 0) // no type: a regular file
	do(t, v, user, layerOp{kind: opMknod, path: "/mnt/dir/sock", mode: unix.S_IFSOCK | 0o600}, 0)
	do(t, v, user, layerOp{kind: opMknod, path: "/mnt/dir/dev", mode: unix.S_IFBLK | 0o600}, syscall.EPERM)
	do(t, v, root, layerOp{kind: opMknod, path: "/mnt/dir/blk", mode: unix.S_IFBLK | 0o600, dev: 0x801}, 0)
	do(t, v, root, layerOp{kind: opMknod, path: "/mnt/dir/d", mode: unix.S_IFDIR | 0o600}, syscall.EPERM) // mkdir makes directories, and the kernel says so to root too
	do(t, v, root, layerOp{kind: opMknod, path: "/mnt/dir/bad", mode: unix.S_IFMT}, syscall.EINVAL)
	do(t, v, user, layerOp{kind: opSymlink, path: "/mnt/dir/l", target: "x"}, 0)
	do(t, v, user, layerOp{kind: opMkdir, path: "/mnt/dir/d", mode: 0o1777}, 0) // the sticky bit is kept
	if info, _ := b.Lstat("/dir/d"); info.Mode&0o7777 != 0o1755 {
		t.Errorf("mkdir 01777 under umask 022: %#o, want 01755", info.Mode&0o7777)
	}
	do(t, v, user, layerOp{kind: opMkdir, path: "/mnt/dir/d", mode: 0o755}, syscall.EEXIST)
	do(t, v, user, layerOp{kind: opSymlink, path: "/mnt/dir/d", target: "x"}, syscall.EEXIST)
	do(t, v, user, layerOp{kind: opMkdir, path: "/mnt/missing/d", mode: 0o755}, syscall.ENOENT)
	do(t, v, user, layerOp{kind: opMkdir, path: "/mnt/dir/f0/d", mode: 0o755}, syscall.ENOTDIR)
	do(t, v, user, layerOp{kind: opMkdir, path: "/mnt/.simulacra-residual.json", mode: 0o755}, syscall.EACCES)
	notServed(t, v, user, layerOp{kind: opMkdir, path: "/tmp/not-in-memory", mode: 0o755}) // a host directory
}

func TestLinksAndRenamesBetweenFilesystems(t *testing.T) {
	v, b := tmpfsVFS(t, false)
	mustFile(t, b, "/f", 0o644, 0, 0)
	mustMem(t, b.Mkdir("/d", 0o755, 0, 0))
	// a link to a file of the host, or from it, is across filesystems; so is a rename
	do(t, v, root, layerOp{kind: opLink, path: "/etc/passwd", path2: "/mnt/p"}, syscall.EXDEV)
	do(t, v, root, layerOp{kind: opRename, path: "/etc/passwd", path2: "/mnt/p"}, syscall.EXDEV)
	notServed(t, v, root, layerOp{kind: opLink, path: "/mnt/f", path2: "/etc/f"})
	notServed(t, v, root, layerOp{kind: opRename, path: "/mnt/f", path2: "/etc/f"})
	notServed(t, v, root, layerOp{kind: opRename, path: "/mnt/f", path2: "/etc/passwd"}) // onto an entry that is not the tree's
	do(t, v, root, layerOp{kind: opLink, path: "/nowhere", path2: "/mnt/p"}, syscall.ENOENT)
	do(t, v, root, layerOp{kind: opRename, path: "/nowhere", path2: "/mnt/p"}, syscall.ENOENT)
	do(t, v, root, layerOp{kind: opLink, path: "/mnt/d", path2: "/mnt/d2"}, syscall.EPERM)
	do(t, v, root, layerOp{kind: opLink, path: "/mnt/f", path2: "/mnt/missing/f2"}, syscall.ENOENT)
	do(t, v, root, layerOp{kind: opRename, path: "/mnt/f", path2: "/mnt/missing/f2"}, syscall.ENOENT)
	do(t, v, root, layerOp{kind: opRename, path: "/mnt", path2: "/mnt/x"}, syscall.EBUSY)
	do(t, v, root, layerOp{kind: opRename, path: "/mnt/f", path2: "/mnt"}, syscall.EBUSY)
	do(t, v, root, layerOp{kind: opRename, path: "/mnt/f", path2: "/mnt/g", flags: 1 << 5}, syscall.EINVAL)
	// the permission to make an entry in the directory is needed on both sides
	mustMem(t, b.Mkdir("/closed", 0o555, 0, 0))
	user := creds(1000, 1000)
	do(t, v, user, layerOp{kind: opLink, path: "/mnt/f", path2: "/mnt/closed/f"}, syscall.EACCES)
	do(t, v, user, layerOp{kind: opRename, path: "/mnt/f", path2: "/mnt/closed/f"}, syscall.EACCES)
	// a link, followed or not
	mustMem(t, b.Symlink("f", "/l", 0, 0))
	do(t, v, root, layerOp{kind: opLink, path: "/mnt/l", path2: "/mnt/l2"}, 0)
	do(t, v, root, layerOp{kind: opLink, path: "/mnt/l", path2: "/mnt/l3", follow: true}, 0)
	if info, _ := b.Lstat("/l3"); info.Mode&unix.S_IFMT != unix.S_IFREG {
		t.Errorf("a link made following the symbolic link is %#o, want the file's", info.Mode)
	}
	// removal
	do(t, v, root, layerOp{kind: opUnlink, path: "/mnt"}, syscall.EISDIR)
	do(t, v, root, layerOp{kind: opRmdir, path: "/mnt"}, syscall.EBUSY)
	do(t, v, root, layerOp{kind: opRmdir, path: "/mnt/f"}, syscall.ENOTDIR)
	do(t, v, root, layerOp{kind: opUnlink, path: "/mnt/d"}, syscall.EISDIR)
	do(t, v, user, layerOp{kind: opUnlink, path: "/mnt/closed/x"}, syscall.ENOENT)
	do(t, v, user, layerOp{kind: opRmdir, path: "/mnt/closed"}, syscall.EPERM) // root's, in the sticky root of the tmpfs
	notServed(t, v, root, layerOp{kind: opUnlink, path: "/etc/passwd"})
}

// overHost is a directory of the host with files in it, under an in-memory layer, as `--in-memory` makes a simulation's tree, and the tree of that layer.
func overHost(t *testing.T) (v *vfs.VirtualFS, tree *mem.Backend, host string) {
	t.Helper()
	host = t.TempDir()
	write := func(name, content string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(host, name), []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("f1", "one", 0o644)
	write("f2", "two", 0o644)
	write("f3", "three", 0o644)
	write("f4", "four", 0o644)
	if err := os.Mkdir(filepath.Join(host, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	write("dir/inner", "in", 0o644)
	if err := os.Symlink("f1", filepath.Join(host, "link")); err != nil {
		t.Fatal(err)
	}
	var err error
	v, err = simulation.BuildVFS(simulation.Config{ReadOnly: true, InMemory: true, Mounts: []simulation.MountSpec{simulation.BindMount(host, "/")}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Close() }) //nolint:errcheck
	return v, v.MountForPath("/").Layers[0].Mem, host
}

func readTree(t *testing.T, tree *mem.Backend, p string) string {
	t.Helper()
	h, err := tree.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close() //nolint:errcheck
	buf := make([]byte, 64)
	n, _ := h.ReadAt(buf, 0)
	return string(buf[:n])
}

// What a layer below the tree has is changed as an overlay does: a copy of it is made in the tree, and what is removed or moved away is hidden with a whiteout; the host's own files are not touched.
func TestTheEntriesOfTheLayersBelow(t *testing.T) {
	v, tree, host := overHost(t)
	exists := func(p string) bool { _, err := v.Resolve(p, root); return err == nil }

	// removed: gone from the guest's view, not from the host's
	do(t, v, root, layerOp{kind: opUnlink, path: "/f1"}, 0)
	if exists("/f1") {
		t.Error("/f1 is still there after it was removed")
	}
	if _, err := os.Stat(filepath.Join(host, "f1")); err != nil {
		t.Errorf("the host's file is gone: %v", err)
	}
	do(t, v, root, layerOp{kind: opUnlink, path: "/f1"}, syscall.ENOENT)
	do(t, v, root, layerOp{kind: opMknod, path: "/f1", mode: unix.S_IFREG | 0o600}, 0) // made again
	if r, err := v.Resolve("/f1", root); err != nil || r.Mem == nil || r.Mode&0o777 != 0o600 || r.HasAccessPerm(creds(5, 5).Creds, 0o444) {
		t.Errorf("/f1 made again = %+v, %v", r, err)
	}

	// changed: a copy in the tree, with the data, and the changed attribute
	do(t, v, root, layerOp{kind: opChmod, path: "/f2", follow: true, mode: 0o600}, 0)
	if r, _ := v.Resolve("/f2", root); r.Mem == nil || r.Mode&0o7777 != 0o600 || readTree(t, tree, "/f2") != "two" {
		t.Errorf("/f2 after chmod = %+v", r)
	}
	if info, _ := os.Stat(filepath.Join(host, "f2")); info.Mode().Perm() != 0o644 {
		t.Errorf("the host's file has mode %v", info.Mode())
	}
	do(t, v, root, layerOp{kind: opTruncate, path: "/f3", follow: true, length: 2}, 0)
	if readTree(t, tree, "/f3") != "th" {
		t.Errorf("/f3 holds %q after it was truncated to 2", readTree(t, tree, "/f3"))
	}
	do(t, v, root, layerOp{kind: opChown, path: "/f4", follow: true, uid: 9, gid: 9}, 0)
	do(t, v, root, layerOp{kind: opUtimens, path: "/f4", follow: true, times: []*time.Time{ptr(time.Unix(5, 0)), ptr(time.Unix(6, 0))}}, 0)
	do(t, v, root, layerOp{kind: opSetxattr, path: "/f4", follow: true, name: "user.k", value: []byte("v")}, 0)
	if r, _ := v.Resolve("/f4", root); r.UID != 9 || readTree(t, tree, "/f4") != "four" || r.Info.ModTime().Unix() != 6 {
		t.Errorf("/f4 = %+v", r)
	}
	do(t, v, root, layerOp{kind: opChmod, path: "/link", mode: 0o600}, syscall.EOPNOTSUPP) // a link has no mode to change

	// linked, and moved: the file is copied up, and its old name hidden
	do(t, v, root, layerOp{kind: opLink, path: "/dir/inner", path2: "/dir/inner2"}, 0)
	if info, _ := tree.Lstat("/dir/inner2"); info.Nlink != 2 {
		t.Errorf("a link to a copied-up file has %d links", info.Nlink)
	}
	do(t, v, root, layerOp{kind: opRename, path: "/dir/inner", path2: "/moved"}, 0)
	if exists("/dir/inner") || readTree(t, tree, "/moved") != "in" {
		t.Errorf("after moving /dir/inner: it is %t at the old name, /moved holds %q", exists("/dir/inner"), readTree(t, tree, "/moved"))
	}
	if _, err := os.Stat(filepath.Join(host, "dir/inner")); err != nil {
		t.Errorf("the host's file is gone: %v", err)
	}

	// a directory with anything of a layer below in it is not moved, or removed while that has entries
	do(t, v, root, layerOp{kind: opRename, path: "/dir", path2: "/dir2"}, syscall.EXDEV)
	do(t, v, root, layerOp{kind: opRmdir, path: "/dir"}, syscall.ENOTEMPTY) // inner2 is still in it
	do(t, v, root, layerOp{kind: opUnlink, path: "/dir/inner2"}, 0)
	do(t, v, root, layerOp{kind: opRmdir, path: "/dir"}, 0)
	if exists("/dir") {
		t.Error("/dir is there after it was removed")
	}
	do(t, v, root, layerOp{kind: opMkdir, path: "/dir", mode: 0o755}, 0)
	if info, _ := tree.Lstat("/dir"); !info.Opaque {
		t.Error("a directory made where a deleted one was is not opaque")
	}
	if exists("/dir/inner") {
		t.Error("what the host had in /dir shows through the new directory")
	}

	// replaced: by a rename, over a name only a layer below has, or one both have
	do(t, v, root, layerOp{kind: opMknod, path: "/new", mode: unix.S_IFREG | 0o644}, 0)
	do(t, v, root, layerOp{kind: opRename, path: "/new", path2: "/f2", flags: mem.RenameNoReplace}, syscall.EEXIST)
	do(t, v, root, layerOp{kind: opRename, path: "/new", path2: "/f2", flags: mem.RenameExchange}, syscall.EXDEV) // the host has /f2 too, which the swap would show through
	do(t, v, root, layerOp{kind: opMknod, path: "/new2", mode: unix.S_IFREG | 0o644}, 0)
	do(t, v, root, layerOp{kind: opRename, path: "/new", path2: "/new2", flags: mem.RenameExchange}, 0)
	do(t, v, root, layerOp{kind: opRename, path: "/f3", path2: "/f3b"}, 0)
	do(t, v, root, layerOp{kind: opMkdir, path: "/newdir", mode: 0o755}, 0)
	do(t, v, root, layerOp{kind: opRename, path: "/newdir", path2: "/f4"}, syscall.ENOTDIR)
	do(t, v, root, layerOp{kind: opMknod, path: "/another", mode: unix.S_IFREG | 0o644}, 0)
	do(t, v, root, layerOp{kind: opRename, path: "/another", path2: "/dir"}, syscall.EISDIR)
	do(t, v, root, layerOp{kind: opRename, path: "/newdir", path2: "/dir"}, syscall.EXDEV) // a directory of the layers below
	// a rename onto a file only the host has, and an exchange that involves one
	h, _, err := tree.Create("/mine", 0o644, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	h.WriteAt([]byte("mine"), 0) //nolint:errcheck
	h.Close()                    //nolint:errcheck
	do(t, v, root, layerOp{kind: opRename, path: "/mine", path2: "/link", flags: mem.RenameExchange}, syscall.EXDEV)
	do(t, v, root, layerOp{kind: opRename, path: "/mine", path2: "/link"}, 0)
	if r, err := v.Resolve("/link", root); err != nil || r.Mem == nil || r.IsSymlink {
		t.Errorf("/link after a rename onto it = %+v, %v, want the file", r, err)
	}
}

func ptr(t time.Time) *time.Time { return &t }

// Opening for write and making a file are where the guest first meets the layers below: the same tree answers.
func TestRemovingWhatOnlyAnotherTreeHas(t *testing.T) {
	v, err := simulation.BuildVFS(simulation.Config{ReadOnly: true, Mounts: []simulation.MountSpec{simulation.TmpfsMount("/a")}})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close() //nolint:errcheck
	// an entry that does not exist is not removed, whatever the mount
	do(t, v, root, layerOp{kind: opUnlink, path: "/a/none"}, syscall.ENOENT)
	do(t, v, root, layerOp{kind: opRmdir, path: "/a/none"}, syscall.ENOENT)
}

func TestNoOpIsUnserved(t *testing.T) {
	v, _ := tmpfsVFS(t, false)
	if handled, _ := serveLayerOp(v, root, 0o022, layerOp{kind: opKind(99), path: "/mnt"}); handled {
		t.Error("an op of no kind was handled")
	}
}

// Two tmpfs mounts are two filesystems: nothing is linked or renamed from one to the other.
func TestTwoTreesAreTwoFilesystems(t *testing.T) {
	v, err := simulation.BuildVFS(simulation.Config{ReadOnly: true, Mounts: []simulation.MountSpec{simulation.TmpfsMount("/a"), simulation.TmpfsMount("/b")}})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close() //nolint:errcheck
	a := v.MountForPath("/a").Layers[0].Mem
	mustFile(t, a, "/f", 0o644, 0, 0)
	mustFile(t, v.MountForPath("/b").Layers[0].Mem, "/g", 0o644, 0, 0)
	do(t, v, root, layerOp{kind: opLink, path: "/a/f", path2: "/b/f"}, syscall.EXDEV)
	do(t, v, root, layerOp{kind: opRename, path: "/a/f", path2: "/b/f"}, syscall.EXDEV)
	do(t, v, root, layerOp{kind: opRename, path: "/a/f", path2: "/b/g"}, syscall.EXDEV)
	do(t, v, root, layerOp{kind: opLink, path: "/a/f", path2: "/a/f"}, syscall.EEXIST)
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
	do(t, v, user, layerOp{kind: opMkdir, path: "/mnt/ro/d", mode: 0o755}, syscall.EACCES)
	do(t, v, user, layerOp{kind: opUnlink, path: "/mnt/ro/f"}, syscall.EACCES)
	do(t, v, user, layerOp{kind: opRename, path: "/mnt/open/f", path2: "/mnt/ro/f"}, syscall.EACCES)
	do(t, v, user, layerOp{kind: opRename, path: "/mnt/sticky/mine", path2: "/mnt/sticky/theirs"}, syscall.EPERM)
}

// The last part of a name that is "." or ".." names no entry of a directory to make, remove or move: the kernel says so once it has found the directory before it.
func TestNamesThatAreDots(t *testing.T) {
	v, b := tmpfsVFS(t, false)
	user := creds(1000, 1000)
	mustMem(t, b.Mkdir("/d", 0o755, 1000, 1000))
	mustFile(t, b, "/f", 0o644, 1000, 1000)
	for _, tc := range []struct {
		op   layerOp
		want syscall.Errno
	}{
		{layerOp{kind: opMkdir, path: "/mnt/d/."}, syscall.EEXIST},
		{layerOp{kind: opMknod, path: "/mnt/d/.."}, syscall.EEXIST},
		{layerOp{kind: opSymlink, path: "/mnt/d/./", target: "x"}, syscall.EEXIST},
		{layerOp{kind: opLink, path: "/mnt/f", path2: "/mnt/d/."}, syscall.EEXIST},
		{layerOp{kind: opUnlink, path: "/mnt/d/."}, syscall.EISDIR},
		{layerOp{kind: opRmdir, path: "/mnt/d/."}, syscall.EINVAL},
		{layerOp{kind: opRmdir, path: "/mnt/d/.."}, syscall.ENOTEMPTY},
		{layerOp{kind: opRename, path: "/mnt/d/.", path2: "/mnt/x"}, syscall.EBUSY},
		{layerOp{kind: opRename, path: "/mnt/f", path2: "/mnt/d/.."}, syscall.EBUSY},
		{layerOp{kind: opRmdir, path: "/mnt/nowhere/."}, syscall.ENOENT}, // the directory before it is looked for first
		{layerOp{kind: opRmdir, path: "/mnt/f/."}, syscall.ENOTDIR},
	} {
		do(t, v, user, tc.op, tc.want)
	}
	if _, err := b.Lstat("/d"); err != nil {
		t.Errorf("/d after a removal of d/. : %v", err)
	}
}

// A write, a truncate and a change of owner take the setuid bit of a file from one who may not keep it, and the setgid bit if the group may execute the file; a setgid file that it may not is a mark for locking, which is left.
func TestSetIDBitsAreTakenAway(t *testing.T) {
	v, b := tmpfsVFS(t, false)
	owner, root := creds(1000, 1000), creds(0, 0)
	for name, mode := range map[string]uint32{"/su": 0o4755, "/sg": 0o2755, "/mark": 0o2644} {
		mustFile(t, b, name, mode, 1000, 1000)
	}
	do(t, v, owner, layerOp{kind: opChown, path: "/mnt/su", follow: true, uid: ^uint32(0), gid: ^uint32(0)}, 0)
	do(t, v, owner, layerOp{kind: opChown, path: "/mnt/sg", follow: true, uid: ^uint32(0), gid: ^uint32(0)}, 0)
	do(t, v, owner, layerOp{kind: opChown, path: "/mnt/mark", follow: true, uid: ^uint32(0), gid: ^uint32(0)}, 0)
	for name, want := range map[string]uint32{"/su": 0o755, "/sg": 0o755, "/mark": 0o2644} {
		if info, _ := b.Lstat(name); info.Mode&0o7777 != want {
			t.Errorf("%s after a chown that names no one: %#o, want %#o", name, info.Mode&0o7777, want)
		}
	}
	mustFile(t, b, "/t", 0o4755, 1000, 1000)
	do(t, v, owner, layerOp{kind: opTruncate, path: "/mnt/t", follow: true, length: 1}, 0)
	if info, _ := b.Lstat("/t"); info.Mode&0o7777 != 0o755 {
		t.Errorf("/t after a truncate by its owner: %#o, want 0755", info.Mode&0o7777)
	}
	mustFile(t, b, "/kept", 0o4755, 0, 0)
	do(t, v, root, layerOp{kind: opTruncate, path: "/mnt/kept", follow: true, length: 1}, 0)
	if info, _ := b.Lstat("/kept"); info.Mode&0o7777 != 0o4755 {
		t.Errorf("/kept after a truncate by root: %#o, want the setuid bit kept (CAP_FSETID)", info.Mode&0o7777)
	}
	// a write is not seen, so it is the open that does it
	mustFile(t, b, "/w", 0o4755, 1000, 1000)
	e, err := v.Resolve("/mnt/w", owner)
	if err != nil {
		t.Fatal(err)
	}
	dropSetID(v, creds(1000, 1000), e)
	if info, _ := b.Lstat("/w"); info.Mode&0o7777 != 0o755 {
		t.Errorf("/w opened to write by its owner: %#o, want 0755", info.Mode&0o7777)
	}
	mustFile(t, b, "/rw", 0o4755, 0, 0)
	e, _ = v.Resolve("/mnt/rw", root)
	dropSetID(v, root, e)
	if info, _ := b.Lstat("/rw"); info.Mode&0o7777 != 0o4755 {
		t.Errorf("/rw opened to write by root: %#o, want the setuid bit kept", info.Mode&0o7777)
	}
}

// The fractions of a utimens that are no fractions of a second are said to be so once the file is found, as the kernel does.
func TestTimesThatAreInvalid(t *testing.T) {
	v, b := tmpfsVFS(t, false)
	owner := creds(1000, 1000)
	mustFile(t, b, "/f", 0o644, 1000, 1000)
	do(t, v, owner, layerOp{kind: opUtimens, path: "/mnt/f", follow: true, invalid: true}, syscall.EINVAL)
	do(t, v, owner, layerOp{kind: opUtimens, path: "/mnt/nowhere", follow: true, invalid: true}, syscall.ENOENT)
}
