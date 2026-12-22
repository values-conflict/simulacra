package mem

import (
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/internal/scaling"
	"golang.org/x/sys/unix"
)

// clock is a clock that moves by a second each time it is read.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { c.t = c.t.Add(time.Second); return c.t }

func newBackend(t *testing.T, opts Options) *Backend {
	t.Helper()
	if opts.Now == nil {
		opts.Now = (&clock{t: time.Unix(1000, 0)}).now
	}
	b, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() }) //nolint:errcheck // checked where it matters
	return b
}

func is(t *testing.T, err error, want syscall.Errno) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("error = %v, want %v", err, want)
	}
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, h *Handle, off int64, data string) {
	t.Helper()
	n, err := h.WriteAt([]byte(data), off)
	if err != nil || n != len(data) {
		t.Fatalf("WriteAt(%q, %d) = %d, %v", data, off, n, err)
	}
}

func read(t *testing.T, h *Handle, off int64, size int) string {
	t.Helper()
	buf := make([]byte, size)
	n, err := h.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	return string(buf[:n])
}

func create(t *testing.T, b *Backend, p string) *Handle {
	t.Helper()
	h, created, err := b.Create(p, 0o644, 1000, 1000, true)
	if err != nil || !created {
		t.Fatalf("Create(%s) = %v, %v", p, created, err)
	}
	return h
}

func TestNew(t *testing.T) {
	if _, err := New(Options{Limit: -1}); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("New with a negative limit = %v, want EINVAL", err)
	}
	b := newBackend(t, Options{})
	root, err := b.Lstat("/")
	ok(t, err)
	if !root.IsDir() || root.Mode != unix.S_IFDIR|0o1777 || root.Nlink != 2 || root.UID != 0 || root.GID != 0 {
		t.Errorf("default root = %+v, want a directory 01777, two links, root's", root)
	}
	b = newBackend(t, Options{Mode: 0o700, UID: 5, GID: 6})
	if root, _ = b.Lstat("/"); root.Mode != unix.S_IFDIR|0o700 || root.UID != 5 || root.GID != 6 {
		t.Errorf("root = %+v, want mode 0700 owned 5:6", root)
	}
	// the real clock when none is given
	b, err = New(Options{})
	ok(t, err)
	if root, _ = b.Lstat("/"); root.Mtime.IsZero() {
		t.Error("root has no time")
	}
}

func TestPathsAreCheckedBeforeAnythingElse(t *testing.T) {
	b := newBackend(t, Options{})
	is(t, b.Mkdir("relative", 0o755, 0, 0), syscall.EINVAL)
	_, err := b.Lstat("relative")
	is(t, err, syscall.EINVAL)
	_, err = b.Lstat("/" + string(make([]byte, 256)))
	is(t, err, syscall.ENAMETOOLONG)
	// a path is cleaned: dots and doubled slashes are nothing, and ".." cannot leave the tree
	ok(t, b.Mkdir("/a", 0o755, 0, 0))
	if _, err := b.Lstat("//a/./../a/../../a"); err != nil {
		t.Errorf("Lstat of a path that cleans to /a = %v", err)
	}
}

func TestDirectories(t *testing.T) {
	b := newBackend(t, Options{})
	ok(t, b.Mkdir("/d", 0o755, 7, 8))
	ok(t, b.Mkdir("/d/z", 0o700, 0, 0))
	ok(t, b.Mkdir("/d/a", 0o700, 0, 0))
	is(t, b.Mkdir("/d", 0o755, 0, 0), syscall.EEXIST)
	is(t, b.Mkdir("/", 0o755, 0, 0), syscall.EEXIST)
	is(t, b.Mkdir("/missing/x", 0o755, 0, 0), syscall.ENOENT)
	h := create(t, b, "/f")
	h.Close()
	is(t, b.Mkdir("/f/x", 0o755, 0, 0), syscall.ENOTDIR)

	d, err := b.Lstat("/d")
	ok(t, err)
	if d.Mode != unix.S_IFDIR|0o755 || d.UID != 7 || d.GID != 8 || d.Nlink != 4 || d.Size != 4*direntSize {
		t.Errorf("/d = %+v, want 0755 owned 7:8, four links (two and one for each subdirectory), and four entries' worth of size", d)
	}
	if root, _ := b.Lstat("/"); root.Nlink != 3 {
		t.Errorf("root has %d links, want 3", root.Nlink)
	}
	entries, err := b.ReadDir("/d")
	ok(t, err)
	if len(entries) != 2 || entries[0].Name != "a" || entries[1].Name != "z" || entries[0].Info.Mode != unix.S_IFDIR|0o700 || entries[0].Info.Ino == 0 {
		t.Errorf("ReadDir = %+v, want a and z, in order, as directories", entries)
	}
	_, err = b.ReadDir("/f")
	is(t, err, syscall.ENOTDIR)
	_, err = b.ReadDir("/nowhere")
	is(t, err, syscall.ENOENT)
	_, err = b.Lstat("/f/below")
	is(t, err, syscall.ENOTDIR)
}

func TestSymlinksAndSpecialFiles(t *testing.T) {
	b := newBackend(t, Options{})
	ok(t, b.Symlink("/target/of/it", "/l", 3, 4))
	l, err := b.Lstat("/l")
	ok(t, err)
	if l.Mode != unix.S_IFLNK|0o777 || l.Size != int64(len("/target/of/it")) || l.UID != 3 || l.GID != 4 {
		t.Errorf("link = %+v", l)
	}
	if target, err := b.Readlink("/l"); err != nil || target != "/target/of/it" {
		t.Errorf("Readlink = %q, %v", target, err)
	}
	is(t, b.Symlink("", "/e", 0, 0), syscall.ENOENT)
	is(t, b.Symlink(string(make([]byte, pathMax)), "/e", 0, 0), syscall.ENAMETOOLONG)
	is(t, b.Symlink("x", "/l", 0, 0), syscall.EEXIST)
	_, err = b.Readlink("/")
	is(t, err, syscall.EINVAL)
	_, err = b.Readlink("/nowhere")
	is(t, err, syscall.ENOENT)
	// a symbolic link is not followed here: nothing is below it
	_, err = b.Lstat("/l/below")
	is(t, err, syscall.ENOTDIR)

	ok(t, b.Mknod("/fifo", unix.S_IFIFO|0o600, 0, 1, 2))
	ok(t, b.Mknod("/null", unix.S_IFCHR|0o666, 0x103, 0, 0))
	is(t, b.Mknod("/null", unix.S_IFCHR|0o666, 0x103, 0, 0), syscall.EEXIST)
	is(t, b.Mknod("/reg", unix.S_IFREG|0o666, 0, 0, 0), syscall.EINVAL)
	if c, _ := b.Lstat("/null"); c.Mode != unix.S_IFCHR|0o666 || c.Rdev != 0x103 || c.Size != 0 || c.Blocks != 0 {
		t.Errorf("/null = %+v", c)
	}
	_, err = b.Open("/fifo")
	is(t, err, syscall.ENXIO)
	_, _, err = b.Create("/fifo", 0o600, 0, 0, false)
	is(t, err, syscall.ENXIO)
}

func TestCreateOpenAndTheData(t *testing.T) {
	b := newBackend(t, Options{})
	h := create(t, b, "/f")
	if info, err := h.Info(); err != nil || info.Mode != unix.S_IFREG|0o644 || info.UID != 1000 || info.Size != 0 || info.Blocks != 0 {
		t.Errorf("new file = %+v, %v", info, err)
	}
	// nothing was written, so no anonymous file has been made, and reads of nothing are at the end
	if h.n.file != nil {
		t.Error("an empty file holds an anonymous file")
	}
	if n, err := h.ReadAt(make([]byte, 4), 0); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("ReadAt of an empty file = %d, %v", n, err)
	}
	write(t, h, 0, "hello world")
	if got := read(t, h, 6, 5); got != "world" {
		t.Errorf("read %q, want world", got)
	}
	// a read that runs past the end is short, with EOF; one wholly past it reads nothing; one of nothing is nil
	buf := make([]byte, 20)
	if n, err := h.ReadAt(buf, 6); n != 5 || !errors.Is(err, io.EOF) {
		t.Errorf("ReadAt past the end = %d, %v", n, err)
	}
	if n, err := h.ReadAt(buf, 11); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("ReadAt at the end = %d, %v", n, err)
	}
	if n, err := h.ReadAt(nil, 100); n != 0 || err != nil {
		t.Errorf("ReadAt of nothing = %d, %v", n, err)
	}
	if _, err := h.ReadAt(buf, -1); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("ReadAt at a negative offset = %v", err)
	}
	if _, err := h.WriteAt(buf, -1); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("WriteAt at a negative offset = %v", err)
	}
	if n, err := h.WriteAt(nil, 5); n != 0 || err != nil {
		t.Errorf("WriteAt of nothing = %d, %v", n, err)
	}
	// a write past the end leaves a hole that reads as zeros
	write(t, h, 14, "!")
	if got := read(t, h, 11, 4); got != "\x00\x00\x00!" {
		t.Errorf("read %q across a hole", got)
	}
	if info, _ := h.Info(); info.Size != 15 || info.Blocks != 8 {
		t.Errorf("size %d, blocks %d, want 15 bytes in one page of 8 blocks", info.Size, info.Blocks)
	}

	// the same file by its name, once the first handle is closed
	ok(t, h.Close())
	h2, err := b.Open("/f")
	ok(t, err)
	if got := read(t, h2, 0, 5); got != "hello" {
		t.Errorf("reopened: read %q", got)
	}
	h3, created, err := b.Create("/f", 0o600, 0, 0, false)
	if err != nil || created {
		t.Errorf("Create of what is there = %v, %v, want it opened as it is", created, err)
	}
	if info, _ := h3.Info(); info.Mode != unix.S_IFREG|0o644 {
		t.Errorf("Create of what is there changed it: %+v", info)
	}
	_, _, err = b.Create("/f", 0o600, 0, 0, true)
	is(t, err, syscall.EEXIST)
	ok(t, h2.Close())
	ok(t, h3.Close())

	_, _, err = b.Create("/", 0o600, 0, 0, false)
	is(t, err, syscall.EISDIR)
	ok(t, b.Mkdir("/d", 0o755, 0, 0))
	_, _, err = b.Create("/d", 0o600, 0, 0, false)
	is(t, err, syscall.EISDIR)
	_, err = b.Open("/d")
	is(t, err, syscall.EISDIR)
	_, err = b.Open("/nowhere")
	is(t, err, syscall.ENOENT)
	_, _, err = b.Create("/nowhere/f", 0o600, 0, 0, false)
	is(t, err, syscall.ENOENT)
}

func TestTruncate(t *testing.T) {
	b := newBackend(t, Options{})
	h := create(t, b, "/f")
	defer h.Close()
	ok(t, h.Truncate(0)) // of nothing, to nothing
	ok(t, h.Truncate(10))
	if got := read(t, h, 0, 10); got != "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" {
		t.Errorf("a file grown by truncation reads %q", got)
	}
	write(t, h, 0, "abcdefghij")
	ok(t, h.Truncate(3))
	if got := read(t, h, 0, 10); got != "abc" {
		t.Errorf("after shrinking, read %q", got)
	}
	ok(t, h.Truncate(3)) // to what it is
	ok(t, h.Truncate(0))
	if info, _ := h.Info(); info.Size != 0 {
		t.Errorf("size %d after truncating to 0", info.Size)
	}
	is(t, h.Truncate(-1), syscall.EINVAL)
	ok(t, b.Truncate("/f", 4))
	is(t, b.Truncate("/nowhere", 4), syscall.ENOENT)
	if used, _ := b.Usage(); used != 4 {
		t.Errorf("used %d, want 4", used)
	}
}

func TestFdIsTheAnonymousFilesAndMapsTheData(t *testing.T) {
	b := newBackend(t, Options{})
	h := create(t, b, "/f")
	defer h.Close()
	write(t, h, 0, "mapped!")
	fd, err := h.Fd()
	ok(t, err)
	mem, err := unix.Mmap(int(fd), 0, 7, unix.PROT_READ, unix.MAP_SHARED)
	ok(t, err)
	defer unix.Munmap(mem) //nolint:errcheck
	if string(mem) != "mapped!" {
		t.Errorf("mapped %q", mem)
	}
	// an empty file has its anonymous file made when its descriptor is asked for
	empty := create(t, b, "/e")
	defer empty.Close()
	if _, err := empty.Fd(); err != nil || empty.n.file == nil {
		t.Errorf("Fd of an empty file = %v, and its file is %v", err, empty.n.file)
	}
}

func TestSizeLimit(t *testing.T) {
	b := newBackend(t, Options{Limit: 10})
	h := create(t, b, "/f")
	defer h.Close()
	write(t, h, 0, "12345678")
	// what fits of a write that does not is written, with ENOSPC
	if n, err := h.WriteAt([]byte("abcde"), 6); n != 4 || !errors.Is(err, syscall.ENOSPC) {
		t.Errorf("WriteAt over the limit = %d, %v, want 4 and ENOSPC", n, err)
	}
	if got := read(t, h, 0, 20); got != "123456abcd" {
		t.Errorf("file holds %q", got)
	}
	if used, limit := b.Usage(); used != 10 || limit != 10 {
		t.Errorf("usage %d of %d", used, limit)
	}
	// a full file can still be written in place, but not grown
	write(t, h, 0, "XY")
	if n, err := h.WriteAt([]byte("z"), 10); n != 0 || !errors.Is(err, syscall.ENOSPC) {
		t.Errorf("WriteAt at the end of a full file = %d, %v", n, err)
	}
	if n, err := h.WriteAt([]byte("zz"), 9); n != 1 || !errors.Is(err, syscall.ENOSPC) {
		t.Errorf("WriteAt across the end of a full file = %d, %v", n, err)
	}
	// a write that leaves a hole counts the hole, and one whose data cannot reach under the limit writes nothing
	h2 := create(t, b, "/g")
	defer h2.Close()
	if n, err := h2.WriteAt([]byte("x"), 5); n != 0 || !errors.Is(err, syscall.ENOSPC) {
		t.Errorf("WriteAt past the room = %d, %v", n, err)
	}
	is(t, h2.Truncate(1), syscall.ENOSPC)
	// freeing space makes room
	ok(t, b.Unlink("/f"))
	ok(t, h.Close())
	if used, _ := b.Usage(); used != 0 {
		t.Errorf("used %d after the only file was removed and closed", used)
	}
	ok(t, h2.Truncate(10))
	is(t, h2.Truncate(11), syscall.ENOSPC)
}

func TestUnlinkRmdir(t *testing.T) {
	b := newBackend(t, Options{})
	ok(t, b.Mkdir("/d", 0o755, 0, 0))
	ok(t, b.Mkdir("/d/sub", 0o755, 0, 0))
	h := create(t, b, "/d/f")
	h.Close()
	is(t, b.Unlink("/d"), syscall.EISDIR)
	is(t, b.Unlink("/"), syscall.EISDIR)
	is(t, b.Unlink("/d/nowhere"), syscall.ENOENT)
	is(t, b.Unlink("/nowhere/x"), syscall.ENOENT)
	is(t, b.Rmdir("/d"), syscall.ENOTEMPTY)
	is(t, b.Rmdir("/d/f"), syscall.ENOTDIR)
	is(t, b.Rmdir("/"), syscall.EBUSY)
	is(t, b.Rmdir("/d/nowhere"), syscall.ENOENT)
	is(t, b.Rmdir("/nowhere/x"), syscall.ENOENT)
	ok(t, b.Unlink("/d/f"))
	ok(t, b.Rmdir("/d/sub"))
	if d, _ := b.Lstat("/d"); d.Nlink != 2 {
		t.Errorf("/d has %d links after its subdirectory went, want 2", d.Nlink)
	}
	ok(t, b.Rmdir("/d"))
	_, err := b.Lstat("/d")
	is(t, err, syscall.ENOENT)
}

func TestAnUnlinkedFileLivesWhileItIsOpen(t *testing.T) {
	b := newBackend(t, Options{})
	h := create(t, b, "/f")
	write(t, h, 0, "still here")
	ok(t, b.Unlink("/f"))
	if info, _ := h.Info(); info.Nlink != 0 || info.Size != 10 {
		t.Errorf("unlinked file = %+v, want no links and its size", info)
	}
	if got := read(t, h, 0, 10); got != "still here" {
		t.Errorf("read %q", got)
	}
	if used, _ := b.Usage(); used != 10 {
		t.Errorf("used %d while it is open, want 10", used)
	}
	// no name is left to link it by
	is(t, b.Link("/f", "/g"), syscall.ENOENT)
	ok(t, h.Close())
	if used, _ := b.Usage(); used != 0 {
		t.Errorf("used %d after the close, want 0", used)
	}
	is(t, h.Close(), syscall.EBADF)
	_, err := h.Info()
	is(t, err, syscall.EBADF)
	_, err = h.ReadAt(make([]byte, 1), 0)
	is(t, err, syscall.EBADF)
	_, err = h.WriteAt([]byte("x"), 0)
	is(t, err, syscall.EBADF)
	is(t, h.Truncate(0), syscall.EBADF)
	_, err = h.Fd()
	is(t, err, syscall.EBADF)
}

func TestLink(t *testing.T) {
	b := newBackend(t, Options{})
	h := create(t, b, "/f")
	write(t, h, 0, "shared")
	ok(t, b.Link("/f", "/g"))
	f, _ := b.Lstat("/f")
	g, _ := b.Lstat("/g")
	if f.Ino != g.Ino || f.Nlink != 2 {
		t.Errorf("/f = %+v, /g = %+v, want one inode with two links", f, g)
	}
	ok(t, b.Unlink("/f"))
	h2, err := b.Open("/g")
	ok(t, err)
	if got := read(t, h2, 0, 6); got != "shared" {
		t.Errorf("the other name reads %q", got)
	}
	ok(t, h.Close())
	ok(t, h2.Close())
	ok(t, b.Mkdir("/d", 0o755, 0, 0))
	is(t, b.Link("/d", "/d2"), syscall.EPERM)
	is(t, b.Link("/g", "/g"), syscall.EEXIST)
	is(t, b.Link("/nowhere", "/x"), syscall.ENOENT)
	is(t, b.Link("/g", "/nowhere/x"), syscall.ENOENT)
	is(t, b.Link("/g", "/"), syscall.EEXIST)
}

func TestRename(t *testing.T) {
	b := newBackend(t, Options{})
	ok(t, b.Mkdir("/a", 0o755, 0, 0))
	ok(t, b.Mkdir("/b", 0o755, 0, 0))
	ok(t, b.Mkdir("/a/sub", 0o755, 0, 0))
	h := create(t, b, "/a/f")
	write(t, h, 0, "data")
	h.Close()

	// a file moves, and its data with it
	ok(t, b.Rename("/a/f", "/b/g", 0))
	_, err := b.Lstat("/a/f")
	is(t, err, syscall.ENOENT)
	h, err = b.Open("/b/g")
	ok(t, err)
	if got := read(t, h, 0, 4); got != "data" {
		t.Errorf("moved file reads %q", got)
	}
	h.Close()

	// a directory moves between parents, and the links follow it
	ok(t, b.Rename("/a/sub", "/b/sub", 0))
	if a, _ := b.Lstat("/a"); a.Nlink != 2 {
		t.Errorf("/a has %d links after its subdirectory left, want 2", a.Nlink)
	}
	if d, _ := b.Lstat("/b"); d.Nlink != 3 {
		t.Errorf("/b has %d links after one arrived, want 3", d.Nlink)
	}
	// ... and within one, with no change of links
	ok(t, b.Rename("/b/sub", "/b/renamed", 0))
	if d, _ := b.Lstat("/b"); d.Nlink != 3 {
		t.Errorf("/b has %d links after a rename within it, want 3", d.Nlink)
	}

	// the same name, and two names of one file, are no change
	ok(t, b.Rename("/b/g", "/b/g", 0))
	ok(t, b.Link("/b/g", "/b/h"))
	ok(t, b.Rename("/b/g", "/b/h", 0))
	if _, err := b.Lstat("/b/g"); err != nil {
		t.Errorf("a rename onto another name of the same file removed %v", err)
	}

	// a file replaces a file, and a directory an empty one, but not a different kind or a full one
	h = create(t, b, "/b/other")
	write(t, h, 0, "x")
	h.Close()
	ok(t, b.Rename("/b/other", "/b/g", 0))
	if used, _ := b.Usage(); used != 5 {
		t.Errorf("used %d after one file replaced a name of another, want both held: 5", used)
	}
	ok(t, b.Unlink("/b/h")) // the last name of the replaced file
	if used, _ := b.Usage(); used != 1 {
		t.Errorf("used %d after the replaced file lost its last name, want 1", used)
	}
	ok(t, b.Mkdir("/b/empty", 0o755, 0, 0))
	ok(t, b.Mkdir("/b/full", 0o755, 0, 0))
	ok(t, b.Mkdir("/b/full/x", 0o755, 0, 0))
	ok(t, b.Mkdir("/b/d1", 0o755, 0, 0))
	is(t, b.Rename("/b/d1", "/b/g", 0), syscall.ENOTDIR)
	is(t, b.Rename("/b/g", "/b/d1", 0), syscall.EISDIR)
	is(t, b.Rename("/b/d1", "/b/full", 0), syscall.ENOTEMPTY)
	before, _ := b.Lstat("/b")
	ok(t, b.Rename("/b/d1", "/b/empty", 0))
	if after, _ := b.Lstat("/b"); after.Nlink != before.Nlink-1 {
		t.Errorf("/b has %d links after a directory replaced one, was %d", after.Nlink, before.Nlink)
	}

	// into itself, and the rest of what cannot be
	is(t, b.Rename("/b", "/b/renamed/inside", 0), syscall.EINVAL)
	is(t, b.Rename("/b", "/b/x", 0), syscall.EINVAL)
	is(t, b.Rename("/", "/x", 0), syscall.EBUSY)
	is(t, b.Rename("/b/g", "/", 0), syscall.EBUSY)
	is(t, b.Rename("/nowhere", "/x", 0), syscall.ENOENT)
	is(t, b.Rename("/nowhere/x", "/x", 0), syscall.ENOENT)
	is(t, b.Rename("/b/g", "/nowhere/x", 0), syscall.ENOENT)
	is(t, b.Rename("/b/g", "/b/h", 1<<5), syscall.EINVAL)
	is(t, b.Rename("/b/g", "/b/h", RenameNoReplace|RenameExchange), syscall.EINVAL)
}

func TestRenameFlags(t *testing.T) {
	b := newBackend(t, Options{})
	for _, name := range []string{"/f", "/g"} {
		h := create(t, b, name)
		write(t, h, 0, name)
		h.Close()
	}
	ok(t, b.Mkdir("/d", 0o755, 0, 0))
	ok(t, b.Mkdir("/d/inner", 0o755, 0, 0))
	ok(t, b.Mkdir("/e", 0o755, 0, 0))

	is(t, b.Rename("/f", "/g", RenameNoReplace), syscall.EEXIST)
	ok(t, b.Rename("/f", "/free", RenameNoReplace))

	// an exchange swaps two names, of any kinds
	ok(t, b.Rename("/free", "/g", RenameExchange))
	h, _ := b.Open("/g")
	if got := read(t, h, 0, 8); got != "/f" {
		t.Errorf("/g reads %q after the exchange, want /f", got)
	}
	h.Close()
	ok(t, b.Rename("/g", "/g", RenameExchange)) // with itself
	ok(t, b.Rename("/d", "/g", RenameExchange)) // a directory with a file
	if g, _ := b.Lstat("/g"); !g.IsDir() {
		t.Errorf("/g = %+v, want the directory", g)
	}
	// ... and directories between parents keep their links
	ok(t, b.Rename("/g/inner", "/e", RenameExchange))
	if g, _ := b.Lstat("/g"); g.Nlink != 3 {
		t.Errorf("/g has %d links after exchanging one subdirectory for another, want 3", g.Nlink)
	}
	is(t, b.Rename("/nowhere", "/g", RenameExchange), syscall.ENOENT)
	is(t, b.Rename("/g", "/nowhere", RenameExchange), syscall.ENOENT)
	is(t, b.Rename("/g", "/g/inner", RenameExchange), syscall.EINVAL)
	is(t, b.Rename("/g/inner", "/g", RenameExchange), syscall.EINVAL)
}

func TestAttributesAndTimes(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	b := newBackend(t, Options{Now: c.now})
	h := create(t, b, "/f")
	defer h.Close()
	created, _ := b.Lstat("/f")

	ok(t, b.Chmod("/f", 0o4755))
	f, _ := b.Lstat("/f")
	if f.Mode != unix.S_IFREG|0o4755 || !f.Ctime.After(created.Ctime) || !f.Mtime.Equal(created.Mtime) {
		t.Errorf("after chmod: %+v (was %+v); the mode changes, and the ctime but not the mtime", f, created)
	}
	ok(t, b.Chown("/f", 5, ^uint32(0)))
	ok(t, b.Chown("/f", ^uint32(0), 6))
	if f, _ = b.Lstat("/f"); f.UID != 5 || f.GID != 6 {
		t.Errorf("owner %d:%d, want 5:6", f.UID, f.GID)
	}
	at, mt := time.Unix(50, 0), time.Unix(60, 0)
	ok(t, b.Utimens("/f", &at, &mt))
	if f, _ = b.Lstat("/f"); !f.Atime.Equal(at) || !f.Mtime.Equal(mt) {
		t.Errorf("times %v, %v, want %v, %v", f.Atime, f.Mtime, at, mt)
	}
	ok(t, b.Utimens("/f", nil, nil))
	if g, _ := b.Lstat("/f"); !g.Atime.Equal(at) || !g.Mtime.Equal(mt) {
		t.Errorf("Utimens of nothing changed the times: %+v", g)
	}
	write(t, h, 0, "x")
	if f, _ = b.Lstat("/f"); !f.Mtime.After(mt) {
		t.Errorf("a write left the mtime at %v", f.Mtime)
	}
	before, _ := b.Lstat("/f")
	read(t, h, 0, 1)
	if after, _ := b.Lstat("/f"); !after.Atime.After(before.Atime) {
		t.Error("a read left the atime")
	}
	ok(t, b.Symlink("/f", "/l", 0, 0))
	beforeLink, _ := b.Lstat("/l")
	b.Readlink("/l") //nolint:errcheck
	if afterLink, _ := b.Lstat("/l"); !afterLink.Atime.After(beforeLink.Atime) {
		t.Error("Readlink left the atime")
	}
	for _, err := range []error{b.Chmod("/nowhere", 0), b.Chown("/nowhere", 0, 0), b.Utimens("/nowhere", nil, nil)} {
		is(t, err, syscall.ENOENT)
	}
}

func TestExtendedAttributes(t *testing.T) {
	b := newBackend(t, Options{})
	ok(t, b.Mkdir("/d", 0o755, 0, 0))
	ok(t, b.Setxattr("/d", "user.b", []byte("two"), 0))
	ok(t, b.Setxattr("/d", "user.a", []byte("one"), XattrCreate))
	is(t, b.Setxattr("/d", "user.a", []byte("x"), XattrCreate), syscall.EEXIST)
	is(t, b.Setxattr("/d", "user.none", []byte("x"), XattrReplace), syscall.ENODATA)
	ok(t, b.Setxattr("/d", "user.a", []byte("uno"), XattrReplace))
	if v, err := b.Getxattr("/d", "user.a"); err != nil || string(v) != "uno" {
		t.Errorf("Getxattr = %q, %v", v, err)
	}
	if names, err := b.Listxattr("/d"); err != nil || len(names) != 2 || names[0] != "user.a" || names[1] != "user.b" {
		t.Errorf("Listxattr = %v, %v", names, err)
	}
	ok(t, b.Removexattr("/d", "user.a"))
	_, err := b.Getxattr("/d", "user.a")
	is(t, err, syscall.ENODATA)
	is(t, b.Removexattr("/d", "user.a"), syscall.ENODATA)
	is(t, b.Setxattr("/d", "", nil, 0), syscall.ERANGE)
	is(t, b.Setxattr("/d", string(make([]byte, 256)), nil, 0), syscall.ERANGE)
	is(t, b.Setxattr("/d", "user.big", make([]byte, xattrSizeMax+1), 0), syscall.E2BIG)
	// the value is a copy, both ways
	v, _ := b.Getxattr("/d", "user.b")
	v[0] = 'X'
	if v2, _ := b.Getxattr("/d", "user.b"); string(v2) != "two" {
		t.Errorf("a changed copy changed the attribute: %q", v2)
	}
	_, err = b.Getxattr("/nowhere", "user.a")
	is(t, err, syscall.ENOENT)
	_, err = b.Listxattr("/nowhere")
	is(t, err, syscall.ENOENT)
	is(t, b.Setxattr("/nowhere", "user.a", nil, 0), syscall.ENOENT)
	is(t, b.Removexattr("/nowhere", "user.a"), syscall.ENOENT)
}

// fakeFile is an anonymous file that can be made to fail.
type fakeFile struct {
	File
	closeErr, truncateErr error
}

func (f *fakeFile) Truncate(size int64) error {
	if f.truncateErr != nil {
		return f.truncateErr
	}
	return f.File.Truncate(size)
}

func (f *fakeFile) Close() error { f.File.Close(); return f.closeErr } //nolint:errcheck

func TestWhenTheAnonymousFileCannotBeMade(t *testing.T) {
	broken := errors.New("no more descriptors")
	b := newBackend(t, Options{NewFile: func() (File, error) { return nil, broken }})
	h := create(t, b, "/f")
	defer h.Close()
	if _, err := h.WriteAt([]byte("x"), 0); !errors.Is(err, broken) {
		t.Errorf("WriteAt = %v, want the failure", err)
	}
	if err := h.Truncate(5); !errors.Is(err, broken) {
		t.Errorf("Truncate = %v, want the failure", err)
	}
	if _, err := h.Fd(); !errors.Is(err, broken) {
		t.Errorf("Fd = %v, want the failure", err)
	}
	if info, _ := h.Info(); info.Size != 0 {
		t.Errorf("size %d after failures", info.Size)
	}
	if used, _ := b.Usage(); used != 0 {
		t.Errorf("used %d after failures", used)
	}
	// shrinking a file with nothing to shrink is no use of one
	ok(t, h.Truncate(0))
}

func TestClose(t *testing.T) {
	var fakes []*fakeFile
	b, err := New(Options{NewFile: func() (File, error) {
		f, err := newMemFile()
		if err != nil {
			return nil, err
		}
		fake := &fakeFile{File: f}
		fakes = append(fakes, fake)
		return fake, nil
	}})
	ok(t, err)
	ok(t, b.Mkdir("/d", 0o755, 0, 0))
	h := create(t, b, "/d/f")
	write(t, h, 0, "x")
	h2 := create(t, b, "/g")
	write(t, h2, 0, "y")
	fakes[0].closeErr = errors.New("close failed")
	if err := b.Close(); err == nil {
		t.Error("Close did not report a file that would not close")
	}
	if err := b.Close(); err != nil {
		t.Errorf("a second Close = %v", err)
	}
	if used, _ := b.Usage(); used != 0 {
		t.Errorf("used %d after Close", used)
	}
	_, err = h.ReadAt(make([]byte, 1), 0)
	is(t, err, syscall.EBADF)
}

func TestReleasingAnUnlinkedFileClosesItsAnonymousFile(t *testing.T) {
	var made []*fakeFile
	b := newBackend(t, Options{NewFile: func() (File, error) {
		f, err := newMemFile()
		if err != nil {
			return nil, err
		}
		fake := &fakeFile{File: f, closeErr: errors.New("ignored: nothing can be done about it")}
		made = append(made, fake)
		return fake, nil
	}})
	h := create(t, b, "/f")
	write(t, h, 0, "x")
	ok(t, b.Unlink("/f"))
	ok(t, h.Close())
	if len(made) != 1 || made[0].File.(interface{ Fd() uintptr }).Fd() == 0 {
		t.Fatalf("made %d files", len(made))
	}
	// its descriptor is closed: using it fails
	if _, err := made[0].File.WriteAt([]byte("x"), 0); err == nil {
		t.Error("the anonymous file of a released file is still open")
	}
}

func TestWhenTheAnonymousFileCannotBeTruncated(t *testing.T) {
	broken := errors.New("truncate failed")
	b := newBackend(t, Options{NewFile: func() (File, error) {
		f, err := newMemFile()
		if err != nil {
			return nil, err
		}
		return &fakeFile{File: f, truncateErr: broken}, nil
	}})
	h := create(t, b, "/f")
	defer h.Close()
	if err := h.Truncate(5); !errors.Is(err, broken) {
		t.Errorf("Truncate = %v, want the failure", err)
	}
	if info, _ := h.Info(); info.Size != 0 {
		t.Errorf("size %d after a failed truncation", info.Size)
	}
	if used, _ := b.Usage(); used != 0 {
		t.Errorf("used %d after a failed truncation", used)
	}
}

// A guest writes through the descriptor it was handed, and the backend is not told: it asks the file.
func TestWhatADescriptorChangesIsNoticed(t *testing.T) {
	b := newBackend(t, Options{Limit: 100})
	h := create(t, b, "/f")
	defer h.Close()
	write(t, h, 0, "abc")
	before, _ := b.Lstat("/f")
	fd, err := h.Fd()
	ok(t, err)
	time.Sleep(20 * time.Millisecond) // the kernel's clock for file times ticks coarsely
	if _, err := unix.Pwrite(int(fd), []byte("defgh"), 3); err != nil {
		t.Fatal(err)
	}
	after, err := b.Lstat("/f")
	ok(t, err)
	if after.Size != 8 || !after.Mtime.After(before.Mtime) {
		t.Errorf("after a write through the descriptor: size %d, mtime %v (was %v), want 8 and later", after.Size, after.Mtime, before.Mtime)
	}
	if used, _ := b.Usage(); used != 8 {
		t.Errorf("used %d, want 8", used)
	}
	if err := unix.Ftruncate(int(fd), 2); err != nil {
		t.Fatal(err)
	}
	if info, _ := h.Info(); info.Size != 2 {
		t.Errorf("size %d after a truncation through the descriptor, want 2", info.Size)
	}
	if used, _ := b.Usage(); used != 2 {
		t.Errorf("used %d, want 2", used)
	}
	// a file the kernel cannot be asked about keeps what the backend had
	broken := newBackend(t, Options{NewFile: func() (File, error) {
		f, err := newMemFile()
		if err != nil {
			return nil, err
		}
		return &statFails{File: f}, nil
	}})
	g := create(t, broken, "/g")
	defer g.Close()
	write(t, g, 0, "xyz")
	if info, err := broken.Lstat("/g"); err != nil || info.Size != 3 {
		t.Errorf("Lstat with a file that cannot be asked = %+v, %v, want the size the backend had", info, err)
	}
}

type statFails struct{ File }

func (statFails) Stat() (os.FileInfo, error) { return nil, errors.New("no stat") }

// Times set on purpose are not undone by the file's own, which is of when it was last written: only a write after that is a change.
func TestExplicitTimesSurviveUntilTheFileIsWrittenAgain(t *testing.T) {
	b := newBackend(t, Options{})
	h := create(t, b, "/f")
	defer h.Close()
	write(t, h, 0, "x")
	old := time.Unix(1000, 0)
	ok(t, b.Utimens("/f", &old, &old))
	for i := 0; i < 2; i++ { // asked twice: the second is no change either
		if info, _ := b.Lstat("/f"); !info.Mtime.Equal(old) || !info.Atime.Equal(old) {
			t.Fatalf("times %v, %v after setting %v", info.Atime, info.Mtime, old)
		}
	}
	// a write through the descriptor after that is a change
	fd, _ := h.Fd()
	time.Sleep(20 * time.Millisecond)
	if _, err := unix.Pwrite(int(fd), []byte("y"), 0); err != nil {
		t.Fatal(err)
	}
	if info, _ := b.Lstat("/f"); !info.Mtime.After(old) {
		t.Errorf("mtime %v after a write through the descriptor, want later than %v", info.Mtime, old)
	}
}

// A deleted name is a node that stands for nothing: every operation treats it as absent, and only a listing and a stat say it is there, for the layer that reads the tree.
func TestWhiteouts(t *testing.T) {
	b := newBackend(t, Options{})
	mustFile(t, b, "/gone", 0o644, 0, 0)
	ok(t, b.Mkdir("/dir", 0o755, 0, 0))
	mustFile(t, b, "/dir/x", 0o644, 0, 0)

	ok(t, b.Whiteout("/gone", 1, 2)) // replaces a file
	if info, err := b.Lstat("/gone"); err != nil || !info.Whiteout {
		t.Errorf("Lstat of a deleted name = %+v, %v, want a whiteout", info, err)
	}
	ok(t, b.Whiteout("/gone", 1, 2)) // again: no change
	if used, _ := b.Usage(); used != 0 {
		t.Errorf("used %d, want the removed file's bytes gone", used)
	}
	ok(t, b.Whiteout("/never-there", 1, 2)) // of a name that only a layer below has
	is(t, b.Whiteout("/dir", 0, 0), syscall.ENOTEMPTY)
	is(t, b.Whiteout("/", 0, 0), syscall.EBUSY)
	is(t, b.Whiteout("/nowhere/x", 0, 0), syscall.ENOENT)

	entries, err := b.ReadDir("/")
	ok(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name)
		if e.Name == "gone" && !e.Info.Whiteout {
			t.Errorf("entry %+v is not marked as a whiteout", e)
		}
	}
	if len(names) != 3 || names[0] != "dir" || names[1] != "gone" || names[2] != "never-there" {
		t.Errorf("listing = %v, want the whiteouts in it", names)
	}
	if root, _ := b.Lstat("/"); root.Size != int64(direntSize*(1+2)) {
		t.Errorf("the root's size %d counts the deleted names", root.Size)
	}

	// nothing else sees them
	_, err = b.Open("/gone")
	is(t, err, syscall.ENOENT)
	_, err = b.Readlink("/gone")
	is(t, err, syscall.ENOENT)
	is(t, b.Unlink("/gone"), syscall.ENOENT)
	is(t, b.Rmdir("/gone"), syscall.ENOENT)
	is(t, b.Chmod("/gone", 0o600), syscall.ENOENT)
	is(t, b.Link("/gone", "/other"), syscall.ENOENT)
	is(t, b.Rename("/gone", "/other", 0), syscall.ENOENT)
	_, err = b.Lstat("/gone/below")
	is(t, err, syscall.ENOENT)

	// and what is made of the name replaces the whiteout, however it is made
	h, created, err := b.Create("/gone", 0o600, 3, 4, true)
	if err != nil || !created {
		t.Fatalf("Create over a whiteout = %v, %v", created, err)
	}
	h.Close()
	if info, _ := b.Lstat("/gone"); info.Whiteout || info.Mode != unix.S_IFREG|0o600 {
		t.Errorf("after creating: %+v", info)
	}
	ok(t, b.Mkdir("/never-there", 0o700, 0, 0))
	ok(t, b.Whiteout("/dir/x", 0, 0))
	ok(t, b.Whiteout("/also", 0, 0))
	mustFile(t, b, "/moving", 0o644, 0, 0)
	ok(t, b.Rename("/moving", "/also", 0)) // onto a whiteout
	ok(t, b.Symlink("t", "/dir/x", 0, 0))  // over one
	ok(t, b.Whiteout("/lnk", 0, 0))
	ok(t, b.Link("/gone", "/lnk"))
	ok(t, b.Whiteout("/special", 0, 0))
	ok(t, b.Mknod("/special", unix.S_IFIFO|0o600, 0, 0, 0))

	// a directory of nothing but deleted names can be removed, and is empty to rename onto
	ok(t, b.Mkdir("/hollow", 0o755, 0, 0))
	ok(t, b.Whiteout("/hollow/a", 0, 0))
	ok(t, b.Rmdir("/hollow"))
	ok(t, b.Mkdir("/hollow", 0o755, 0, 0))
	ok(t, b.Whiteout("/hollow/a", 0, 0))
	ok(t, b.Mkdir("/src", 0o755, 0, 0))
	ok(t, b.Rename("/src", "/hollow", 0))
}

func TestOpaqueDirectories(t *testing.T) {
	b := newBackend(t, Options{})
	ok(t, b.Mkdir("/d", 0o755, 0, 0))
	ok(t, b.SetOpaque("/d", true))
	if info, _ := b.Lstat("/d"); !info.Opaque {
		t.Errorf("%+v is not opaque", info)
	}
	ok(t, b.SetOpaque("/d", false))
	if info, _ := b.Lstat("/d"); info.Opaque {
		t.Errorf("%+v is still opaque", info)
	}
	mustFile(t, b, "/f", 0o644, 0, 0)
	is(t, b.SetOpaque("/f", true), syscall.ENOTDIR)
	is(t, b.SetOpaque("/nowhere", true), syscall.ENOENT)
}

func mustFile(t *testing.T, b *Backend, path string, perm, uid, gid uint32) {
	t.Helper()
	h, _, err := b.Create(path, perm, uid, gid, true)
	ok(t, err)
	h.Close()
}

func TestHeadroomAndSyncPath(t *testing.T) {
	b := newBackend(t, Options{})
	if b.Limited() || b.Headroom() != 0 {
		t.Errorf("a tree with no limit: Limited %t, Headroom %d", b.Limited(), b.Headroom())
	}
	b = newBackend(t, Options{Limit: 100})
	if !b.Limited() || b.Headroom() != 100 {
		t.Errorf("Limited %t, Headroom %d, want a limit of 100 with all of it free", b.Limited(), b.Headroom())
	}
	h := create(t, b, "/f")
	defer h.Close()
	write(t, h, 0, "0123456789")
	if b.Headroom() != 90 {
		t.Errorf("Headroom %d after 10 bytes, want 90", b.Headroom())
	}
	// a write through the descriptor is only known once the file is asked
	fd, _ := h.Fd()
	if _, err := unix.Pwrite(int(fd), make([]byte, 50), 10); err != nil {
		t.Fatal(err)
	}
	if b.Headroom() != 90 {
		t.Errorf("Headroom %d before the file is asked, want the old 90", b.Headroom())
	}
	if size, ok := b.SyncPath("/f"); !ok || size != 60 {
		t.Errorf("SyncPath = %d, %t, want 60", size, ok)
	}
	if b.Headroom() != 40 {
		t.Errorf("Headroom %d after the file was asked, want 40", b.Headroom())
	}
	ok(t, b.Mkdir("/d", 0o755, 0, 0))
	if _, found := b.SyncPath("/d"); found {
		t.Error("SyncPath found a directory")
	}
	if _, found := b.SyncPath("/nowhere"); found {
		t.Error("SyncPath found a missing name")
	}
	// a file over the limit leaves no room, and not less than none
	if _, err := unix.Pwrite(int(fd), make([]byte, 100), 60); err != nil {
		t.Fatal(err)
	}
	b.SyncPath("/f")
	if b.Headroom() != 0 {
		t.Errorf("Headroom %d over the limit, want 0", b.Headroom())
	}
}

func TestInodes(t *testing.T) {
	b := newBackend(t, Options{})
	if n := b.Inodes(); n != 1 {
		t.Errorf("Inodes = %d for an empty tree, want 1 (the root)", n)
	}
	ok(t, b.Mkdir("/d", 0o755, 0, 0))
	mustFile(t, b, "/d/a", 0o644, 0, 0)
	ok(t, b.Symlink("a", "/d/l", 0, 0))
	if n := b.Inodes(); n != 4 {
		t.Errorf("Inodes = %d, want 4: the root, a directory, a file and a link", n)
	}
	ok(t, b.Link("/d/a", "/d/b"))
	if n := b.Inodes(); n != 4 {
		t.Errorf("Inodes = %d with a second name for a file, want 4", n)
	}
	ok(t, b.Unlink("/d/a"))
	if n := b.Inodes(); n != 4 {
		t.Errorf("Inodes = %d with one name of the file left, want 4", n)
	}
	ok(t, b.Unlink("/d/b"))
	if n := b.Inodes(); n != 3 {
		t.Errorf("Inodes = %d with the file gone, want 3", n)
	}
	// a whiteout is a deleted name, and no file
	ok(t, b.Whiteout("/d/gone", 0, 0))
	if n := b.Inodes(); n != 3 {
		t.Errorf("Inodes = %d with a whiteout, want 3", n)
	}
}

// what a handle changes is the file, whatever name it has: none, once it is unlinked, or another one's, once it is moved and the name made again for something else
func TestHandleChangesTheFileItHolds(t *testing.T) {
	b := newBackend(t, Options{})
	h := create(t, b, "/f")
	defer h.Close()
	write(t, h, 0, "hello")
	ok(t, b.Unlink("/f"))
	other := create(t, b, "/f") // another file, with the name
	defer other.Close()
	before, err := b.Lstat("/f")
	if err != nil {
		t.Fatal(err)
	}

	ok(t, h.Chmod(0o640))
	ok(t, h.Chown(5, 6))
	atime, mtime := time.Unix(1_000_000_000, 0), time.Unix(1_100_000_000, 0)
	ok(t, h.Utimens(&atime, &mtime))
	ok(t, h.Setxattr("user.k", []byte("v"), 0))

	info, err := h.Info()
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode&0o7777 != 0o640 || info.UID != 5 || info.GID != 6 || !info.Atime.Equal(atime) || !info.Mtime.Equal(mtime) || info.Nlink != 0 || info.Size != 5 {
		t.Errorf("the held file: %+v", info)
	}
	if v, err := h.Getxattr("user.k"); err != nil || string(v) != "v" {
		t.Errorf("Getxattr = %q, %v", v, err)
	}
	if names, err := h.Listxattr(); err != nil || len(names) != 1 || names[0] != "user.k" {
		t.Errorf("Listxattr = %v, %v", names, err)
	}
	// the file that has the name has none of it
	if i, err := b.Lstat("/f"); err != nil || i.Mode != before.Mode || i.UID != before.UID || i.GID != before.GID || i.Size != 0 || !i.Mtime.Equal(before.Mtime) {
		t.Errorf("the file that has the name was changed: %+v, %v (was %+v)", i, err, before)
	}
	if _, err := b.Getxattr("/f", "user.k"); err != syscall.ENODATA {
		t.Errorf("Getxattr of the other file = %v, want ENODATA", err)
	}
	ok(t, h.Removexattr("user.k"))
	if err := h.Removexattr("user.k"); err != syscall.ENODATA {
		t.Errorf("Removexattr of what is not there = %v, want ENODATA", err)
	}
	// once it is closed, a handle changes nothing
	h2, err := b.Open("/f")
	if err != nil {
		t.Fatal(err)
	}
	h2.Close()
	if err := h2.Chmod(0o600); err != syscall.EBADF {
		t.Errorf("Chmod by a closed handle = %v, want EBADF", err)
	}
}

// a file with no name is made to be given one or not to, and lives as long as it is open
func TestCreateTempAndLinkHandle(t *testing.T) {
	b := newBackend(t, Options{Limit: 100})
	h, err := b.CreateTemp(0o600, 7, 8, true)
	if err != nil {
		t.Fatal(err)
	}
	write(t, h, 0, "0123456789")
	info, err := h.Info()
	if err != nil || info.Nlink != 0 || info.Mode != unix.S_IFREG|0o600 || info.UID != 7 || info.GID != 8 || info.Size != 10 {
		t.Fatalf("the file with no name: %+v, %v", info, err)
	}
	if n := b.Inodes(); n != 2 {
		t.Errorf("Inodes = %d, want the root and the file with no name, which a tmpfs counts", n)
	}
	if used, _ := b.Usage(); used != 10 {
		t.Errorf("Usage = %d, want the 10 bytes it holds", used)
	}
	ok(t, b.Mkdir("/d", 0o755, 0, 0))
	ok(t, b.LinkHandle(h, "/d/f"))
	if err := b.LinkHandle(h, "/d/g"); err != nil {
		t.Errorf("a second name for the file: %v", err) // it has one, so it is a file like any other
	}
	if err := b.LinkHandle(h, "/d/f"); err != syscall.EEXIST {
		t.Errorf("LinkHandle to a name that is taken = %v, want EEXIST", err)
	}
	if i, err := b.Lstat("/d/f"); err != nil || i.Nlink != 2 || i.Size != 10 {
		t.Errorf("the name given: %+v, %v", i, err)
	}
	h.Close()
	if i, err := b.Lstat("/d/g"); err != nil || i.Size != 10 {
		t.Errorf("the file after the handle was closed: %+v, %v", i, err)
	}

	// one made not to be given a name, and one that lost all of its
	e, err := b.CreateTemp(0o600, 0, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.LinkHandle(e, "/d/h"); err != syscall.ENOENT {
		t.Errorf("LinkHandle of a file not made to be linked = %v, want ENOENT", err)
	}
	e.Close()
	k := create(t, b, "/d/k")
	ok(t, b.Unlink("/d/k"))
	if err := b.LinkHandle(k, "/d/l"); err != syscall.ENOENT {
		t.Errorf("LinkHandle of an unlinked file = %v, want ENOENT", err)
	}
	k.Close()
	// closing the last handle of a file with no name gives its bytes back
	f, err := b.CreateTemp(0o600, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	write(t, f, 0, "abcde")
	if used, _ := b.Usage(); used != 15 {
		t.Errorf("Usage = %d, want 15 with the file open", used)
	}
	f.Close()
	if used, _ := b.Usage(); used != 10 {
		t.Errorf("Usage = %d, want 10 with it closed", used)
	}
}

// a tree with a limit of files is full when it has that many, which every way of making one says, and a name for what is there, or a deleted one, makes none
func TestMaxInodes(t *testing.T) {
	if _, err := New(Options{MaxInodes: -1}); err != syscall.EINVAL {
		t.Errorf("a negative limit of files: %v, want EINVAL", err)
	}
	b := newBackend(t, Options{MaxInodes: 3})
	if b.MaxInodes() != 3 {
		t.Errorf("MaxInodes = %d, want 3", b.MaxInodes())
	}
	ok(t, b.Mkdir("/d", 0o755, 0, 0)) // the root and this
	mustFile(t, b, "/d/a", 0o644, 0, 0)
	full := func(what string) {
		t.Helper()
		if err := b.Mkdir("/e", 0o755, 0, 0); err != syscall.ENOSPC {
			t.Errorf("%s: Mkdir = %v, want ENOSPC", what, err)
		}
		if err := b.Symlink("x", "/e", 0, 0); err != syscall.ENOSPC {
			t.Errorf("%s: Symlink = %v, want ENOSPC", what, err)
		}
		if err := b.Mknod("/e", unix.S_IFIFO|0o600, 0, 0, 0); err != syscall.ENOSPC {
			t.Errorf("%s: Mknod = %v, want ENOSPC", what, err)
		}
		if h, _, err := b.Create("/e", 0o644, 0, 0, false); err != syscall.ENOSPC {
			t.Errorf("%s: Create = %v, want ENOSPC", what, err)
			if h != nil {
				h.Close()
			}
		}
		if h, err := b.CreateTemp(0o600, 0, 0, false); err != syscall.ENOSPC {
			t.Errorf("%s: CreateTemp = %v, want ENOSPC", what, err)
			if h != nil {
				h.Close()
			}
		}
	}
	full("full")
	// a name for what is there is no file, nor is a deleted name, and a file that is open again is the one that was
	ok(t, b.Link("/d/a", "/d/b"))
	ok(t, b.Whiteout("/w", 0, 0))
	if h, created, err := b.Create("/d/a", 0o644, 0, 0, false); err != nil || created {
		t.Errorf("Create of a file that is there = created %t, %v", created, err)
	} else {
		h.Close()
	}
	full("with a second name, and a whiteout")
	// one name gone is not the file gone; the last is
	ok(t, b.Unlink("/d/b"))
	full("with one name left")
	ok(t, b.Unlink("/d/a"))
	if n := b.Inodes(); n != 2 {
		t.Errorf("Inodes = %d after the file was removed, want 2", n)
	}
	// a file that is open keeps its place after it has no name, until it is closed
	h := create(t, b, "/d/c")
	ok(t, b.Unlink("/d/c"))
	full("with a file that has no name and is open")
	h.Close()
	if n := b.Inodes(); n != 2 {
		t.Errorf("Inodes = %d after the last handle was closed, want 2", n)
	}
	// the directory goes with its last name too, and a rename over a file frees that
	ok(t, b.Mkdir("/e", 0o755, 0, 0))
	ok(t, b.Rmdir("/e"))
	mustFile(t, b, "/d/f", 0o644, 0, 0)
	if err := b.Mkdir("/e", 0o755, 0, 0); err != syscall.ENOSPC {
		t.Errorf("Mkdir when full = %v, want ENOSPC", err)
	}
	ok(t, b.Rename("/d/f", "/d/g", 0))
	if n := b.Inodes(); n != 3 {
		t.Errorf("Inodes = %d after a rename, want 3", n)
	}
}

// a FIFO or a socket may have a real one of the host's behind it, which is told of when the node is gone: by its last name, or when the tree is closed
func TestBacking(t *testing.T) {
	var removed []string
	b := newBackend(t, Options{RemoveBacking: func(host string) { removed = append(removed, host) }})
	ok(t, b.Mknod("/f", unix.S_IFIFO|0o600, 0, 0, 0))
	ok(t, b.Mknod("/s", unix.S_IFSOCK|0o600, 0, 0, 0))
	ok(t, b.Mknod("/c", unix.S_IFCHR|0o600, 0, 0, 0))
	mustFile(t, b, "/r", 0o644, 0, 0)
	ok(t, b.SetBacking("/f", "/real/f"))
	ok(t, b.SetBacking("/s", "/real/s"))
	if err := b.SetBacking("/c", "/real/c"); err != syscall.EINVAL {
		t.Errorf("SetBacking of a device = %v, want EINVAL", err)
	}
	if err := b.SetBacking("/r", "/real/r"); err != syscall.EINVAL {
		t.Errorf("SetBacking of a regular file = %v, want EINVAL", err)
	}
	if err := b.SetBacking("/nowhere", "/real/n"); err != syscall.ENOENT {
		t.Errorf("SetBacking of nothing = %v, want ENOENT", err)
	}
	if i, err := b.Lstat("/f"); err != nil || i.Backing != "/real/f" {
		t.Errorf("Lstat of the FIFO: %+v, %v", i, err)
	}
	// a second name keeps it; the last takes it
	ok(t, b.Link("/f", "/g"))
	ok(t, b.Unlink("/f"))
	if len(removed) != 0 {
		t.Errorf("removed %v with a name left", removed)
	}
	ok(t, b.Unlink("/g"))
	if len(removed) != 1 || removed[0] != "/real/f" {
		t.Errorf("removed %v, want the FIFO's", removed)
	}
	// the tree that is closed takes what is left
	ok(t, b.Close())
	if len(removed) != 2 || removed[1] != "/real/s" {
		t.Errorf("removed %v after Close, want the socket's too", removed)
	}
}

// the limits of a tree can change, but not to less than it holds
func TestSetLimits(t *testing.T) {
	b := newBackend(t, Options{Limit: 100})
	h := create(t, b, "/f")
	defer h.Close()
	write(t, h, 0, "0123456789")
	if err := b.SetLimits(-1, 0); err != syscall.EINVAL {
		t.Errorf("SetLimits(-1, 0) = %v, want EINVAL", err)
	}
	if err := b.SetLimits(0, -1); err != syscall.EINVAL {
		t.Errorf("SetLimits(0, -1) = %v, want EINVAL", err)
	}
	if err := b.SetLimits(9, 0); err != syscall.EINVAL {
		t.Errorf("SetLimits below the 10 bytes it holds = %v, want EINVAL", err)
	}
	if err := b.SetLimits(0, 1); err != syscall.EINVAL {
		t.Errorf("SetLimits below the 2 files it holds = %v, want EINVAL", err)
	}
	ok(t, b.SetLimits(10, 2))
	if !b.Limited() || b.Headroom() != 0 || b.MaxInodes() != 2 {
		t.Errorf("Limited %t, Headroom %d, MaxInodes %d after SetLimits(10, 2)", b.Limited(), b.Headroom(), b.MaxInodes())
	}
	// a write through a descriptor is seen by it too
	fd, _ := h.Fd()
	if _, err := unix.Pwrite(int(fd), make([]byte, 5), 10); err != nil {
		t.Fatal(err)
	}
	if err := b.SetLimits(14, 2); err != syscall.EINVAL {
		t.Errorf("SetLimits below what was written through a descriptor = %v, want EINVAL", err)
	}
	ok(t, b.SetLimits(0, 0))
	if b.Limited() || b.MaxInodes() != 0 {
		t.Error("SetLimits(0, 0) did not take the limits away")
	}
}

// with no hook of its own, a tree removes the real file of a node that is gone, and a handle that is closed, or a name that has no place, is no way to give a file one
func TestDefaultBackingAndLinkHandleErrors(t *testing.T) {
	b := newBackend(t, Options{})
	real := filepath.Join(t.TempDir(), "fifo")
	if err := unix.Mkfifo(real, 0o600); err != nil {
		t.Fatal(err)
	}
	ok(t, b.Mknod("/f", unix.S_IFIFO|0o600, 0, 0, 0))
	ok(t, b.SetBacking("/f", real))
	ok(t, b.Unlink("/f"))
	if _, err := os.Stat(real); !os.IsNotExist(err) {
		t.Errorf("the real FIFO is still there: %v", err)
	}

	h, err := b.CreateTemp(0o600, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.LinkHandle(h, "/nowhere/x"); err != syscall.ENOENT {
		t.Errorf("LinkHandle to a directory that is not there = %v, want ENOENT", err)
	}
	h.Close()
	if err := b.LinkHandle(h, "/x"); err != syscall.EBADF {
		t.Errorf("LinkHandle of a closed handle = %v, want EBADF", err)
	}
}

// liveIsWhatIsCounted checks, in every directory, the count that is kept of its entries that are not whiteouts against a count of them.
func liveIsWhatIsCounted(t *testing.T, b *Backend, step string) {
	t.Helper()
	var walk func(n *node, path string)
	walk = func(n *node, path string) {
		counted := 0
		for name, c := range n.children {
			if !c.whiteout {
				counted++
			}
			if c.isDir() && !c.whiteout {
				walk(c, path+"/"+name)
			}
		}
		if n.live != counted {
			t.Fatalf("%s: %q has %d entries that are not whiteouts and counts %d", step, path, counted, n.live)
		}
	}
	walk(b.root, "")
}

func TestCountOfEntriesIsWhatIsThere(t *testing.T) {
	b := newBackend(t, Options{})
	rng := rand.New(rand.NewSource(11))
	names := []string{"/a", "/b", "/c", "/a/x", "/a/y", "/b/x", "/b/y", "/a/x/z", "/c/w"}
	pick := func() string { return names[rng.Intn(len(names))] }
	for i := 0; i < 4000; i++ {
		p, q := pick(), pick()
		var op string
		switch rng.Intn(9) {
		case 0:
			op, _ = "mkdir", b.Mkdir(p, 0o755, 0, 0)
		case 1:
			op = "create"
			if h, _, err := b.Create(p, 0o644, 0, 0, false); err == nil {
				h.Close() //nolint:errcheck // a handle of a test
			}
		case 2:
			op, _ = "unlink", b.Unlink(p)
		case 3:
			op, _ = "rmdir", b.Rmdir(p)
		case 4:
			op, _ = "rename", b.Rename(p, q, 0)
		case 5:
			op, _ = "rename-noreplace", b.Rename(p, q, RenameNoReplace)
		case 6:
			op, _ = "rename-exchange", b.Rename(p, q, RenameExchange)
		case 7:
			op, _ = "whiteout", b.Whiteout(p, 0, 0)
		default:
			op, _ = "symlink", b.Symlink("x", p, 0, 0)
		}
		liveIsWhatIsCounted(t, b, fmt.Sprintf("step %d: %s %s %s", i, op, p, q))
	}
}

// BenchmarkDirectory is what a stat of a directory, a stat of a name in it, and a rename in it cost when the directory has n entries.  None of them may grow with n: the size of a directory (what stat says of it, and what rmdir asks) was a count of its entries made at each lookup, which made a build that kept thousands of files in one directory take several times as long.
func BenchmarkDirectory(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		b.Run(fmt.Sprintf("entries=%d", n), func(b *testing.B) {
			for _, op := range directoryOps {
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

// directoryOps are what BenchmarkDirectory times, each made for a directory of n entries.
var directoryOps = []struct {
	name  string
	build scaling.Build
}{
	{"stat-directory", func(tb testing.TB, n int) scaling.Op {
		tree := directoryOf(tb, n)
		return func() error { _, err := tree.Lstat("/d"); return err }
	}},
	{"stat-name", func(tb testing.TB, n int) scaling.Op {
		tree := directoryOf(tb, n)
		return func() error { _, err := tree.Lstat("/d/f1"); return err }
	}},
	{"rename", func(tb testing.TB, n int) scaling.Op {
		tree := directoryOf(tb, n)
		return func() error {
			if err := tree.Rename("/d/f1", "/d/g1", 0); err != nil {
				return err
			}
			return tree.Rename("/d/g1", "/d/f1", 0)
		}
	}},
}

// directoryOf is a tree with a directory, /d, of n files.
func directoryOf(tb testing.TB, n int) *Backend {
	tree, err := New(Options{})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { tree.Close() }) //nolint:errcheck // a benchmark
	if err := tree.Mkdir("/d", 0o755, 0, 0); err != nil {
		tb.Fatal(err)
	}
	for i := 0; i < n; i++ {
		h, _, err := tree.Create(fmt.Sprintf("/d/f%d", i), 0o644, 0, 0, true)
		if err != nil {
			tb.Fatal(err)
		}
		h.Close() //nolint:errcheck // a benchmark
	}
	return tree
}

// What BenchmarkDirectory shows, as a test: none of them costs more in a directory of ten times the entries, to within what the cache of a larger one costs (a count of the entries at each is ten times as much).
func TestDirectoryDoesNotGrowWithItsEntries(t *testing.T) {
	for _, op := range directoryOps {
		t.Run(op.name, func(t *testing.T) { scaling.Level(t, 1000, 10000, 5, op.build) })
	}
}
