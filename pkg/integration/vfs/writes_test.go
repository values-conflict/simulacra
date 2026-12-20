//go:build linux && !posix_trap

package vfs_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs/inode"
)

// writesGuest changes a tree that is a directory of the host with a writable directory over it, in every way a program makes, removes, moves and changes files, and checks what it sees afterwards.  What the host is left with is the test's to check.
const writesGuest = cHelpers + `
#include <dirent.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>

static struct sockaddr_un at(const char *path) {
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	strcpy(a.sun_path, path);
	return a;
}

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define FAILS(n, call, err) do { errno = 0; long got = (long)(call); if (got != -1 || errno != (err)) { fprintf(stderr, "check %d failed: %s = %ld (errno %d: %s), want %s\n", n, #call, got, errno, strerror(errno), strerror(err)); return n; } } while (0)

static struct stat st;

/* whether the directory lists name */
static int listed(const char *dir, const char *name) {
	DIR *d = opendir(dir);
	if (!d) return -1;
	int found = 0;
	for (struct dirent *e; (e = readdir(d)); )
		if (!strcmp(e->d_name, name)) found = 1;
	closedir(d);
	return found;
}

/* how many entries (but . and ..) the directory lists */
static int entries(const char *dir) {
	DIR *d = opendir(dir);
	if (!d) return -1;
	int n = 0;
	for (struct dirent *e; (e = readdir(d)); )
		if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) n++;
	closedir(d);
	return n;
}

static int content(const char *path, const char *want) {
	char buf[64];
	int fd = open(path, O_RDONLY);
	if (fd < 0) return 0;
	ssize_t n = read(fd, buf, sizeof buf - 1);
	close(fd);
	if (n < 0) return 0;
	buf[n] = 0;
	return !strcmp(buf, want);
}

static int owned(const char *path, uid_t uid, gid_t gid, mode_t mode) {
	return lstat(path, &st) == 0 && st.st_uid == uid && st.st_gid == gid && (st.st_mode & 07777) == mode;
}

int main(void) {
	int fd;
	char buf[64];

	/* making files: the owner is the guest's, whatever the host's files are, and a mode that shuts the maker out is still opened by the open that made it */
	fd = open("/made", O_CREAT | O_WRONLY | O_EXCL, 0640);
	CHECK(1, fd >= 0 && write(fd, "hello", 5) == 5 && close(fd) == 0);
	CHECK(2, owned("/made", 0, 0, 0640) && st.st_size == 5 && S_ISREG(st.st_mode));
	FAILS(3, open("/made", O_CREAT | O_EXCL | O_WRONLY, 0600), EEXIST);
	fd = open("/shut", O_CREAT | O_RDWR, 0);
	CHECK(4, fd >= 0 && write(fd, "x", 1) == 1 && close(fd) == 0);
	CHECK(5, owned("/shut", 0, 0, 0) && content("/shut", "x")); /* root reads what nobody may */
	CHECK(6, mkdir("/dir", 02750) == 0 && owned("/dir", 0, 0, 0750) && S_ISDIR(st.st_mode)); /* the setgid bit of a directory is its parent's to give */
	FAILS(7, mkdir("/dir", 0755), EEXIST);
	FAILS(8, mkdir("/nowhere/x", 0755), ENOENT);
	CHECK(9, symlink("made", "/link") == 0 && readlink("/link", buf, sizeof buf) == 4 && owned("/link", 0, 0, 0777) && S_ISLNK(st.st_mode));
	CHECK(10, mkfifo("/fifo", 0600) == 0 && owned("/fifo", 0, 0, 0600) && S_ISFIFO(st.st_mode));
	CHECK(11, mknod("/null", S_IFCHR | 0666, makedev(1, 3)) == 0 && owned("/null", 0, 0, 0644) && S_ISCHR(st.st_mode) && st.st_rdev == makedev(1, 3)); /* the umask takes its bits */
	CHECK(12, mknod("/disk", S_IFBLK | 0660, makedev(7, 1)) == 0 && lstat("/disk", &st) == 0 && S_ISBLK(st.st_mode) && st.st_rdev == makedev(7, 1));
	CHECK(13, mknod("/sock", S_IFSOCK | 0600, 0) == 0 && lstat("/sock", &st) == 0 && S_ISSOCK(st.st_mode));
	CHECK(14, mknod("/plain", S_IFREG | 0644, 0) == 0 && owned("/plain", 0, 0, 0644) && S_ISREG(st.st_mode));
	/* a device node is a record on a file that stands for it, and is not that file when it is opened: a device that the synthetic /dev has is opened as the host's (the null device takes what is written and has nothing to read), and any other has nothing behind it */
	{
		char one;
		int dev = open("/null", O_RDWR);
		CHECK(125, dev >= 0 && write(dev, "x", 1) == 1 && read(dev, &one, 1) == 0 && close(dev) == 0);
		FAILS(126, open("/disk", O_RDONLY), ENXIO);
		CHECK(127, mknod("/odd", S_IFCHR | 0600, makedev(250, 7)) == 0);
		FAILS(128, open("/odd", O_RDONLY), ENXIO);
		FAILS(129, open("/sock", O_RDONLY), ENXIO);
		CHECK(130, stat("/null", &st) == 0 && st.st_size == 0 && S_ISCHR(st.st_mode)); /* the file that stands for it has nothing written to it */
	}
	CHECK(15, listed("/", "made") == 1 && listed("/", "dir") == 1 && listed("/", "link") == 1);
	/* a file with no name is not made in a directory layer, which says so as a filesystem that has none does, for the libraries that make a named file and remove it instead */
	FAILS(16, open("/", O_TMPFILE | O_RDWR, 0600), EOPNOTSUPP);
	FAILS(17, open("/dir", O_TMPFILE | O_RDWR, 0600), EOPNOTSUPP);
	FAILS(18, open("/made", O_TMPFILE | O_RDWR, 0600), ENOTDIR);

	/* a file of the host is written in place of: the write is the upper layer's, the host's is as it was */
	fd = open("/etc/hostname", O_WRONLY | O_TRUNC);
	CHECK(20, fd >= 0 && write(fd, "upper\n", 6) == 6 && close(fd) == 0);
	CHECK(21, content("/etc/hostname", "upper\n"));
	fd = open("/etc/motd", O_WRONLY | O_APPEND);
	CHECK(22, fd >= 0 && write(fd, "more\n", 5) == 5 && close(fd) == 0 && content("/etc/motd", "motd\nmore\n"));
	CHECK(23, truncate("/data/a", 1) == 0 && content("/data/a", "a") && stat("/data/a", &st) == 0 && st.st_size == 1);
	CHECK(24, owned("/data/a", 1000, 1000, 0640)); /* what the host's layer recorded of it survived the copy */

	/* what is removed is gone, and what is made again is not what it was */
	CHECK(30, unlink("/etc/passwd") == 0 && stat("/etc/passwd", &st) == -1 && errno == ENOENT && listed("/etc", "passwd") == 0);
	CHECK(31, listed("/etc", "hostname") == 1 && listed("/etc", "motd") == 1);
	fd = open("/etc/passwd", O_CREAT | O_WRONLY | O_EXCL, 0600);
	CHECK(32, fd >= 0 && close(fd) == 0 && owned("/etc/passwd", 0, 0, 0600) && st.st_size == 0 && content("/etc/passwd", ""));
	FAILS(33, rmdir("/gone"), ENOTEMPTY);
	CHECK(34, unlink("/gone/f1") == 0 && unlink("/gone/f2") == 0 && entries("/gone") == 0 && rmdir("/gone") == 0);
	FAILS(35, stat("/gone", &st), ENOENT);
	CHECK(36, listed("/", "gone") == 0 && mkdir("/gone", 0755) == 0 && entries("/gone") == 0); /* the host's files of the same name do not show through */
	FAILS(37, unlink("/data"), EISDIR);
	FAILS(38, rmdir("/data/b"), ENOTDIR);
	FAILS(39, unlink("/nowhere"), ENOENT);

	/* moving: a file of the host is copied and its name hidden, a directory that is only the upper layer's is moved with what is recorded of what is in it, and one the host has is not moved */
	CHECK(40, rename("/data/b", "/data/b2") == 0 && listed("/data", "b") == 0 && content("/data/b2", "b\n") && lstat("/data/b2", &st) == 0 && (st.st_mode & 07777) == 0644);
	CHECK(41, mkdir("/up", 0700) == 0 && mkdir("/up/in", 0700) == 0);
	fd = open("/up/in/f", O_CREAT | O_WRONLY, 0600);
	CHECK(42, fd >= 0 && close(fd) == 0 && chown("/up/in/f", 1234, 5678) == 0 && chmod("/up/in/f", 04755) == 0);
	CHECK(43, rename("/up", "/moved") == 0 && stat("/up", &st) == -1 && owned("/moved/in/f", 1234, 5678, 04755));
	FAILS(44, rename("/tree", "/tree2"), EXDEV);
	FAILS(45, rename("/nowhere", "/x"), ENOENT);
	CHECK(46, chown("/made", 21, 22) == 0 && rename("/made", "/made") == 0 && content("/made", "hello") && owned("/made", 21, 22, 0640)); /* a name moved onto itself stays as it is */
	CHECK(47, rename("/moved/in/f", "/moved/in/g") == 0 && owned("/moved/in/g", 1234, 5678, 04755));

	/* changing what is the host's does not copy it, and is what the guest sees */
	CHECK(50, chmod("/data/sub/c", 0600) == 0 && owned("/data/sub/c", 1000, 1000, 0600));
	CHECK(51, chown("/data/sub/c", 7, 8) == 0 && owned("/data/sub/c", 7, 8, 0600));
	CHECK(52, chmod("/data/sub", 01777) == 0 && lstat("/data/sub", &st) == 0 && (st.st_mode & 07777) == 01777 && S_ISDIR(st.st_mode));
	CHECK(55, chmod("/tree/x/y/z", 0600) == 0 && chown("/tree/x/y/z", 11, 12) == 0 && owned("/tree/x/y/z", 11, 12, 0600) && content("/tree/x/y/z", "z\n"));
	{
		struct timespec ts[2] = {{1000000000, 0}, {1100000000, 5}};
		CHECK(53, utimensat(AT_FDCWD, "/data/sub/c", ts, 0) == 0 /* which has to be a file of the upper layer, to have the times */ && stat("/data/sub/c", &st) == 0 && st.st_mtim.tv_sec == 1100000000 && st.st_mtim.tv_nsec == 5 && st.st_atim.tv_sec == 1000000000);
		CHECK(54, owned("/data/sub/c", 7, 8, 0600)); /* the copy kept what was recorded */
	}

	/* descriptors */
	fd = open("/made", O_RDWR);
	CHECK(60, fd >= 0 && fchmod(fd, 0604) == 0 && fchown(fd, 33, 44) == 0 && owned("/made", 33, 44, 0604));
	CHECK(61, ftruncate(fd, 2) == 0 && fstat(fd, &st) == 0 && st.st_size == 2 && st.st_uid == 33);
	{
		struct timespec ts[2] = {{5, 0}, {6, 0}};
		CHECK(62, futimens(fd, ts) == 0 && fstat(fd, &st) == 0 && st.st_mtim.tv_sec == 6);
	}
	CHECK(63, fsetxattr(fd, "user.k", "v", 1, 0) == 0 && fgetxattr(fd, "user.k", buf, sizeof buf) == 1);
	close(fd);
	fd = open("/data/sub/c", O_RDONLY);
	CHECK(64, fd >= 0 && fchmod(fd, 0640) == 0 && fchown(fd, 9, 9) == 0 && owned("/data/sub/c", 9, 9, 0640));
	close(fd);

	/* attributes: the user namespace of a file, whoever's, and not twice */
	CHECK(70, setxattr("/data/sub/c", "user.a", "1", 1, XATTR_CREATE) == 0 && getxattr("/data/sub/c", "user.a", buf, sizeof buf) == 1 && buf[0] == '1');
	FAILS(71, setxattr("/data/sub/c", "user.a", "2", 1, XATTR_CREATE), EEXIST);
	FAILS(72, setxattr("/data/sub/c", "user.b", "2", 1, XATTR_REPLACE), ENODATA);
	CHECK(73, setxattr("/data/sub/c", "user.a", "22", 2, XATTR_REPLACE) == 0 && getxattr("/data/sub/c", "user.a", buf, sizeof buf) == 2);
	CHECK(74, listxattr("/data/sub/c", buf, sizeof buf) > 0 && removexattr("/data/sub/c", "user.a") == 0);
	FAILS(75, getxattr("/data/sub/c", "user.a", buf, sizeof buf), ENODATA);
	FAILS(76, removexattr("/data/sub/c", "user.a"), ENODATA);

	/* a name that is not UTF-8, and an attribute whose name is not, are as good as any */
	fd = open("/caf\xe9", O_CREAT | O_WRONLY, 0644);
	CHECK(96, fd >= 0 && close(fd) == 0 && chown("/caf\xe9", 5, 6) == 0 && owned("/caf\xe9", 5, 6, 0644) && listed("/", "caf\xe9") == 1);
	CHECK(97, setxattr("/caf\xe9", "user.\xff", "v", 1, 0) == 0 && getxattr("/caf\xe9", "user.\xff", buf, sizeof buf) == 1 && buf[0] == 'v');
	CHECK(98, rename("/caf\xe9", "/caf\xe9\xe9") == 0 && owned("/caf\xe9\xe9", 5, 6, 0644) && getxattr("/caf\xe9\xe9", "user.\xff", buf, sizeof buf) == 1);

	/* the umask is the guest's own */
	umask(077);
	fd = open("/um", O_CREAT | O_WRONLY, 0666);
	CHECK(90, fd >= 0 && close(fd) == 0 && owned("/um", 0, 0, 0600));
	CHECK(91, mkdir("/umd", 0777) == 0 && owned("/umd", 0, 0, 0700));
	CHECK(92, mkfifo("/umf", 0666) == 0 && owned("/umf", 0, 0, 0600));
	CHECK(93, mknod("/umr", S_IFREG | 0666, 0) == 0 && owned("/umr", 0, 0, 0600));
	CHECK(94, symlink("um", "/uml") == 0 && owned("/uml", 0, 0, 0777)); /* a link has none */
	umask(0);
	fd = open("/um0", O_CREAT | O_WRONLY, 0666);
	CHECK(95, fd >= 0 && close(fd) == 0 && owned("/um0", 0, 0, 0666));
	umask(022);

	/* the synthetic /dev takes device nodes, links and directories: those that the host has devices for are opened as the host's */
	CHECK(110, mknod("/dev/foo", S_IFCHR | 0600, makedev(1, 3)) == 0 && owned("/dev/foo", 0, 0, 0600) && S_ISCHR(st.st_mode) && st.st_rdev == makedev(1, 3));
	fd = open("/dev/foo", O_WRONLY);
	CHECK(111, fd >= 0 && write(fd, "x", 1) == 1 && close(fd) == 0); /* which is the host's null */
	CHECK(112, mknod("/dev/odd", S_IFCHR | 0600, makedev(250, 7)) == 0 && listed("/dev", "odd") == 1);
	errno = 0;
	CHECK(113, open("/dev/odd", O_RDONLY) == -1 && errno == ENXIO); /* nothing is behind these numbers */
	CHECK(114, mkdir("/dev/sub", 0755) == 0 && rename("/dev/foo", "/dev/sub/bar") == 0 && listed("/dev/sub", "bar") == 1 && listed("/dev", "bar") == 0 && listed("/dev", "foo") == 0 && owned("/dev/sub/bar", 0, 0, 0600));
	CHECK(115, symlink("sub/bar", "/dev/ln") == 0 && lstat("/dev/ln", &st) == 0 && S_ISLNK(st.st_mode) && stat("/dev/ln", &st) == 0 && S_ISCHR(st.st_mode));
	CHECK(116, chmod("/dev/null", 0600) == 0 && owned("/dev/null", 0, 0, 0600) && chown("/dev/zero", 5, 6) == 0 && owned("/dev/zero", 5, 6, 0666));
	CHECK(117, unlink("/dev/null") == 0 && listed("/dev", "null") == 0 && stat("/dev/null", &st) == -1 && errno == ENOENT);
	CHECK(118, mknod("/dev/null", S_IFCHR | 0666, makedev(1, 3)) == 0 && listed("/dev", "null") == 1 && owned("/dev/null", 0, 0, 0644));
	FAILS(119, rmdir("/dev/sub"), ENOTEMPTY);
	CHECK(120, unlink("/dev/sub/bar") == 0 && rmdir("/dev/sub") == 0 && listed("/dev", "sub") == 0);
	FAILS(121, mknod("/dev/fifo", S_IFIFO | 0600, 0), EPERM); /* the table of /dev has nowhere to keep the ends of one */
	FAILS(122, link("/dev/odd", "/dev/odd2"), EPERM);
	FAILS(123, mkdir("/dev/null", 0755), EEXIST);
	CHECK(124, mkdir("/dev/net/x", 0755) == 0 && listed("/dev/net", "x") == 1 && listed("/dev", "x") == 0);

	/* a socket is bound by name, and connected to by it, as any other file is made */
	{
		struct sockaddr_un addr = at("/sockd"), got;
		socklen_t len = sizeof got;
		int server = socket(AF_UNIX, SOCK_STREAM, 0), conn;
		CHECK(100, server >= 0 && bind(server, (struct sockaddr *)&addr, sizeof addr) == 0 && listen(server, 1) == 0);
		CHECK(101, lstat("/sockd", &st) == 0 && S_ISSOCK(st.st_mode) && owned("/sockd", 0, 0, 0755));
		CHECK(102, getsockname(server, (struct sockaddr *)&got, &len) == 0 && !strcmp(got.sun_path, "/sockd"));
		pid_t child = fork();
		if (child == 0) {
			int c = socket(AF_UNIX, SOCK_STREAM, 0);
			if (c < 0 || connect(c, (struct sockaddr *)&addr, sizeof addr) || write(c, "hi", 2) != 2) _exit(1);
			_exit(0);
		}
		conn = accept(server, NULL, NULL);
		int status = 0;
		CHECK(103, conn >= 0 && read(conn, buf, 2) == 2 && !memcmp(buf, "hi", 2) && waitpid(child, &status, 0) == child && status == 0);
		close(conn);
		int second = socket(AF_UNIX, SOCK_STREAM, 0);
		FAILS(104, bind(second, (struct sockaddr *)&addr, sizeof addr), EADDRINUSE);
		close(server);
		close(second);
		CHECK(105, chown("/sockd", 9, 9) == 0 && owned("/sockd", 9, 9, 0755) && unlink("/sockd") == 0 && lstat("/sockd", &st) == -1);
	}

	/* hard links: names of one file, which has one owner and one mode */
	CHECK(80, chown("/made", 66, 77) == 0 && link("/made", "/made2") == 0 && stat("/made2", &st) == 0 && st.st_nlink == 2 && owned("/made2", 66, 77, 0604));
	CHECK(81, chmod("/made2", 0600) == 0 && owned("/made", 66, 77, 0600) && content("/made2", "he"));
	CHECK(82, unlink("/made") == 0 && stat("/made2", &st) == 0 && st.st_nlink == 1 && owned("/made2", 66, 77, 0600)); /* the first name goes, and the file is as it was */
	CHECK(83, link("/lib/liba", "/lib/libb") == 0 && stat("/lib/libb", &st) == 0 && st.st_nlink == 2 && content("/lib/libb", "liba\n")); /* a file of the host is copied up, and then linked */
	CHECK(84, chown("/lib/liba", 5, 6) == 0 && owned("/lib/libb", 5, 6, 0644));
	FAILS(85, link("/dir", "/dirlink"), EPERM);
	FAILS(86, link("/nowhere", "/x"), ENOENT);
	FAILS(87, link("/made2", "/made2"), EEXIST);
	CHECK(88, linkat(AT_FDCWD, "/made2", AT_FDCWD, "/made3", 0) == 0 && rename("/made2", "/made3") == 0 && stat("/made3", &st) == 0 && st.st_nlink == 2 && access("/made2", F_OK) == 0); /* moved onto another name of itself, a file stays as it is */
	return 0;
}
`

// writesLower is the host's directory that the guest changes through: a tree of files, and what the layer recorded of some of them.
func writesLower(t *testing.T) string {
	t.Helper()
	lower := reachable(t, t.TempDir())
	for path, content := range map[string]string{
		"etc/hostname": "lower\n",
		"etc/passwd":   "root:x:0:0\n",
		"etc/motd":     "motd\n",
		"data/a":       "alpha\n",
		"data/b":       "b\n",
		"data/sub/c":   "c\n",
		"gone/f1":      "1\n",
		"gone/f2":      "2\n",
		"tree/x/y/z":   "z\n",
		"lib/liba":     "liba\n",
	} {
		full := filepath.Join(lower, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	residual := `{"version":1,"/data/a":{"uid":1000,"gid":1000,"mode":"0640"},"/data/sub/c":{"uid":1000,"gid":1000}}`
	if err := os.WriteFile(filepath.Join(lower, inode.ResidualFileName), []byte(residual), 0o644); err != nil {
		t.Fatal(err)
	}
	return lower
}

// writesRoot is a configuration whose guest sees the host's directory lower with the writable directory upper over it, and the host's /proc.
func writesRoot(lower, upper string) simulation.Config {
	return simulation.Config{Mounts: []simulation.MountSpec{
		simulation.BindMount(lower, "/"),
		simulation.BindMount(upper, "/").AsOverlay(),
		simulation.BindMount("/proc", "/proc").RO(),
	}}
}

func TestWritesToADirectoryLayer(t *testing.T) {
	lower, upper := writesLower(t), reachable(t, t.TempDir())
	compileC(t, t.TempDir(), filepath.Join(lower, "guest"), writesGuest, "-static", "-no-pie")
	runGuestProgram(t, writesRoot(lower, upper), "/guest")

	// the host's own tree is as it was
	for path, content := range map[string]string{"etc/hostname": "lower\n", "etc/passwd": "root:x:0:0\n", "etc/motd": "motd\n", "data/a": "alpha\n", "data/b": "b\n", "data/sub/c": "c\n", "gone/f1": "1\n"} {
		if b, err := os.ReadFile(filepath.Join(lower, path)); err != nil || string(b) != content {
			t.Errorf("host's %s = %q, %v, want %q: the guest changed what is under its upper layer", path, b, err, content)
		}
	}
	// what it made is the upper layer's, as real files
	for path, content := range map[string]string{"made3": "he", "shut": "x", "etc/hostname": "upper\n", "etc/motd": "motd\nmore\n", "data/a": "a", "data/b2": "b\n"} {
		if b, err := os.ReadFile(filepath.Join(upper, path)); err != nil || string(b) != content {
			t.Errorf("upper layer's %s = %q, %v, want %q", path, b, err, content)
		}
	}
	// and a file of the host that was only given another owner and mode is not a copy of it: the record says it all
	if _, err := os.Lstat(filepath.Join(upper, "tree/x/y/z")); err == nil {
		t.Error("the host's tree/x/y/z was copied up to be given an owner and a mode")
	}
	res, err := inode.Load(inode.PathOf(upper), false)
	if err != nil {
		t.Fatal(err)
	}
	recs := res.Entries()
	for _, name := range []string{"/etc/passwd", "/etc/hostname"} {
		if rec := recs[name]; rec != nil && rec.Whiteout {
			t.Errorf("Residual still says %s is deleted: %+v", name, rec)
		}
	}
	for name, whiteout := range map[string]bool{"/data/b": true, "/gone": false, "/data/b2": false} {
		if rec := recs[name]; (rec != nil && rec.Whiteout) != whiteout {
			t.Errorf("Residual of %s = %+v, want whiteout %t", name, rec, whiteout)
		}
	}
	if rec := recs["/gone"]; rec == nil || !rec.Opaque {
		t.Errorf("Residual of /gone = %+v, want it opaque: the host has a directory of that name, which was deleted and made again", rec)
	}
	for name := range recs {
		if name == "/up" || len(name) > 3 && name[:4] == "/up/" {
			t.Errorf("Residual still has %s, of a directory that was moved away", name)
		}
	}
	if rec := recs["/caf\xe9\xe9"]; rec == nil || string(rec.Xattrs["user.\xff"]) != "v" {
		t.Errorf("Residual of /caf\xe9\xe9 = %+v, want the attribute whose name is not UTF-8", rec)
	}
	if uid, _ := ownerSeen(t, upper, recs["/caf\xe9\xe9"], "/caf\xe9\xe9"); uid != 5 {
		t.Errorf("owner of /caf\xe9\xe9 = %d, want 5", uid)
	}
	if recs["/caf\xe9"] != nil {
		t.Error("Residual still has the name that was moved away, which is not UTF-8")
	}
	if rec := recs["/tree/x/y/z"]; rec == nil || rec.UID == nil || *rec.UID != 11 || rec.GID == nil || *rec.GID != 12 || rec.Mode == nil || *rec.Mode != 0o600 {
		t.Errorf("Residual of /tree/x/y/z = %+v, want the owner and mode the guest gave it", rec)
	}
	if rec := recs["/moved/in/g"]; rec == nil || rec.Mode == nil || *rec.Mode != 0o4755 {
		t.Errorf("Residual of /moved/in/g = %+v, want what was recorded of /up/in/f", rec)
	}
	if uid, _ := ownerSeen(t, upper, recs["/moved/in/g"], "/moved/in/g"); uid != 1234 {
		t.Errorf("owner of /moved/in/g = %d, want what /up/in/f had, 1234", uid)
	}
}

// permissionsGuest runs as virtual user 1000 (group 1000, and 2000 besides) in a tree whose directories belong to others, and checks that the supervisor, not the host's kernel (which would let the supervisor's user do all of it), says who may make, remove, move and change what.
const permissionsGuest = cHelpers + `
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/xattr.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define FAILS(n, call, err) do { errno = 0; long got = (long)(call); if (got != -1 || errno != (err)) { fprintf(stderr, "check %d failed: %s = %ld (errno %d: %s), want %s\n", n, #call, got, errno, strerror(errno), strerror(err)); return n; } } while (0)

static struct stat st;

static int owned(const char *path, uid_t uid, gid_t gid, mode_t mode) {
	return lstat(path, &st) == 0 && st.st_uid == uid && st.st_gid == gid && (st.st_mode & 07777) == mode;
}

int main(void) {
	int fd;
	CHECK(1, getuid() == 1000 && getgid() == 1000);

	/* a directory that is somebody else's takes nothing, and one that is the user's takes what is theirs */
	FAILS(2, mkdir("/x", 0755), EACCES);
	FAILS(3, open("/x", O_CREAT | O_WRONLY, 0644), EACCES);
	FAILS(4, symlink("a", "/x"), EACCES);
	FAILS(5, mknod("/x", S_IFIFO | 0600, 0), EACCES);
	FAILS(6, rename("/theirs/f", "/theirs/g"), EACCES);
	FAILS(7, unlink("/theirs/f"), EACCES);
	FAILS(8, rename("/theirs/f", "/mine/f"), EACCES);
	fd = open("/mine/new", O_CREAT | O_WRONLY, 0640);
	CHECK(10, fd >= 0 && close(fd) == 0 && owned("/mine/new", 1000, 1000, 0640));
	CHECK(11, mkdir("/mine/dir", 0700) == 0 && owned("/mine/dir", 1000, 1000, 0700));
	CHECK(12, mkfifo("/mine/fifo", 0600) == 0 && owned("/mine/fifo", 1000, 1000, 0600));
	FAILS(13, mknod("/mine/dev", S_IFCHR | 0600, makedev(1, 3)), EPERM);
	CHECK(14, rename("/mine/new", "/pub/new") == 0 && owned("/pub/new", 1000, 1000, 0640));

	/* the sticky bit: only the owner of the directory or of the entry removes it */
	fd = open("/pub/other", O_RDONLY);
	CHECK(20, fd >= 0 && close(fd) == 0);
	FAILS(21, unlink("/pub/other"), EPERM);
	FAILS(22, rename("/pub/other", "/pub/mine"), EPERM);
	CHECK(23, unlink("/pub/new") == 0);

	/* files of others */
	FAILS(30, open("/theirs/f", O_WRONLY), EACCES);
	FAILS(31, truncate("/theirs/f", 0), EACCES);
	FAILS(32, chmod("/theirs/f", 0777), EPERM);
	FAILS(33, chown("/theirs/f", 1000, 1000), EPERM);
	FAILS(34, setxattr("/theirs/f", "user.a", "1", 1, 0), EACCES);
	{
		struct timespec ts[2] = {{1, 0}, {2, 0}};
		FAILS(35, utimensat(AT_FDCWD, "/theirs/f", ts, 0), EPERM);
	}
	CHECK(36, owned("/theirs/f", 2000, 2000, 0644)); /* none of it happened */
	CHECK(37, access("/theirs/f", W_OK) == -1 && errno == EACCES && access("/theirs/f", R_OK) == 0);

	/* one's own: the group is one's own to change to, and no one else's is; the owner is nobody else's to give */
	fd = open("/mine/file", O_CREAT | O_WRONLY, 0644);
	CHECK(40, fd >= 0 && close(fd) == 0 && chown("/mine/file", -1, 2000) == 0 && owned("/mine/file", 1000, 2000, 0644));
	FAILS(41, chown("/mine/file", -1, 3000), EPERM);
	FAILS(42, chown("/mine/file", 0, -1), EPERM);
	CHECK(43, chmod("/mine/file", 02755) == 0 && owned("/mine/file", 1000, 2000, 02755)); /* a group one is in */
	CHECK(44, chown("/mine/file", -1, 1000) == 0 && owned("/mine/file", 1000, 1000, 0755)); /* the setgid bit goes with a change of group... */
	CHECK(45, chmod("/mine/file", 02755) == 0 && owned("/mine/file", 1000, 1000, 02755)); /* ...and comes back with the group that is the user's own */
	CHECK(46, setxattr("/mine/file", "user.a", "1", 1, 0) == 0);
	FAILS(47, setxattr("/mine/file", "trusted.a", "1", 1, 0), EPERM);
	{
		struct timespec ts[2] = {{1, 0}, {2, 0}};
		CHECK(48, utimensat(AT_FDCWD, "/mine/file", ts, 0) == 0 && stat("/mine/file", &st) == 0 && st.st_mtim.tv_sec == 2);
	}

	/* a directory that is setgid gives its group to what is made in it, and its bit to the directories */
	fd = open("/setgid/f", O_CREAT | O_WRONLY, 0644);
	CHECK(50, fd >= 0 && close(fd) == 0 && owned("/setgid/f", 1000, 3000, 0644));
	CHECK(51, mkdir("/setgid/d", 0755) == 0 && owned("/setgid/d", 1000, 3000, 02755));

	/* the umask is the guest's, and a file made from a lower one is the guest's to write */
	fd = open("/mine/umask", O_CREAT | O_WRONLY, 0666);
	CHECK(60, fd >= 0 && close(fd) == 0 && owned("/mine/umask", 1000, 1000, 0644));
	/* a socket is one's own to bind where one may make files, and not elsewhere */
	{
		struct sockaddr_un in_mine = {.sun_family = AF_UNIX, .sun_path = "/mine/sock"}, at_root = {.sun_family = AF_UNIX, .sun_path = "/sock"};
		int s = socket(AF_UNIX, SOCK_STREAM, 0);
		CHECK(65, s >= 0 && bind(s, (struct sockaddr *)&in_mine, sizeof in_mine) == 0 && owned("/mine/sock", 1000, 1000, 0755) && S_ISSOCK(st.st_mode));
		int t = socket(AF_UNIX, SOCK_STREAM, 0);
		FAILS(66, bind(t, (struct sockaddr *)&at_root, sizeof at_root), EACCES);
		close(s);
		close(t);
	}
	FAILS(67, chroot("/mine"), EPERM); /* one may not move a root, though the directory is one's own */
	FAILS(61, open("/mine/mine-ro", O_WRONLY), EACCES); /* one's own, and not writable */
	fd = open("/mine/mine-rw", O_WRONLY);
	CHECK(62, fd >= 0 && write(fd, "w", 1) == 1 && close(fd) == 0 && owned("/mine/mine-rw", 1000, 1000, 0600) && st.st_size == 2);
	return 0;
}
`

func TestWritesAreChecked(t *testing.T) {
	lower, upper := reachable(t, t.TempDir()), reachable(t, t.TempDir())
	for path, content := range map[string]string{
		"theirs/f":     "f\n",
		"pub/other":    "o\n",
		"mine/mine-ro": "m\n",
		"mine/mine-rw": "m\n",
		"setgid/keep":  "k\n",
		"x/keep":       "k\n",
	} {
		full := filepath.Join(lower, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(lower, "x/keep")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(lower, "x")); err != nil {
		t.Fatal(err)
	}
	// the root directory of the guest is the upper layer's own: it says what it is, as an overlay's does
	if err := os.WriteFile(filepath.Join(upper, inode.ResidualFileName), []byte(`{"version":1,"/":{"uid":0,"gid":0,"mode":"0755"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	residual := `{"version":1,
		"/theirs":{"uid":2000,"gid":2000,"mode":"0755"},
		"/theirs/f":{"uid":2000,"gid":2000,"mode":"0644"},
		"/pub":{"uid":0,"gid":0,"mode":"1777"},
		"/pub/other":{"uid":2000,"gid":2000,"mode":"0644"},
		"/mine":{"uid":1000,"gid":1000,"mode":"0700"},
		"/mine/mine-ro":{"uid":1000,"gid":1000,"mode":"0400"},
		"/mine/mine-rw":{"uid":1000,"gid":1000,"mode":"0600"},
		"/setgid":{"uid":0,"gid":3000,"mode":"2777"}}`
	if err := os.WriteFile(filepath.Join(lower, inode.ResidualFileName), []byte(residual), 0o644); err != nil {
		t.Fatal(err)
	}
	compileC(t, t.TempDir(), filepath.Join(lower, "guest"), permissionsGuest, "-static", "-no-pie")
	cfg := writesRoot(lower, upper)
	cfg.VirtualUID, cfg.VirtualGID, cfg.SupplementaryGroups = 1000, 1000, []uint32{2000}
	runGuestProgram(t, cfg, "/guest")
}

// busyGuest makes a program in a directory it may write, runs it, and tries to change it, and the program it is itself, while they run.
const busyGuest = cHelpers + `
#include <sys/wait.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

static int copy(const char *from, const char *to) {
	char buf[65536];
	int in = open(from, O_RDONLY), out = open(to, O_CREAT | O_WRONLY | O_TRUNC, 0755);
	if (in < 0 || out < 0) return 0;
	for (ssize_t n; (n = read(in, buf, sizeof buf)) > 0; )
		if (write(out, buf, n) != n) return 0;
	return close(in) == 0 && close(out) == 0;
}

int main(int argc, char **argv) {
	if (argc > 1) { /* the program that is run: it says so, and waits */
		write(3, "r", 1);
		pause();
		return 0;
	}
	int ready[2];
	CHECK(1, pipe(ready) == 0 && copy("/guest", "/prog"));
	pid_t child = fork();
	if (child == 0) {
		dup2(ready[1], 3);
		execl("/prog", "prog", "run", (char *)0);
		_exit(127);
	}
	char c;
	CHECK(2, read(ready[0], &c, 1) == 1);

	/* a file that is run is not written, or truncated, whoever's it is */
	errno = 0;
	CHECK(10, open("/prog", O_WRONLY) == -1 && errno == ETXTBSY);
	errno = 0;
	CHECK(11, open("/prog", O_RDWR) == -1 && errno == ETXTBSY);
	errno = 0;
	CHECK(12, open("/prog", O_RDONLY | O_TRUNC) == -1 && errno == ETXTBSY);
	errno = 0;
	CHECK(13, truncate("/prog", 0) == -1 && errno == ETXTBSY);
	int fd = open("/prog", O_RDONLY);
	CHECK(14, fd >= 0 && close(fd) == 0);
	errno = 0;
	CHECK(15, open("/guest", O_WRONLY) == -1 && errno == ETXTBSY); /* the one that runs this, of the host's tree, before a copy is made of it to be written */
	errno = 0;
	CHECK(16, truncate("/guest", 0) == -1 && errno == ETXTBSY);

	/* a file that is replaced by name is another file, which is not run */
	CHECK(20, unlink("/prog") == 0);
	CHECK(21, copy("/guest", "/prog")); /* a new file, which nothing runs */
	fd = open("/prog", O_WRONLY | O_APPEND);
	CHECK(22, fd >= 0 && close(fd) == 0 && truncate("/prog", 4) == 0);

	/* and one that is run no longer is any file's to write */
	CHECK(30, kill(child, SIGKILL) == 0);
	int status = 0;
	CHECK(31, waitpid(child, &status, 0) == child);
	CHECK(32, copy("/guest", "/prog2"));
	pid_t again = fork();
	if (again == 0) {
		dup2(ready[1], 3);
		execl("/prog2", "prog2", "run", (char *)0);
		_exit(127);
	}
	CHECK(33, read(ready[0], &c, 1) == 1);
	errno = 0;
	CHECK(34, open("/prog2", O_WRONLY) == -1 && errno == ETXTBSY);
	kill(again, SIGKILL);
	CHECK(35, waitpid(again, &status, 0) == again);
	fd = open("/prog2", O_WRONLY);
	CHECK(36, fd >= 0 && close(fd) == 0);
	return 0;
}
`

func TestAFileThatRunsIsNotWritten(t *testing.T) {
	lower, upper := t.TempDir(), t.TempDir()
	lower, upper = reachable(t, lower), reachable(t, upper)
	compileC(t, t.TempDir(), filepath.Join(lower, "guest"), busyGuest, "-static", "-no-pie")
	runGuestProgram(t, writesRoot(lower, upper), "/guest")
	if _, err := os.Lstat(filepath.Join(upper, "guest")); err == nil {
		t.Error("the program that runs was copied up to be written, and refused after")
	}
}

// chrootGuest moves its root into a directory it made, and finds that what is outside it is not there, that what leads out stays in, and that what it runs is run from there.
const chrootGuest = cHelpers + `
#include <sys/wait.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

static int copy(const char *from, const char *to) {
	char buf[65536];
	int in = open(from, O_RDONLY), out = open(to, O_CREAT | O_WRONLY | O_TRUNC, 0755);
	if (in < 0 || out < 0) return 0;
	for (ssize_t n; (n = read(in, buf, sizeof buf)) > 0; )
		if (write(out, buf, n) != n) return 0;
	return close(in) == 0 && close(out) == 0;
}

static int reads(const char *path, const char *want) {
	char buf[8] = {0};
	int fd = open(path, O_RDONLY);
	if (fd < 0) return 0;
	ssize_t n = read(fd, buf, sizeof buf - 1);
	close(fd);
	return n >= 0 && !strcmp(buf, want);
}

int main(int argc, char **argv) {
	char cwd[64];
	if (argc > 1) { /* run in the jail */
		if (!reads("/file", "in")) return 41;
		if (!getcwd(cwd, sizeof cwd) || strcmp(cwd, "/sub")) return 42;
		errno = 0;
		return open("/jail/file", O_RDONLY) < 0 && errno == ENOENT ? 0 : 43;
	}
	int fd;
	CHECK(1, mkdir("/jail", 0755) == 0 && mkdir("/jail/bin", 0755) == 0 && mkdir("/jail/sub", 0755) == 0 && mkdir("/jail/sub2", 0755) == 0);
	fd = open("/jail/file", O_CREAT | O_WRONLY, 0644);
	CHECK(2, fd >= 0 && write(fd, "in", 2) == 2 && close(fd) == 0);
	CHECK(3, symlink("/file", "/jail/abs") == 0 && symlink("../../../file", "/jail/rel") == 0 && copy("/guest", "/jail/bin/self"));
	CHECK(4, reads("/file", "") == 0 && reads("/jail/file", "in")); /* outside, /file is not there, and the jail's is */

	errno = 0;
	CHECK(10, chroot("/nowhere") == -1 && errno == ENOENT);
	errno = 0;
	CHECK(11, chroot("/jail/file") == -1 && errno == ENOTDIR);
	CHECK(12, chdir("/jail/sub") == 0 && chroot("/jail") == 0);

	/* the jail is the whole of the world, which "/" is the top of, and ".." cannot leave */
	CHECK(20, getcwd(cwd, sizeof cwd) && !strcmp(cwd, "/sub")); /* where it was, as it is seen from the new root */
	CHECK(21, reads("/file", "in") && reads("../file", "in") && reads("/../../file", "in"));
	errno = 0;
	CHECK(22, open("/jail/file", O_RDONLY) == -1 && errno == ENOENT && open("/guest", O_RDONLY) == -1 && errno == ENOENT);
	CHECK(23, reads("/abs", "in") && reads("/rel", "in")); /* absolute links start at the root, and relative ones stop there */
	CHECK(24, chdir("/../../..") == 0 && getcwd(cwd, sizeof cwd) && !strcmp(cwd, "/"));
	{
		char link[64];
		ssize_t n = readlink("/abs", link, sizeof link - 1);
		CHECK(25, n == 5 && !memcmp(link, "/file", 5)); /* what a link says is what it says */
	}

	/* what is run is run from there */
	CHECK(30, chdir("/sub") == 0);
	pid_t child = fork();
	if (child == 0) {
		execl("/bin/self", "self", "x", (char *)0);
		_exit(127);
	}
	int status = 0;
	CHECK(31, waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	if (WEXITSTATUS(status)) fprintf(stderr, "the program run in the jail ended with %d\n", WEXITSTATUS(status));

	/* a root can be moved again, into what is in it, and then there is nothing else */
	CHECK(40, chroot("/sub2") == 0);
	errno = 0;
	CHECK(41, open("/file", O_RDONLY) == -1 && errno == ENOENT);
	return 0;
}
`

func TestChroot(t *testing.T) {
	lower, upper := reachable(t, t.TempDir()), reachable(t, t.TempDir())
	compileC(t, t.TempDir(), filepath.Join(lower, "guest"), chrootGuest, "-static", "-no-pie")
	runGuestProgram(t, writesRoot(lower, upper), "/guest")
	if b, err := os.ReadFile(filepath.Join(upper, "jail", "file")); err != nil || string(b) != "in" {
		t.Errorf("the jail's file is %q, %v", b, err)
	}
}
