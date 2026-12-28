//go:build linux && !posix_trap

package process_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
	"golang.org/x/sys/unix"
)

// tmpfsConfig is a simulation with an in-memory tmpfs at /mnt, over the host's tree.
func tmpfsConfig() simulation.Config {
	return simulation.Config{ReadOnly: true, Mounts: []simulation.MountSpec{simulation.TmpfsMount("/mnt")}} // the host's tree is read-only: a run that is not asked to is one that changes it
}

// A file made in an in-memory tmpfs is an ordinary one to the guest: opened, written, read, mapped, and stat, with the offset of each open its own, though its data is the supervisor's and the guest's kernel does every one of those on a descriptor it was given.
const memFileGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

int main(void) {
	int fd = open("/mnt/f", O_CREAT | O_EXCL | O_RDWR, 0640);
	CHECK(10, fd >= 0);
	CHECK(11, write(fd, "hello world", 11) == 11);
	// a second open of the same file has an offset of its own, and sees what the first wrote
	int other = open("/mnt/f", O_RDONLY);
	CHECK(12, other >= 0 && other != fd);
	char buf[32] = {0};
	CHECK(13, read(other, buf, 5) == 5 && memcmp(buf, "hello", 5) == 0);
	CHECK(14, lseek(fd, 0, SEEK_CUR) == 11);
	CHECK(15, lseek(other, 0, SEEK_CUR) == 5);

	// the metadata is the tree's: the guest's own identity (root) and the mode with the umask applied
	struct stat st;
	CHECK(16, fstat(fd, &st) == 0 && st.st_size == 11 && S_ISREG(st.st_mode) && st.st_uid == 0 && (st.st_mode & 07777) == (0640 & ~umask(022)));
	struct stat byName;
	CHECK(17, stat("/mnt/f", &byName) == 0 && byName.st_size == 11 && byName.st_ino == st.st_ino);

	// what a mapping sees is the file's pages, and a write through one is seen by a read
	char *map = mmap(0, 11, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(18, map != MAP_FAILED && memcmp(map, "hello world", 11) == 0);
	map[0] = 'J';
	CHECK(19, pread(other, buf, 5, 0) == 5 && memcmp(buf, "Jello", 5) == 0);
	munmap(map, 11);

	// the open of what is there: O_EXCL fails, O_TRUNC empties it, O_APPEND appends
	CHECK(20, open("/mnt/f", O_CREAT | O_EXCL | O_RDWR, 0640) < 0 && errno == EEXIST);
	int app = open("/mnt/f", O_WRONLY | O_APPEND);
	CHECK(21, app >= 0 && write(app, "!", 1) == 1);
	CHECK(22, stat("/mnt/f", &byName) == 0 && byName.st_size == 12);
	close(app);
	int trunc = open("/mnt/f", O_WRONLY | O_TRUNC);
	CHECK(23, trunc >= 0 && stat("/mnt/f", &byName) == 0 && byName.st_size == 0);
	close(trunc);
	CHECK(24, read(other, buf, 5) == 0); // the other offset is past the end of what is left

	// the mode of what was made is the guest's, and what is not there is not
	CHECK(25, open("/mnt/nowhere", O_RDONLY) < 0 && errno == ENOENT);
	CHECK(26, open("/mnt/no/such", O_CREAT | O_RDWR, 0600) < 0 && errno == ENOENT);
	CHECK(27, open("/mnt/f", O_RDONLY | O_DIRECTORY) < 0 && errno == ENOTDIR);
	close(fd);
	close(other);

	// the descriptors that carried the file in are gone: only the ones the guest opened were ever there
	int probe = open("/dev/null", O_RDONLY);
	CHECK(28, probe >= 0 && probe < 8);
	return 0;
}
`

func TestMemFileOpenCreateReadWriteMap(t *testing.T) { runCGuestIn(t, tmpfsConfig(), memFileGuest) }

// The tree of a tmpfs can be changed by path, as a filesystem's can: entries made and removed, renamed and linked, with the answers a filesystem gives for what cannot be done.
const memTreeGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define FAILS(n, call, want) CHECK(n, (call) < 0 && errno == (want))

static int make(const char *path, const char *data) {
	int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	if (fd < 0) return -1;
	int ok = write(fd, data, strlen(data)) == (ssize_t)strlen(data);
	close(fd);
	return ok ? 0 : -1;
}

int main(void) {
	umask(022);
	struct stat st, st2;

	// directories
	CHECK(10, mkdir("/mnt/d", 0777) == 0);
	CHECK(11, stat("/mnt/d", &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 0755 && st.st_nlink == 2 && st.st_uid == 0);
	FAILS(12, mkdir("/mnt/d", 0755), EEXIST);
	FAILS(13, mkdir("/mnt/x/y", 0755), ENOENT);
	CHECK(14, mkdir("/mnt/d/sub", 0755) == 0 && stat("/mnt/d", &st) == 0 && st.st_nlink == 3);
	FAILS(15, rmdir("/mnt/d"), ENOTEMPTY);
	CHECK(16, rmdir("/mnt/d/sub") == 0 && stat("/mnt/d", &st) == 0 && st.st_nlink == 2);
	FAILS(17, rmdir("/mnt/nowhere"), ENOENT);

	// symbolic links
	CHECK(20, symlink("some/target", "/mnt/l") == 0);
	char buf[64];
	CHECK(21, readlink("/mnt/l", buf, sizeof buf) == 11 && memcmp(buf, "some/target", 11) == 0);
	CHECK(22, lstat("/mnt/l", &st) == 0 && S_ISLNK(st.st_mode) && st.st_size == 11);
	FAILS(23, stat("/mnt/l", &st), ENOENT);
	FAILS(24, symlink("x", "/mnt/l"), EEXIST);

	// files: a hard link, a rename of it, and one that replaces
	CHECK(30, make("/mnt/d/f", "contents") == 0);
	CHECK(31, link("/mnt/d/f", "/mnt/d/g") == 0 && stat("/mnt/d/f", &st) == 0 && stat("/mnt/d/g", &st2) == 0 && st.st_ino == st2.st_ino && st.st_nlink == 2);
	FAILS(32, link("/mnt/d", "/mnt/dd"), EPERM);
	FAILS(33, link("/mnt/d/f", "/mnt/d/g"), EEXIST);
	CHECK(34, rename("/mnt/d/g", "/mnt/h") == 0);
	FAILS(35, stat("/mnt/d/g", &st), ENOENT);
	CHECK(36, stat("/mnt/h", &st) == 0 && st.st_nlink == 2 && st.st_size == 8);
	CHECK(37, make("/mnt/o", "new") == 0 && rename("/mnt/o", "/mnt/d/f") == 0 && stat("/mnt/d/f", &st) == 0 && st.st_size == 3 && st.st_nlink == 1);
	CHECK(38, syscall(SYS_renameat2, AT_FDCWD, "/mnt/h", AT_FDCWD, "/mnt/d/f", RENAME_NOREPLACE) < 0 && errno == EEXIST);
	CHECK(39, syscall(SYS_renameat2, AT_FDCWD, "/mnt/h", AT_FDCWD, "/mnt/d/f", RENAME_EXCHANGE) == 0 && stat("/mnt/d/f", &st) == 0 && st.st_size == 8);
	FAILS(40, rename("/mnt/d", "/mnt/d/inside"), EINVAL);
	FAILS(41, rename("/mnt/d/f", "/mnt/d"), ENOTEMPTY); /* the directory holds it: Linux says so before it says that a file is not one to move over a directory */
	FAILS(42, rename("/mnt/d", "/mnt/h"), ENOTDIR);
	CHECK(43, unlink("/mnt/d/f") == 0);
	FAILS(44, unlink("/mnt/d"), EISDIR);
	FAILS(45, unlink("/mnt/d/f"), ENOENT);
	CHECK(46, unlinkat(AT_FDCWD, "/mnt/d", AT_REMOVEDIR) == 0 && rmdir("/mnt/nowhere") < 0);

	// special files, which root may make
	CHECK(50, mknod("/mnt/fifo", S_IFIFO | 0600, 0) == 0 && stat("/mnt/fifo", &st) == 0 && S_ISFIFO(st.st_mode));
	CHECK(51, mknod("/mnt/null", S_IFCHR | 0666, makedev(1, 3)) == 0 && stat("/mnt/null", &st) == 0 && S_ISCHR(st.st_mode) && major(st.st_rdev) == 1 && minor(st.st_rdev) == 3);
	CHECK(52, mknod("/mnt/reg", S_IFREG | 0640, 0) == 0 && stat("/mnt/reg", &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0640 && st.st_size == 0);

	// attributes
	CHECK(60, chmod("/mnt/h", 04755) == 0 && stat("/mnt/h", &st) == 0 && (st.st_mode & 07777) == 04755);
	CHECK(61, chown("/mnt/h", 1234, 5678) == 0 && stat("/mnt/h", &st) == 0 && st.st_uid == 1234 && st.st_gid == 5678 && (st.st_mode & 07777) == 0755);
	CHECK(62, chown("/mnt/h", -1, 99) == 0 && stat("/mnt/h", &st) == 0 && st.st_uid == 1234 && st.st_gid == 99);
	struct timespec times[2] = {{100, 5}, {200, 7}};
	CHECK(63, utimensat(AT_FDCWD, "/mnt/h", times, 0) == 0 && stat("/mnt/h", &st) == 0 && st.st_atim.tv_sec == 100 && st.st_atim.tv_nsec == 5 && st.st_mtim.tv_sec == 200 && st.st_mtim.tv_nsec == 7);
	struct timespec omit[2] = {{0, UTIME_OMIT}, {300, 0}};
	CHECK(64, utimensat(AT_FDCWD, "/mnt/h", omit, 0) == 0 && stat("/mnt/h", &st) == 0 && st.st_atim.tv_sec == 100 && st.st_mtim.tv_sec == 300);
	CHECK(65, truncate("/mnt/h", 3) == 0 && stat("/mnt/h", &st) == 0 && st.st_size == 3);
	CHECK(66, truncate("/mnt/h", 10) == 0 && stat("/mnt/h", &st) == 0 && st.st_size == 10);
	FAILS(67, truncate("/mnt", 1), EISDIR);
	FAILS(68, chmod("/mnt/nowhere", 0600), ENOENT);

	// through a link, which these follow, and not through it
	CHECK(70, symlink("/mnt/h", "/mnt/hl") == 0 && chmod("/mnt/hl", 0600) == 0 && stat("/mnt/h", &st) == 0 && (st.st_mode & 07777) == 0600);
	CHECK(71, lchown("/mnt/hl", 7, 8) == 0 && lstat("/mnt/hl", &st) == 0 && st.st_uid == 7 && stat("/mnt/h", &st2) == 0 && st2.st_uid == 1234);

	// by descriptor, which the guest holds: the changes are the tree's, and the data it holds is its own
	int f = open("/mnt/h", O_RDWR);
	CHECK(80, f >= 0);
	CHECK(81, fchmod(f, 0640) == 0 && fstat(f, &st) == 0 && (st.st_mode & 07777) == 0640);
	CHECK(82, fchown(f, 11, 12) == 0 && fstat(f, &st) == 0 && st.st_uid == 11 && st.st_gid == 12);
	struct timespec t2[2] = {{500, 0}, {600, 0}};
	CHECK(83, futimens(f, t2) == 0 && fstat(f, &st) == 0 && st.st_atim.tv_sec == 500 && st.st_mtim.tv_sec == 600);
	CHECK(84, ftruncate(f, 4) == 0 && fstat(f, &st) == 0 && st.st_size == 4 && stat("/mnt/h", &st2) == 0 && st2.st_size == 4);
	CHECK(85, fsetxattr(f, "user.k", "v", 1, 0) == 0 && fgetxattr(f, "user.k", buf, sizeof buf) == 1 && buf[0] == 'v');
	CHECK(86, getxattr("/mnt/h", "user.k", buf, sizeof buf) == 1 && getxattr("/mnt/h", "user.k", 0, 0) == 1);
	CHECK(87, listxattr("/mnt/h", buf, sizeof buf) == 7 && strcmp(buf, "user.k") == 0);
	CHECK(88, getxattr("/mnt/h", "user.k", buf, 0 + 1 - 1) == 1 && fremovexattr(f, "user.k") == 0);
	FAILS(89, getxattr("/mnt/h", "user.k", buf, sizeof buf), ENODATA);
	CHECK(90, access("/mnt/h", W_OK) == 0 && access("/mnt/h", R_OK | W_OK) == 0 && access("/mnt/nowhere", F_OK) < 0);
	close(f);
	// a FIFO has the real one behind it (opened without waiting for a writer, which a blocking open would), and a device has nothing
	int fifo = open("/mnt/fifo", O_RDONLY | O_NONBLOCK);
	CHECK(91, fifo >= 0 && fstat(fifo, &st) == 0 && S_ISFIFO(st.st_mode));
	CHECK(92, mknod("/mnt/odd", S_IFCHR | 0666, makedev(250, 7)) == 0);
	FAILS(93, open("/mnt/odd", O_RDONLY), ENXIO); // a device that nothing is behind
	int nul = open("/mnt/null", O_RDWR); // one that the synthetic /dev has is the host's
	CHECK(94, nul >= 0 && write(nul, "x", 1) == 1 && read(nul, buf, sizeof buf) == 0);
	return 0;
}
`

func TestMemTreeCanBeChangedByPath(t *testing.T) { runCGuestIn(t, tmpfsConfig(), memTreeGuest) }

// Who may change a tree is what its owners and modes say, for a guest that is not root: a directory it cannot write is not one it can make entries in, and in one it can, what it makes is its own.  (The sticky bit and the files of others, which need two owners, are tested where the tree can be made to have them: memops_test.go in pkg/ptrace.)
const memTreePermissionsGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define FAILS(n, call, want) CHECK(n, (call) < 0 && errno == (want))

int main(void) {
	umask(022);
	struct stat st;
	CHECK(10, getuid() == 1000 && getgid() == 2000);
	// /closed is a directory of root's, 0755: it can be read, and not written
	FAILS(11, open("/closed/x", O_CREAT | O_WRONLY, 0644), EACCES);
	FAILS(12, mkdir("/closed/d", 0755), EACCES);
	FAILS(13, symlink("x", "/closed/l"), EACCES);
	FAILS(14, mknod("/closed/n", S_IFIFO | 0600, 0), EACCES);
	CHECK(15, stat("/closed", &st) == 0 && st.st_uid == 0 && (st.st_mode & 07777) == 0755);

	// /open is 01777: anyone may make entries, which are theirs
	int fd = open("/open/f", O_CREAT | O_WRONLY, 0644);
	CHECK(20, fd >= 0);
	close(fd);
	CHECK(21, stat("/open/f", &st) == 0 && st.st_uid == 1000 && st.st_gid == 2000);
	CHECK(22, mkdir("/open/d", 0755) == 0 && stat("/open/d", &st) == 0 && st.st_uid == 1000 && st.st_gid == 2000);
	CHECK(23, chmod("/open/d", 0700) == 0 && chown("/open/d", -1, 2000) == 0 && chown("/open/d", 1000, -1) == 0);
	FAILS(24, chown("/open/d", 0, -1), EPERM);
	FAILS(25, chown("/open/d", -1, 5), EPERM);
	FAILS(26, mknod("/open/dev", S_IFCHR | 0666, 0x103), EPERM);
	CHECK(27, mknod("/open/fifo", S_IFIFO | 0600, 0) == 0);
	CHECK(28, rename("/open/f", "/open/g") == 0 && unlink("/open/g") == 0 && rmdir("/open/d") == 0);
	// what is made in a directory of one's own that is not writable can be made in no more
	CHECK(30, mkdir("/open/ro", 0555) == 0);
	FAILS(31, mkdir("/open/ro/x", 0755), EACCES);
	return 0;
}
`

func TestMemTreePermissions(t *testing.T) {
	cfg := simulation.Config{
		VirtualUID: 1000, VirtualGID: 2000,
		Mounts: []simulation.MountSpec{
			simulation.TmpfsMount("/closed").WithMode(0o755),
			simulation.TmpfsMount("/open").WithMode(0o1777),
		},
	}
	runCGuestIn(t, cfg, memTreePermissionsGuest)
}

// A directory of a tree that is setgid gives its group to what is made in it, a file, a file with no name, and a directory, which has the bit as well; one that is not gives the group of the user who makes it; and a directory that the user may not write is refused for both kinds of file.
const memSetgidGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define FAILS(n, call, want) CHECK(n, (call) < 0 && errno == (want))

static int owned(const char *path, unsigned uid, unsigned gid, unsigned mode) {
	struct stat st;
	return stat(path, &st) == 0 && st.st_uid == uid && st.st_gid == gid && (st.st_mode & 07777) == mode;
}

int main(void) {
	struct stat st;
	umask(022);

	CHECK(10, mkdir("/mnt/g", 0775) == 0 && chown("/mnt/g", -1, 3000) == 0 && chmod("/mnt/g", 02775) == 0);
	int fd = open("/mnt/g/f", O_CREAT | O_WRONLY, 0644);
	CHECK(11, fd >= 0 && close(fd) == 0 && owned("/mnt/g/f", 1000, 3000, 0644));
	CHECK(12, mkdir("/mnt/g/d", 0755) == 0 && owned("/mnt/g/d", 1000, 3000, 02755));
	fd = open("/mnt/g", O_TMPFILE | O_RDWR, 0600);
	CHECK(13, fd >= 0 && fstat(fd, &st) == 0 && st.st_uid == 1000 && st.st_gid == 3000 && close(fd) == 0);

	CHECK(20, mkdir("/mnt/p", 0775) == 0);
	fd = open("/mnt/p/f", O_CREAT | O_WRONLY, 0644);
	CHECK(21, fd >= 0 && close(fd) == 0 && owned("/mnt/p/f", 1000, 2000, 0644));
	fd = open("/mnt/p", O_TMPFILE | O_RDWR, 0600);
	CHECK(22, fd >= 0 && fstat(fd, &st) == 0 && st.st_gid == 2000 && close(fd) == 0);

	CHECK(30, mkdir("/mnt/ro", 0555) == 0);
	FAILS(31, open("/mnt/ro", O_TMPFILE | O_RDWR, 0600), EACCES);
	FAILS(32, open("/mnt/ro/f", O_CREAT | O_WRONLY, 0644), EACCES);
	return 0;
}
`

func TestMemSetgidDirectory(t *testing.T) {
	requireTree(t)
	cfg := simulation.Config{
		VirtualUID: 1000, VirtualGID: 2000, SupplementaryGroups: []uint32{3000},
		Mounts: []simulation.MountSpec{simulation.TmpfsMount("/mnt").WithMode(0o777)},
	}
	runCGuestIn(t, cfg, memSetgidGuest)
}

// A file of a tree is handed to a guest over a socket that the guest holds a descriptor of for as long as the description takes to arrive, so that a guest with one descriptor left is told that it has none (EMFILE), where the kernel opens the file; with none left it is told so as the kernel does, and with two it is given the file.
const memOneDescriptorGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

// with that many descriptors free, and the standard three held, what open gives for the file: the number, or the error as a negative one
static int openWith(int free, const char *path, int flags) {
	fflush(stdout);
	int fds[2];
	if (pipe(fds) < 0) return -1000;
	pid_t child = fork();
	if (child == 0) {
		int result;
		close(fds[0]);
		if (fds[1] != 3 && dup2(fds[1], 3) != 3) _exit(4); // the result is written to 3, which is held with the standard three, and nothing else is
		for (int fd = 4; fd < 64; fd++) close(fd);
		struct rlimit limit = {4 + free, 4 + free};
		if (setrlimit(RLIMIT_NOFILE, &limit) < 0) _exit(2);
		int fd = open(path, flags, 0644);
		result = fd < 0 ? -errno : fd;
		if (write(3, &result, sizeof result) != sizeof result) _exit(3);
		_exit(0);
	}
	close(fds[1]);
	int result = -1000, status = 0;
	if (read(fds[0], &result, sizeof result) != sizeof result) result = -1001;
	close(fds[0]);
	waitpid(child, &status, 0);
	return result;
}

int main(void) {
	CHECK(10, close(open("/mnt/a", O_CREAT | O_WRONLY, 0644)) == 0);
	CHECK(11, openWith(0, "/mnt/a", O_RDONLY) == -EMFILE);
	CHECK(12, openWith(1, "/mnt/a", O_RDONLY) == -EMFILE); // the kernel gives the descriptor that is left
	CHECK(13, openWith(2, "/mnt/a", O_RDONLY) >= 0);
	CHECK(14, openWith(0, "/mnt/b", O_CREAT | O_WRONLY) == -EMFILE);
	CHECK(15, openWith(1, "/mnt/b", O_CREAT | O_WRONLY) == -EMFILE);
	CHECK(16, openWith(2, "/mnt/b", O_CREAT | O_WRONLY) >= 0);
	return 0;
}
`

func TestMemFileWithOneDescriptorLeft(t *testing.T) {
	requireTree(t)
	runCGuestIn(t, simulation.Config{Mounts: []simulation.MountSpec{simulation.TmpfsMount("/mnt")}}, memOneDescriptorGuest)
}

// memGuest32 is a Go program of a 32-bit architecture that makes, reads, renames, links and changes files of a tmpfs, so that the 32-bit forms of every one of those syscalls, with their own layouts of times and lengths, and the descriptor the guest is given, are run: a 64-bit supervisor reading a 32-bit task, or a 32-bit one supervising its own kind.
const memGuest32 = `package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

func check(n int, err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "check %d: %v\n", n, err)
		os.Exit(n)
	}
}

func want(n int, ok bool, what string) {
	if !ok {
		fmt.Fprintf(os.Stderr, "check %d: %s\n", n, what)
		os.Exit(n)
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "child" {
		// the guest's own copy, run from the tree
		exe, err := os.Readlink("/proc/self/exe")
		if err != nil || exe != "/mnt/self" || os.Args[0] != "/mnt/self" {
			os.Exit(90)
		}
		os.Exit(0)
	}
	syscall.Umask(022)
	f, err := os.OpenFile("/mnt/f", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o666)
	check(10, err)
	_, err = f.WriteString("hello world")
	check(11, err)
	_, err = f.Seek(0, 0)
	check(12, err)
	data, err := io.ReadAll(f)
	want(13, err == nil && string(data) == "hello world", "read back")
	info, err := f.Stat()
	check(14, err)
	want(15, info.Size() == 11 && info.Mode().Perm() == 0o644, fmt.Sprintf("stat %v %v", info.Size(), info.Mode()))
	f.Close()

	// two opens: an offset each, and an append
	a, err := os.OpenFile("/mnt/f", os.O_RDONLY, 0)
	check(20, err)
	b, err := os.OpenFile("/mnt/f", os.O_WRONLY|os.O_APPEND, 0)
	check(21, err)
	_, err = b.WriteString("!")
	check(22, err)
	b.Close()
	data, err = io.ReadAll(a)
	want(23, err == nil && string(data) == "hello world!", "read after an append")
	a.Close()

	check(30, os.Mkdir("/mnt/d", 0o755))
	check(31, os.Rename("/mnt/f", "/mnt/d/g"))
	_, err = os.Stat("/mnt/f")
	want(32, os.IsNotExist(err), "the old name is gone")
	check(33, os.Link("/mnt/d/g", "/mnt/d/h"))
	st, err := os.Stat("/mnt/d/h")
	check(34, err)
	want(35, st.Sys().(*syscall.Stat_t).Nlink == 2, "two links")
	check(36, os.Symlink("d/g", "/mnt/l"))
	target, err := os.Readlink("/mnt/l")
	want(37, err == nil && target == "d/g", "readlink")

	check(40, os.Chmod("/mnt/d/g", 0o600))
	check(41, os.Chown("/mnt/d/g", 11, 12))
	st, err = os.Stat("/mnt/d/g")
	check(42, err)
	sys := st.Sys().(*syscall.Stat_t)
	want(43, st.Mode().Perm() == 0o600 && sys.Uid == 11 && sys.Gid == 12, fmt.Sprintf("attributes %v %d:%d", st.Mode(), sys.Uid, sys.Gid))
	when := time.Unix(1_000_000_000, 0)
	check(44, os.Chtimes("/mnt/d/g", when, when))
	st, err = os.Stat("/mnt/d/g")
	check(45, err)
	want(46, st.ModTime().Equal(when), fmt.Sprintf("mtime %v", st.ModTime()))
	check(47, os.Truncate("/mnt/d/g", 5)) // truncate64, whose 64-bit length is two registers, after one the ABI skips
	st, err = os.Stat("/mnt/d/g")
	check(48, err)
	want(49, st.Size() == 5, fmt.Sprintf("size %d", st.Size()))

	// statfs64 and fstatfs64, whose structure is the 32-bit ABI's packed one: a tmpfs's, with the size of the structure before the buffer
	var fs syscall.Statfs_t
	check(51, syscall.Statfs("/mnt/d/g", &fs))
	want(52, uint32(fs.Type) == 0x01021994 && fs.Bsize == 4096 && fs.Namelen == 255 && fs.Blocks > 0 && fs.Bfree == fs.Blocks-1 && fs.Ffree == fs.Files-4, fmt.Sprintf("statfs %+v", fs)) // a page for the file of 5 bytes, and a file each for the root, the directory, the file and the link
	g, err := os.Open("/mnt/d")
	check(53, err)
	check(54, syscall.Fstatfs(int(g.Fd()), &fs))
	want(55, uint32(fs.Type) == 0x01021994, fmt.Sprintf("fstatfs %+v", fs))
	g.Close()

	// a unix socket bound in the tree says the name it was bound by: getsockname, and accept
	sock, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	check(70, err)
	check(71, syscall.Bind(sock, &syscall.SockaddrUnix{Name: "/mnt/d/sock"}))
	check(72, syscall.Listen(sock, 1))
	sa, err := syscall.Getsockname(sock)
	check(73, err)
	un, isUnix := sa.(*syscall.SockaddrUnix)
	want(74, isUnix && un.Name == "/mnt/d/sock", fmt.Sprintf("getsockname %#v", sa))
	cl, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	check(75, err)
	check(76, syscall.Connect(cl, &syscall.SockaddrUnix{Name: "/mnt/d/sock"}))
	peer, err := syscall.Getpeername(cl)
	check(77, err)
	un, isUnix = peer.(*syscall.SockaddrUnix)
	want(78, isUnix && un.Name == "/mnt/d/sock", fmt.Sprintf("getpeername %#v", peer))
	syscall.Close(cl)
	syscall.Close(sock)
	check(79, os.Remove("/mnt/d/sock"))

	entries, err := os.ReadDir("/mnt/d")
	want(50, err == nil && len(entries) == 2 && entries[0].Name() == "g" && entries[1].Name() == "h", fmt.Sprintf("listing %v %v", entries, err))
	check(60, os.Remove("/mnt/d/g"))
	check(61, os.Remove("/mnt/d/h"))
	check(62, os.Remove("/mnt/d"))
	check(63, os.Remove("/mnt/l"))

	// the guest's own program, made in the tree and run from it: the 32-bit execve (and execveat) that is run by a descriptor of a file of memory, which is given to this ABI's task
	self, err := os.Open("/proc/self/exe")
	check(80, err)
	copied, err := os.OpenFile("/mnt/self", os.O_CREATE|os.O_WRONLY, 0o755)
	check(81, err)
	_, err = io.Copy(copied, self)
	check(82, err)
	check(83, copied.Close())
	self.Close()
	check(84, exec.Command("/mnt/self", "child").Run())
}
`

func TestMemTree32BitGuest(t *testing.T) {
	requireTree(t)
	goarch, arch := "386", uint32(unix.AUDIT_ARCH_I386)
	if runtime.GOARCH == "arm64" || runtime.GOARCH == "arm" {
		goarch, arch = "arm", unix.AUDIT_ARCH_ARM
	}
	guest := goBuild(t, memGuest32, goarch, "guest")
	if !hostEnters(t, guest, arch) {
		t.Skip("this host does not run such programs natively")
	}
	rt := supervisor.New(tmpfsConfig())
	defer rt.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	result, err := rt.Run(ctx, guest)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Errorf("guest exited %d (its stderr above names the failure)", result.ExitCode)
	}
}

// With --in-memory the guest's tree is the host's with an in-memory layer on top: the guest can write what is the host's, remove it, move it and change it, and the host's own is as it was.
const overlayGuest = `
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define FAILS(n, call, want) CHECK(n, (call) < 0 && errno == (want))
#define H "@HOST@/"

static int read_all(const char *path, char *buf, size_t size) {
	int fd = open(path, O_RDONLY);
	if (fd < 0) return -1;
	ssize_t n = read(fd, buf, size - 1);
	close(fd);
	if (n >= 0) buf[n] = 0;
	return (int)n;
}

static int listed(const char *dir, const char *name) {
	DIR *d = opendir(dir);
	if (!d) return -1;
	int found = 0;
	for (struct dirent *e; (e = readdir(d));) if (strcmp(e->d_name, name) == 0) found = 1;
	closedir(d);
	return found;
}

int main(void) {
	char buf[64];
	struct stat st;
	umask(022);

	// what the host has can be read, and written: the write is to a copy
	CHECK(10, read_all(H "f1", buf, sizeof buf) == 3 && strcmp(buf, "one") == 0);
	int fd = open(H "f1", O_RDWR);
	CHECK(11, fd >= 0 && write(fd, "ONE!", 4) == 4);
	close(fd);
	CHECK(12, read_all(H "f1", buf, sizeof buf) == 4 && strcmp(buf, "ONE!") == 0);
	CHECK(13, stat(H "f1", &st) == 0 && st.st_size == 4);
	fd = open(H "f2", O_WRONLY | O_TRUNC);
	CHECK(14, fd >= 0 && write(fd, "2", 1) == 1);
	close(fd);
	CHECK(15, read_all(H "f2", buf, sizeof buf) == 1 && strcmp(buf, "2") == 0);
	fd = open(H "f3", O_WRONLY | O_APPEND);
	CHECK(16, fd >= 0 && write(fd, "+", 1) == 1);
	close(fd);
	CHECK(17, read_all(H "f3", buf, sizeof buf) == 6 && strcmp(buf, "three+") == 0);
	FAILS(18, open(H "f4", O_WRONLY | O_CREAT | O_EXCL, 0644), EEXIST);

	// removed, and made again
	CHECK(20, unlink(H "f5") == 0);
	FAILS(21, stat(H "f5", &st), ENOENT);
	CHECK(22, listed(H, "f5") == 0 && listed(H, "f4") == 1);
	fd = open(H "f5", O_CREAT | O_WRONLY, 0600);
	CHECK(23, fd >= 0 && write(fd, "again", 5) == 5);
	close(fd);
	CHECK(24, read_all(H "f5", buf, sizeof buf) == 5 && strcmp(buf, "again") == 0 && stat(H "f5", &st) == 0 && (st.st_mode & 0777) == 0600);

	// changed in place, and moved
	CHECK(30, chmod(H "f4", 0600) == 0 && stat(H "f4", &st) == 0 && (st.st_mode & 07777) == 0600);
	CHECK(31, read_all(H "f4", buf, sizeof buf) == 4 && strcmp(buf, "four") == 0);
	CHECK(32, rename(H "f6", H "f6-moved") == 0);
	FAILS(33, stat(H "f6", &st), ENOENT);
	CHECK(34, read_all(H "f6-moved", buf, sizeof buf) == 3 && strcmp(buf, "six") == 0);
	CHECK(35, listed(H, "f6") == 0 && listed(H, "f6-moved") == 1);

	// a directory of the host's: made into, its files removed, itself removed, and made again with nothing in it
	CHECK(40, listed(H "dir", "inner") == 1);
	CHECK(41, mkdir(H "dir/new", 0755) == 0 && listed(H "dir", "new") == 1 && listed(H "dir", "inner") == 1);
	FAILS(42, rmdir(H "dir"), ENOTEMPTY);
	CHECK(43, rmdir(H "dir/new") == 0 && unlink(H "dir/inner") == 0 && rmdir(H "dir") == 0);
	FAILS(44, stat(H "dir", &st), ENOENT);
	CHECK(45, mkdir(H "dir", 0755) == 0 && listed(H "dir", "inner") == 0);
	FAILS(46, rename(H "dir", H "dir2"), EXDEV); // it has a directory of the host's under it
	return 0;
}
`

func TestInMemoryOverlayOverTheHost(t *testing.T) {
	host := t.TempDir()
	files := map[string]string{"f1": "one", "f2": "two", "f3": "three", "f4": "four", "f5": "five", "f6": "six", "dir/inner": "inner"}
	for name, content := range files {
		path := filepath.Join(host, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runCGuestIn(t, simulation.Config{InMemory: true}, strings.ReplaceAll(overlayGuest, "@HOST@", host))

	// whatever the guest did, the host has what it had
	for name, content := range files {
		if got, err := os.ReadFile(filepath.Join(host, name)); err != nil || string(got) != content {
			t.Errorf("the host's %s = %q, %v, want %q", name, got, err, content)
		}
	}
	var names []string
	entries, err := os.ReadDir(host)
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if want := "dir f1 f2 f3 f4 f5 f6"; err != nil || strings.Join(names, " ") != want {
		t.Errorf("the host's directory has %v, %v, want %s", names, err, want)
	}
	if got, err := os.Stat(filepath.Join(host, "f4")); err != nil || got.Mode().Perm() != 0o644 {
		t.Errorf("the host's f4 has mode %v, %v: the guest's chmod reached it", got, err)
	}
}

// A tmpfs with a size limit is full when its files hold that many bytes: a write that fits in part is a short one, one that has no room is ENOSPC, growing a file by truncating or preallocating it is refused, and removing a file makes room.
const memLimitGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define FAILS(n, call, want) CHECK(n, (call) < 0 && errno == (want))

int main(void) {
	// /small holds 100 bytes
	char block[200];
	memset(block, 'x', sizeof block);
	int fd = open("/small/a", O_CREAT | O_RDWR, 0644);
	CHECK(10, fd >= 0);
	CHECK(11, write(fd, block, 60) == 60);
	// 40 are left: a write of 60 is short, and writes 40
	CHECK(12, write(fd, block, 60) == 40);
	FAILS(13, write(fd, block, 1), ENOSPC);
	struct stat st;
	CHECK(14, fstat(fd, &st) == 0 && st.st_size == 100);
	// in place, a write needs no room
	CHECK(15, pwrite(fd, block, 10, 0) == 10);
	CHECK(16, pwrite(fd, block, 20, 90) == 10); // across the end: what fits is written
	FAILS(17, pwrite(fd, block, 1, 100), ENOSPC);
	FAILS(18, ftruncate(fd, 101), ENOSPC);
	CHECK(19, ftruncate(fd, 100) == 0);
	CHECK(20, posix_fallocate(fd, 0, 101) == ENOSPC); // which returns the error and sets no errno

	// a second file has no room, until the first gives some back
	int g = open("/small/b", O_CREAT | O_RDWR, 0644);
	CHECK(30, g >= 0);
	FAILS(31, write(g, block, 1), ENOSPC);
	struct iovec v[2] = {{block, 5}, {block, 5}};
	FAILS(32, writev(g, v, 2), ENOSPC);
	CHECK(33, ftruncate(fd, 70) == 0);
	CHECK(34, write(g, block, 100) == 30);
	CHECK(35, fstat(g, &st) == 0 && st.st_size == 30);
	close(fd);
	CHECK(36, unlink("/small/a") == 0);
	CHECK(37, write(g, block, 70) == 70);
	FAILS(38, write(g, block, 1), ENOSPC);

	// a file made to be long by truncating it, and by the path
	CHECK(40, truncate("/small/b", 10) == 0 && stat("/small/b", &st) == 0 && st.st_size == 10);
	FAILS(41, truncate("/small/b", 101), ENOSPC);
	close(g);

	// appending is judged by the end of the file
	int app = open("/small/b", O_WRONLY | O_APPEND);
	CHECK(50, app >= 0 && write(app, block, 200) == 90);
	FAILS(51, write(app, block, 1), ENOSPC);

	// a tree with no limit is not counted
	int big = open("/big/f", O_CREAT | O_WRONLY, 0644);
	CHECK(60, big >= 0 && write(big, block, 200) == 200);
	return 0;
}
`

// The limit is of the tree, which counts bytes: the kernel's tmpfs, which a run with SIMULACRA_TMPFS_BACKEND=mount makes of /small, holds whole pages, so that a size of 100 is a page of 4096 and a write of 60 more bytes is whole.
func TestMemSizeLimit(t *testing.T) {
	cfg := simulation.Config{TmpfsBackend: simulation.TmpfsBackendBuiltin, Mounts: []simulation.MountSpec{simulation.TmpfsMount("/small").WithSize(100), simulation.TmpfsMount("/big")}}
	runCGuestIn(t, cfg, memLimitGuest)
}

// A tmpfs says what a tmpfs says of itself to statfs and fstatfs, by path and by descriptor, whatever the descriptor is of: its pages (a `size=` of two pages is two, and a file of 4096 bytes takes one), its files, and the flags of its mount; and what is the host's is answered by the kernel as before.
const memStatfsGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define TMPFS_MAGIC 0x01021994
#define ST_RDONLY 1
#define ST_NOSUID 2
#define ST_NODEV 4
#define ST_NOEXEC 8

int main(void) {
	struct statfs s;
	char block[4096];
	memset(block, 'x', sizeof block);

	// /small is two pages, and nothing is in it but its root
	CHECK(10, statfs("/small", &s) == 0);
	CHECK(11, s.f_type == TMPFS_MAGIC && s.f_bsize == 4096 && s.f_frsize == 4096 && s.f_namelen == 255);
	CHECK(12, s.f_blocks == 2 && s.f_bfree == 2 && s.f_bavail == 2);
	CHECK(13, s.f_files > 2 && s.f_ffree == s.f_files - 1);
	CHECK(14, s.f_flags == 0x1020 /* ST_VALID and ST_RELATIME, which a tmpfs has */);

	// a file of a page takes one, by path and by descriptor, and a directory is a file
	int fd = open("/small/a", O_CREAT | O_RDWR, 0644);
	CHECK(20, fd >= 0 && write(fd, block, sizeof block) == sizeof block);
	CHECK(21, fstatfs(fd, &s) == 0 && s.f_type == TMPFS_MAGIC && s.f_blocks == 2 && s.f_bfree == 1 && s.f_bavail == 1);
	CHECK(22, s.f_ffree == s.f_files - 2); // the root and the file
	CHECK(23, mkdir("/small/d", 0755) == 0);
	CHECK(24, statfs("/small/a", &s) == 0 && s.f_bfree == 1);
	unsigned long files = s.f_files;
	CHECK(25, s.f_ffree == files - 3); // the root, the file and the directory
	CHECK(26, statfs("/small/d", &s) == 0 && s.f_type == TMPFS_MAGIC && s.f_bfree == 1);
	int dir = open("/small", O_RDONLY | O_DIRECTORY);
	CHECK(27, dir >= 0 && fstatfs(dir, &s) == 0 && s.f_type == TMPFS_MAGIC && s.f_blocks == 2);

	// a file with no name is still of the tmpfs
	CHECK(30, unlink("/small/a") == 0);
	CHECK(31, fstatfs(fd, &s) == 0 && s.f_type == TMPFS_MAGIC);
	close(fd);
	CHECK(32, statfs("/small", &s) == 0 && s.f_bfree == 2 && s.f_ffree == files - 2);

	// a tmpfs that has no size= is half of the memory, as the kernel's is, in its blocks and in its files
	CHECK(40, statfs("/big", &s) == 0 && s.f_type == TMPFS_MAGIC && s.f_blocks > 0 && s.f_blocks == s.f_bfree && s.f_files == s.f_blocks);

	// nr_inodes= is the files the tree may have, and df -i counts them
	CHECK(45, statfs("/few", &s) == 0 && s.f_files == 3 && s.f_ffree == 2);
	CHECK(46, mkdir("/few/a", 0755) == 0 && mkdir("/few/b", 0755) == 0);
	CHECK(47, statfs("/few", &s) == 0 && s.f_ffree == 0);
	CHECK(48, mkdir("/few/c", 0755) < 0 && errno == ENOSPC);
	int ff = open("/few/f", O_CREAT | O_WRONLY, 0600);
	CHECK(49, ff < 0 && errno == ENOSPC);
	CHECK(50, rmdir("/few/b") == 0 && mkdir("/few/c", 0755) == 0);

	// the flags of the mount
	CHECK(55, statfs("/locked", &s) == 0 && (s.f_flags & (ST_RDONLY | ST_NOSUID | ST_NODEV | ST_NOEXEC)) == (ST_NOSUID | ST_NODEV | ST_NOEXEC));
	CHECK(56, statfs("/small", &s) == 0 && (s.f_flags & (ST_RDONLY | ST_NOSUID | ST_NODEV | ST_NOEXEC)) == 0);

	// a name that is not there, and a descriptor that is not open, fail as they do
	CHECK(60, statfs("/small/missing", &s) < 0 && errno == ENOENT);
	CHECK(61, fstatfs(99, &s) < 0 && errno == EBADF);

	// what is the host's is the kernel's to say
	CHECK(70, statfs("/usr", &s) == 0 && s.f_type != 0);
	int h = open("/usr", O_RDONLY | O_DIRECTORY);
	CHECK(71, h >= 0 && fstatfs(h, &s) == 0 && s.f_type != 0);

	// each tmpfs is a device of its own, an anonymous one, that its files are on too: so that mountpoint, df and find -xdev can tell them from each other and from the host's
	struct stat a, b, c, d, e, f;
	CHECK(80, stat("/small", &a) == 0 && stat("/big", &b) == 0 && stat("/locked", &c) == 0 && stat("/usr", &d) == 0);
	CHECK(81, a.st_dev != b.st_dev && b.st_dev != c.st_dev && a.st_dev != c.st_dev && a.st_dev != d.st_dev && major(a.st_dev) == 0 && major(b.st_dev) == 0);
	int sf = open("/small/dev", O_CREAT | O_RDWR, 0600);
	CHECK(82, sf >= 0 && stat("/small/dev", &e) == 0 && fstat(sf, &f) == 0 && e.st_dev == a.st_dev && f.st_dev == a.st_dev);

	// a device node is not opened on a mount that is nodev, as it would not be for the host's
	CHECK(90, mknod("/locked/null", S_IFCHR | 0666, makedev(1, 3)) == 0);
	CHECK(91, open("/locked/null", O_RDONLY) < 0 && errno == EACCES);
	return 0;
}
`

func TestMemStatfs(t *testing.T) {
	requireTree(t)
	locked := simulation.TmpfsMount("/locked")
	locked.NoSUID, locked.NoDev, locked.NoExec = true, true, true
	cfg := simulation.Config{Mounts: []simulation.MountSpec{simulation.TmpfsMount("/small").WithSize(8192), simulation.TmpfsMount("/big"), simulation.TmpfsMount("/few").WithInodes(3), locked}}
	runCGuestIn(t, cfg, memStatfsGuest)
}

// A file of a tmpfs that a guest has open is the guest's whatever its name: it is stat and changed by its descriptor after it is unlinked (the way a temporary file is made and used) or moved to another name, it is held by every descriptor that is a copy of the first by dup or by fork, and the bytes it holds count against the size limit until the last of them is closed.
const memHeldGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define FAILS(n, call, want) CHECK(n, (call) < 0 && errno == (want))

int main(void) {
	struct stat st;
	char buf[16];

	// made, written, and unlinked: a file still, which has no name
	int fd = open("/mnt/t", O_CREAT | O_EXCL | O_RDWR, 0600);
	CHECK(10, fd >= 0 && write(fd, "hello", 5) == 5);
	CHECK(11, unlink("/mnt/t") == 0);
	CHECK(12, fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 5 && st.st_nlink == 0 && (st.st_mode & 07777) == 0600);
	CHECK(13, fchmod(fd, 0640) == 0 && fstat(fd, &st) == 0 && (st.st_mode & 07777) == 0640);
	CHECK(14, fchown(fd, 5, 6) == 0 && fstat(fd, &st) == 0 && st.st_uid == 5 && st.st_gid == 6);
	struct timespec ts[2] = {{1000000000, 0}, {1100000000, 0}};
	CHECK(15, futimens(fd, ts) == 0 && fstat(fd, &st) == 0 && st.st_atime == 1000000000 && st.st_mtime == 1100000000);
	CHECK(16, fsetxattr(fd, "user.k", "v", 1, 0) == 0 && fgetxattr(fd, "user.k", buf, sizeof buf) == 1 && buf[0] == 'v' && flistxattr(fd, buf, sizeof buf) == 7);
	CHECK(17, fremovexattr(fd, "user.k") == 0 && fgetxattr(fd, "user.k", buf, sizeof buf) < 0 && errno == ENODATA);
	CHECK(18, ftruncate(fd, 4096) == 0 && fstat(fd, &st) == 0 && st.st_size == 4096);
	void *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(19, m != MAP_FAILED && memcmp(m, "hello", 5) == 0);

	// its name is free to be made again, for another file
	int g = open("/mnt/t", O_CREAT | O_EXCL | O_RDWR, 0600);
	CHECK(20, g >= 0 && write(g, "0123456789", 10) == 10 && fstat(g, &st) == 0 && st.st_size == 10 && st.st_nlink == 1);
	// and moving it is not losing it, nor does the name it had mean it, which the other file has now
	CHECK(21, rename("/mnt/t", "/mnt/u") == 0 && fstat(g, &st) == 0 && st.st_size == 10 && st.st_nlink == 1);
	CHECK(22, fchmod(g, 0604) == 0 && stat("/mnt/u", &st) == 0 && (st.st_mode & 07777) == 0604);
	CHECK(23, fstat(fd, &st) == 0 && st.st_size == 4096 && st.st_nlink == 0);

	// a copy of the descriptor holds the file when the first is closed, and so does a child's, when the parent's are
	int d = dup(fd);
	CHECK(30, d >= 0 && close(fd) == 0 && fstat(d, &st) == 0 && st.st_size == 4096);
	int sync[2];
	CHECK(31, pipe(sync) == 0);
	pid_t pid = fork();
	CHECK(32, pid >= 0);
	if (pid == 0) {
		char c;
		if (read(sync[0], &c, 1) != 1) _exit(60);
		_exit(fstat(d, &st) == 0 && st.st_size == 4096 && st.st_nlink == 0 && fchmod(d, 0600) == 0 ? 0 : 61);
	}
	CHECK(33, close(d) == 0 && write(sync[1], "x", 1) == 1);
	int status;
	CHECK(34, waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);

	// the bytes of a file with no name count until the last descriptor of it is closed
	char block[100];
	memset(block, 'x', sizeof block);
	int a = open("/small/a", O_CREAT | O_RDWR, 0600);
	CHECK(40, a >= 0 && write(a, block, 100) == 100 && unlink("/small/a") == 0);
	int b = open("/small/b", O_CREAT | O_RDWR, 0600);
	CHECK(41, b >= 0);
	FAILS(42, write(b, block, 1), ENOSPC);
	int a2 = dup(a);
	CHECK(43, close(a) == 0);
	FAILS(44, write(b, block, 1), ENOSPC); // the copy has it
	CHECK(45, close(a2) == 0 && write(b, block, 100) == 100);
	return 0;
}
`

func TestMemFileOutlivesItsName(t *testing.T) {
	requireTree(t)
	cfg := simulation.Config{Mounts: []simulation.MountSpec{simulation.TmpfsMount("/mnt"), simulation.TmpfsMount("/small").WithSize(100)}}
	runCGuestIn(t, cfg, memHeldGuest)
}

// A file with no name, made by O_TMPFILE in a directory of a tmpfs, is in the tmpfs and not in the host's: it is written, read and stat as any is, counts against the size limit while it is open, is given a name by linkat (by its link in /proc, or by its descriptor for root) unless it was made with O_EXCL, and what is not for it to be made in is refused as it would be.
const memTmpfileGuest = `
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define FAILS(n, call, want) CHECK(n, (call) < 0 && errno == (want))

static int entries(const char *dir) {
	DIR *d = opendir(dir);
	if (!d) return -1;
	int n = 0;
	for (struct dirent *e; (e = readdir(d)); ) n++;
	closedir(d);
	return n;
}

static int link_by_proc(int fd, const char *name) {
	char proc[64];
	snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
	return linkat(AT_FDCWD, proc, AT_FDCWD, name, AT_SYMLINK_FOLLOW);
}

int main(void) {
	struct stat st;
	char buf[16];
	umask(022);

	// no name, and yet a file
	int fd = open("/mnt", O_TMPFILE | O_RDWR, 0666);
	CHECK(10, fd >= 0);
	CHECK(11, write(fd, "hello", 5) == 5 && lseek(fd, 0, SEEK_SET) == 0 && read(fd, buf, sizeof buf) == 5 && memcmp(buf, "hello", 5) == 0);
	CHECK(12, fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 0 && st.st_size == 5 && (st.st_mode & 07777) == 0644);
	CHECK(13, entries("/mnt") == 2); // . and .. : it is in no directory

	// given a name, by its link in /proc, and by its descriptor
	CHECK(20, link_by_proc(fd, "/mnt/named") == 0);
	CHECK(21, stat("/mnt/named", &st) == 0 && st.st_size == 5 && st.st_nlink == 1 && fstat(fd, &st) == 0 && st.st_nlink == 1);
	CHECK(22, linkat(fd, "", AT_FDCWD, "/mnt/named2", AT_EMPTY_PATH) == 0 && stat("/mnt/named2", &st) == 0 && st.st_nlink == 2);
	FAILS(23, link_by_proc(fd, "/mnt/named"), EEXIST);
	CHECK(24, close(fd) == 0);
	int r = open("/mnt/named2", O_RDONLY);
	CHECK(25, r >= 0 && read(r, buf, sizeof buf) == 5 && memcmp(buf, "hello", 5) == 0);

	// one made with O_EXCL is never given a name
	int x = open("/mnt", O_TMPFILE | O_RDWR | O_EXCL, 0600);
	CHECK(30, x >= 0);
	FAILS(31, link_by_proc(x, "/mnt/never"), ENOENT);
	CHECK(32, stat("/mnt/never", &st) < 0 && errno == ENOENT);

	// a file that has no name counts against the size limit while it is open
	char block[100];
	memset(block, 'x', sizeof block);
	int a = open("/small", O_TMPFILE | O_RDWR, 0600);
	CHECK(40, a >= 0 && write(a, block, 100) == 100);
	int b = open("/small", O_TMPFILE | O_RDWR, 0600);
	CHECK(41, b >= 0);
	FAILS(42, write(b, block, 1), ENOSPC);
	CHECK(43, close(a) == 0 && write(b, block, 100) == 100);

	// what it cannot be
	FAILS(50, open("/mnt", O_TMPFILE | O_RDONLY), EINVAL);
	FAILS(51, open("/mnt", O_TMPFILE | O_RDWR | O_CREAT, 0600), EINVAL);
	FAILS(52, open("/mnt/named", O_TMPFILE | O_RDWR, 0600), ENOTDIR);
	FAILS(53, open("/usr", O_TMPFILE | O_RDWR, 0600), EROFS); // the host's own, which nothing is made on
	return 0;
}
`

func TestMemTmpfile(t *testing.T) {
	requireTree(t)
	cfg := simulation.Config{Mounts: []simulation.MountSpec{simulation.TmpfsMount("/mnt"), simulation.TmpfsMount("/small").WithSize(100)}}
	runCGuestIn(t, cfg, memTmpfileGuest)
}

// Over the host's own directory an in-memory tree takes the file with no name too, and the host has none of it.
const memTmpfileOverlayGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

int main(void) {
	struct stat st;
	int fd = open("/usr", O_TMPFILE | O_RDWR, 0600);
	CHECK(10, fd >= 0 && write(fd, "hello", 5) == 5 && fstat(fd, &st) == 0 && st.st_nlink == 0 && st.st_size == 5);
	char proc[64];
	snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
	CHECK(11, linkat(AT_FDCWD, proc, AT_FDCWD, "/usr/simulacra-tmpfile-test", AT_SYMLINK_FOLLOW) == 0);
	CHECK(12, stat("/usr/simulacra-tmpfile-test", &st) == 0 && st.st_size == 5);
	return 0;
}
`

func TestMemTmpfileOverTheHost(t *testing.T) {
	requireTree(t)
	runCGuestIn(t, simulation.Config{InMemory: true}, memTmpfileOverlayGuest)
	if _, err := os.Stat("/usr/simulacra-tmpfile-test"); err == nil {
		t.Error("the host has the file")
	}
}

// A FIFO or a unix socket in a tmpfs is a file of it (stat, listed, removed by unlink, moved by rename) with a real one behind it, for the guest's kernel to open, bind and connect to: a FIFO opens as any does (a blocking open waits for the other end), a socket bound to a name makes a socket there that others connect to, a name that is taken is EADDRINUSE and one that is gone is ENOENT, and a bind that fails leaves no file.
const memSpecialGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define FAILS(n, call, want) CHECK(n, (call) < 0 && errno == (want))

static struct sockaddr_un addr(const char *path) {
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	strcpy(a.sun_path, path);
	return a;
}

int main(void) {
	struct stat st;
	char buf[16];
	int status;
	umask(022);

	// a FIFO: a blocking open waits for the other end, which the kernel does
	CHECK(10, mkfifo("/mnt/f", 0640) == 0);
	CHECK(11, stat("/mnt/f", &st) == 0 && S_ISFIFO(st.st_mode) && (st.st_mode & 07777) == 0640);
	pid_t pid = fork();
	CHECK(12, pid >= 0);
	if (pid == 0) {
		int w = open("/mnt/f", O_WRONLY);
		if (w < 0 || write(w, "ping", 4) != 4) _exit(60);
		_exit(0);
	}
	int r = open("/mnt/f", O_RDONLY);
	CHECK(13, r >= 0 && read(r, buf, sizeof buf) == 4 && memcmp(buf, "ping", 4) == 0);
	CHECK(14, waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	CHECK(150, close(r) == 0);
	FAILS(15, open("/mnt/f", O_WRONLY | O_NONBLOCK), ENXIO); // nobody reads it now
	FAILS(16, mkfifo("/mnt/f", 0600), EEXIST);
	CHECK(17, mknod("/mnt/g", S_IFIFO | 0600, 0) == 0);
	int g = open("/mnt/g", O_RDWR);
	CHECK(18, g >= 0 && fstat(g, &st) == 0 && S_ISFIFO(st.st_mode) && st.st_nlink == 1);
	CHECK(19, unlink("/mnt/f") == 0 && stat("/mnt/f", &st) < 0 && errno == ENOENT);

	// a stream socket, bound to a name, which others connect to
	struct sockaddr_un a = addr("/mnt/s");
	int srv = socket(AF_UNIX, SOCK_STREAM, 0);
	CHECK(20, srv >= 0 && bind(srv, (struct sockaddr *)&a, sizeof a) == 0 && listen(srv, 4) == 0);
	CHECK(21, stat("/mnt/s", &st) == 0 && S_ISSOCK(st.st_mode) && (st.st_mode & 07777) == 0755);
	FAILS(22, open("/mnt/s", O_RDONLY), ENXIO);
	int other = socket(AF_UNIX, SOCK_STREAM, 0);
	FAILS(23, bind(other, (struct sockaddr *)&a, sizeof a), EADDRINUSE);
	pid = fork();
	CHECK(24, pid >= 0);
	if (pid == 0) {
		int c = socket(AF_UNIX, SOCK_STREAM, 0);
		if (c < 0 || connect(c, (struct sockaddr *)&a, sizeof a) != 0 || write(c, "hi", 2) != 2) _exit(61);
		_exit(0);
	}
	int c = accept(srv, 0, 0);
	CHECK(25, c >= 0 && read(c, buf, sizeof buf) == 2 && memcmp(buf, "hi", 2) == 0);
	CHECK(26, waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);

	// a datagram socket, and a socket that is moved
	struct sockaddr_un b = addr("/mnt/d");
	int d = socket(AF_UNIX, SOCK_DGRAM, 0);
	CHECK(30, d >= 0 && bind(d, (struct sockaddr *)&b, sizeof b) == 0);
	int e = socket(AF_UNIX, SOCK_DGRAM, 0);
	CHECK(31, sendto(e, "x", 1, 0, (struct sockaddr *)&b, sizeof b) == 1 && recv(d, buf, sizeof buf, 0) == 1);
	CHECK(32, rename("/mnt/d", "/mnt/dd") == 0);
	struct sockaddr_un moved = addr("/mnt/dd");
	CHECK(33, sendto(e, "y", 1, 0, (struct sockaddr *)&moved, sizeof moved) == 1 && recv(d, buf, sizeof buf, 0) == 1 && buf[0] == 'y');
	FAILS(34, sendto(e, "z", 1, 0, (struct sockaddr *)&b, sizeof b), ENOENT);

	// removed, the name is gone and free; the socket that was bound to it goes on
	CHECK(40, unlink("/mnt/s") == 0);
	int late = socket(AF_UNIX, SOCK_STREAM, 0);
	FAILS(41, connect(late, (struct sockaddr *)&a, sizeof a), ENOENT);
	int again = socket(AF_UNIX, SOCK_STREAM, 0);
	CHECK(42, bind(again, (struct sockaddr *)&a, sizeof a) == 0);

	// what is no socket to connect to
	struct sockaddr_un fifo = addr("/mnt/g");
	int k = socket(AF_UNIX, SOCK_STREAM, 0);
	FAILS(50, connect(k, (struct sockaddr *)&fifo, sizeof fifo), ECONNREFUSED);
	CHECK(51, mknod("/mnt/m", S_IFSOCK | 0600, 0) == 0);
	struct sockaddr_un made = addr("/mnt/m");
	FAILS(52, connect(k, (struct sockaddr *)&made, sizeof made), ECONNREFUSED); // nothing is bound to it

	// a bind that the kernel refuses leaves no file behind it
	struct sockaddr_un zz = addr("/mnt/zz");
	FAILS(60, bind(srv, (struct sockaddr *)&zz, sizeof zz), EINVAL); // it is bound already
	CHECK(61, stat("/mnt/zz", &st) < 0 && errno == ENOENT);

	// where nothing can be made
	struct sockaddr_un host = addr("/usr/zz");
	FAILS(70, bind(other, (struct sockaddr *)&host, sizeof host), EROFS);
	return 0;
}
`

func TestMemFifosAndSockets(t *testing.T) {
	store := t.TempDir()
	t.Setenv("TMPDIR", store) // where the supervisor makes its directory for the real ones
	runCGuestIn(t, tmpfsConfig(), memSpecialGuest)
	entries, err := os.ReadDir(store)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "simulacra-") {
			t.Errorf("the supervisor left %s behind", e.Name())
		}
	}
}

// A guest that is root makes a tmpfs with mount(2): on a directory of a tmpfs or of the host's, with the flags and data a tmpfs takes, and has it as its own (a device of its own, its files, its limits); remounts it; and removes it with umount2, which is EBUSY while it is in use unless it is detached.  What it covered shows again.
const memMountGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define FAILS(n, call, want) CHECK(n, (call) < 0 && errno == (want))
#define TMPFS_MAGIC 0x01021994
#define ST_RDONLY 1
#define ST_NOSUID 2

// mk makes an empty file, and does not keep it open, which would be use
static int mk(const char *path) {
	int fd = creat(path, 0600);
	return fd < 0 ? -1 : close(fd);
}

int main(void) {
	struct stat st, parent;
	struct statfs sf;
	char block[8192];
	memset(block, 'x', sizeof block);
	umask(022);
	CHECK(1, mkdir("/mnt/m", 0755) == 0 && mkdir("/mnt/n", 0755) == 0);

	// a tmpfs on a directory, owned as it says, with the limits it says, and a device of its own
	CHECK(10, mount("tmpfs", "/mnt/m", "tmpfs", MS_NOSUID, "size=8k,nr_inodes=4,mode=0700,uid=5,gid=6") == 0);
	CHECK(11, stat("/mnt/m", &st) == 0 && stat("/mnt", &parent) == 0 && S_ISDIR(st.st_mode) && st.st_uid == 5 && st.st_gid == 6 && (st.st_mode & 07777) == 0700 && st.st_dev != parent.st_dev);
	CHECK(12, statfs("/mnt/m", &sf) == 0 && sf.f_type == TMPFS_MAGIC && sf.f_blocks == 2 && sf.f_files == 4 && (sf.f_flags & ST_NOSUID));
	int fd = open("/mnt/m/f", O_CREAT | O_RDWR, 0600);
	CHECK(13, fd >= 0 && write(fd, block, sizeof block) == sizeof block);
	FAILS(14, write(fd, block, 1), ENOSPC);

	// in use, so it is not removed; and then it is
	FAILS(15, umount2("/mnt/m", 0), EBUSY);
	CHECK(16, close(fd) == 0 && umount2("/mnt/m", 0) == 0);
	CHECK(17, stat("/mnt/m/f", &st) < 0 && errno == ENOENT && stat("/mnt/m", &st) == 0 && st.st_dev == parent.st_dev && st.st_uid == 0 && (st.st_mode & 07777) == 0755);
	FAILS(18, umount2("/mnt/m", 0), EINVAL); // it is not a mount point now

	// the owner is the mounter's unless it is said, and a working directory is use
	CHECK(20, mount("tmpfs", "/mnt/m", "tmpfs", 0, NULL) == 0 && stat("/mnt/m", &st) == 0 && st.st_uid == 0 && (st.st_mode & 07777) == 01777);
	CHECK(21, chdir("/mnt/m") == 0);
	FAILS(22, umount2("/mnt/m", 0), EBUSY);
	CHECK(23, chdir("/") == 0 && umount2("/mnt/m", 0) == 0);

	// a tmpfs on a tmpfs on a tmpfs: what is covered is not lost, and the outer one is in use while the inner is
	CHECK(30, mount("tmpfs", "/mnt/m", "tmpfs", 0, NULL) == 0);
	CHECK(31, mk("/mnt/m/a") == 0 && mkdir("/mnt/m/d", 0755) == 0);
	CHECK(32, mount("tmpfs", "/mnt/m/d", "tmpfs", 0, NULL) == 0 && mk("/mnt/m/d/b") == 0);
	FAILS(33, umount2("/mnt/m", 0), EBUSY);
	CHECK(34, umount2("/mnt/m/d", 0) == 0 && stat("/mnt/m/d/b", &st) < 0 && umount2("/mnt/m", 0) == 0);
	CHECK(35, mount("tmpfs", "/mnt/n", "tmpfs", 0, "size=4k") == 0 && mk("/mnt/n/under") == 0);
	CHECK(36, mount("tmpfs", "/mnt/n", "tmpfs", 0, "size=8k") == 0 && stat("/mnt/n/under", &st) < 0 && statfs("/mnt/n", &sf) == 0 && sf.f_blocks == 2);
	CHECK(37, umount2("/mnt/n", 0) == 0 && stat("/mnt/n/under", &st) == 0 && statfs("/mnt/n", &sf) == 0 && sf.f_blocks == 1);
	CHECK(38, umount2("/mnt/n", 0) == 0 && stat("/mnt/n/under", &st) < 0);

	// a remount: read-only, and the limits
	CHECK(40, mount("tmpfs", "/mnt/m", "tmpfs", 0, "size=8k") == 0);
	int g = open("/mnt/m/g", O_CREAT | O_RDWR, 0600);
	CHECK(41, g >= 0 && write(g, block, 4096) == 4096 && close(g) == 0);
	CHECK(42, mount(NULL, "/mnt/m", NULL, MS_REMOUNT | MS_RDONLY, NULL) == 0 && statfs("/mnt/m", &sf) == 0 && (sf.f_flags & ST_RDONLY) && sf.f_blocks == 2);
	FAILS(43, open("/mnt/m/h", O_CREAT | O_RDWR, 0600), EROFS);
	CHECK(44, mount(NULL, "/mnt/m", NULL, MS_REMOUNT, "size=16k,nr_inodes=9") == 0 && statfs("/mnt/m", &sf) == 0 && !(sf.f_flags & ST_RDONLY) && sf.f_blocks == 4 && sf.f_files == 9);
	int g2 = open("/mnt/m/g", O_RDWR);
	CHECK(44, g2 >= 0 && pwrite(g2, block, 4096, 4096) == 4096 && close(g2) == 0); // two pages now
	FAILS(45, mount(NULL, "/mnt/m", NULL, MS_REMOUNT, "size=4k"), EINVAL); // a page is less than it holds
	CHECK(45, mount(NULL, "/mnt/m", NULL, MS_REMOUNT, "size=8k") == 0 && statfs("/mnt/m", &sf) == 0 && sf.f_blocks == 2 && sf.f_bfree == 0);
	FAILS(46, mount(NULL, "/mnt/m", NULL, MS_REMOUNT, "size=nonsense"), EINVAL);
	CHECK(47, mount(NULL, "/mnt/m", NULL, MS_REMOUNT, "size=0") == 0 && statfs("/mnt/m", &sf) == 0 && sf.f_blocks > 4);
	FAILS(48, mount(NULL, "/mnt", NULL, MS_REMOUNT | MS_RDONLY, NULL), EPERM); // the supervisor's own
	FAILS(49, mount(NULL, "/mnt/m/g", NULL, MS_REMOUNT, NULL), EINVAL); // no mount point

	// detached, a mount is gone from the table and what holds it goes on
	int k = open("/mnt/m/k", O_CREAT | O_RDWR, 0600);
	CHECK(50, k >= 0 && umount2("/mnt/m", MNT_DETACH) == 0 && write(k, "ok", 2) == 2 && stat("/mnt/m/k", &st) < 0 && fstat(k, &st) == 0 && st.st_size == 2);
	close(k);

	// over a directory of the host's, which shows again
	struct stat before;
	CHECK(60, stat("/usr/share", &before) == 0);
	CHECK(61, mount("tmpfs", "/usr/share", "tmpfs", 0, "mode=0755") == 0 && stat("/usr/share", &st) == 0 && st.st_dev != before.st_dev && open("/usr/share/zoneinfo", O_RDONLY) < 0);
	CHECK(62, umount2("/usr/share", 0) == 0 && stat("/usr/share", &st) == 0 && st.st_dev == before.st_dev && st.st_ino == before.st_ino);

	// what is refused, and how
	FAILS(70, mount("tmpfs", "/nowhere", "tmpfs", 0, NULL), ENOENT);
	FAILS(71, mount("tmpfs", "/mnt/m/../m/g", "tmpfs", 0, NULL), ENOENT);
	CHECK(72, mount("tmpfs", "/mnt/m", "tmpfs", 0, NULL) == 0 && mk("/mnt/m/file") == 0);
	FAILS(73, mount("tmpfs", "/mnt/m/file", "tmpfs", 0, NULL), ENOTDIR);
	FAILS(74, mount("tmpfs", "/mnt/m", "ext4", 0, NULL), EPERM);
	FAILS(75, mount("tmpfs", "/mnt/m", "tmpfs", 0, "bogus=1"), EINVAL);
	FAILS(76, mount("/usr", "/mnt/m", NULL, MS_BIND, NULL), EPERM);
	FAILS(77, mount(NULL, "/mnt/m", NULL, MS_PRIVATE, NULL), EPERM);
	FAILS(78, umount2("/mnt", 0), EPERM); // the supervisor's own
	FAILS(79, umount2("/usr", 0), EINVAL);
	FAILS(80, umount2("/mnt/m", 0x10), EINVAL);
	FAILS(81, umount2("/nowhere", 0), ENOENT);
	CHECK(82, mount("tmpfs", "/mnt/m", "ramfs", 0, NULL) == 0); // a ramfs is a tmpfs here

	// an address that is not the guest's is EFAULT, whichever of the five it is: the source is read though a tmpfs has no use for it, and a remount has its type read as a new mount does
	FAILS(90, mount((char *)1, "/mnt/m", "tmpfs", 0, NULL), EFAULT);
	FAILS(91, mount("tmpfs", (char *)1, "tmpfs", 0, NULL), EFAULT);
	FAILS(92, mount("tmpfs", "/mnt/m", (char *)1, 0, NULL), EFAULT);
	FAILS(93, mount("tmpfs", "/mnt/m", "tmpfs", 0, (char *)1), EFAULT);
	FAILS(94, mount(NULL, "/mnt/m", (char *)1, MS_REMOUNT, NULL), EFAULT);
	FAILS(95, umount2((char *)1, 0), EFAULT);
	FAILS(96, mount("tmpfs", "/mnt/m", NULL, 0, NULL), EINVAL); // a new mount has to have a type
	return 0;
}
`

func TestMemGuestMount(t *testing.T) {
	runCGuestIn(t, tmpfsConfig(), memMountGuest)
}

// Not root, a guest may not change the mount table: but it is asked what the kernel asks of any guest first, which is that its addresses be its own, and that what it names be there.
const memMountUnprivilegedGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define FAILS(n, call, want) CHECK(n, (call) < 0 && errno == (want))

int main(void) {
	CHECK(10, mount("tmpfs", "/mnt", "tmpfs", 0, NULL) < 0 && errno == EPERM);
	CHECK(11, umount2("/mnt", 0) < 0 && errno == EPERM);
	FAILS(12, mount("tmpfs", "/nowhere", "tmpfs", 0, NULL), ENOENT);
	FAILS(13, umount2("/nowhere", 0), ENOENT);
	FAILS(14, mount((char *)1, "/mnt", "tmpfs", 0, NULL), EFAULT);
	FAILS(15, mount("tmpfs", (char *)1, "tmpfs", 0, NULL), EFAULT);
	FAILS(16, mount("tmpfs", "/mnt", (char *)1, 0, NULL), EFAULT);
	FAILS(17, mount("tmpfs", "/mnt", "tmpfs", 0, (char *)1), EFAULT);
	FAILS(18, umount2((char *)1, 0), EFAULT);
	FAILS(19, umount2("/mnt", 0x10), EINVAL); // the flags are checked before anything else
	return 0;
}
`

func TestMemGuestMountNeedsRoot(t *testing.T) {
	cfg := tmpfsConfig()
	cfg.VirtualUID, cfg.VirtualGID = 1000, 1000
	runCGuestIn(t, cfg, memMountUnprivilegedGuest)
}

// A slash after the name of what is made is a directory's, and nothing else's: mkdir takes it, anything else that would make a name with one is ENOENT, opening a file with O_CREAT is EISDIR, and moving a file to one is ENOTDIR.
const memSlashGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define FAILS(n, call, want) CHECK(n, (call) < 0 && errno == (want))

int main(void) {
	struct stat st;
	CHECK(10, mkdir("/mnt/d/", 0755) == 0 && stat("/mnt/d", &st) == 0 && S_ISDIR(st.st_mode));
	CHECK(11, mkdir("/mnt/e//", 0755) == 0 && mkdir("/mnt/d/q/", 0755) == 0 && stat("/mnt/d/q", &st) == 0);
	FAILS(12, mkdir("/mnt/d/", 0755), EEXIST);
	FAILS(13, mknod("/mnt/f/", S_IFIFO | 0600, 0), ENOENT);
	FAILS(14, symlink("x", "/mnt/l/"), ENOENT);
	FAILS(15, open("/mnt/g/", O_CREAT | O_RDWR, 0600), EISDIR);
	CHECK(16, creat("/mnt/h", 0600) >= 0);
	FAILS(17, link("/mnt/h", "/mnt/h2/"), ENOENT);
	FAILS(18, rename("/mnt/h", "/mnt/h3/"), ENOTDIR);
	FAILS(19, unlink("/mnt/h/"), ENOTDIR);
	FAILS(20, mkdir("/mnt/h/", 0755), EEXIST);
	CHECK(21, rename("/mnt/d", "/mnt/d2/") == 0 && rename("/mnt/d2/", "/mnt/d3") == 0 && stat("/mnt/d3/q", &st) == 0);
	CHECK(22, rmdir("/mnt/d3/q/") == 0 && rmdir("/mnt/d3/") == 0 && rmdir("/mnt/e/") == 0);
	return 0;
}
`

func TestMemTrailingSlash(t *testing.T) { runCGuestIn(t, tmpfsConfig(), memSlashGuest) }

// A program that is in a tmpfs runs: an ELF file the guest made by copying itself there, and a script it wrote, each as the kernel would run a file of its own, with the name the guest gave it for argv[0], /proc/self/exe and a script's $0; a changed file is run as it is now; and what the file's mode says is what decides whether it runs.
const memExecGuest = `
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

// fds counts the descriptors the process has open (the one that counts them among them, as many times as it is asked)
static int fds(void) {
	DIR *d = opendir("/proc/self/fd");
	int n = 0;
	if (!d) return -1;
	while (readdir(d)) n++;
	closedir(d);
	return n;
}

// run runs the program at path with the arguments, and returns its status, or 100 plus the errno of a failed exec
static int run(const char *path, const char *arg) {
	pid_t pid = fork();
	if (pid == 0) {
		execl(path, path, arg, (char *)NULL);
		_exit(100 + errno);
	}
	int status;
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return -1;
	return WEXITSTATUS(status);
}

static int write_file(const char *path, const char *text, int mode) {
	int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode);
	if (fd < 0) return -1;
	int ok = write(fd, text, strlen(text)) == (ssize_t)strlen(text);
	return close(fd) == 0 && ok ? 0 : -1;
}

int main(int argc, char **argv) {
	if (argc > 1 && strcmp(argv[1], "wait") == 0) {
		// a program that is run, and then written over while it runs: it goes on as it was, since what it runs from cannot be written
		char c = 'r';
		if (write(1, &c, 1) != 1 || read(0, &c, 1) != 1) return 63; // it is running, and waits to be told that it has been written over
		char exe[256];
		ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
		if (n < 0) return 61;
		exe[n] = 0;
		return strcmp(exe, "/mnt/copy") == 0 ? 7 : 62;
	}
	if (argc > 1 && strcmp(argv[1], "child") == 0) {
		char exe[256];
		ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
		if (n < 0) return 61;
		exe[n] = 0;
		return strcmp(exe, "/mnt/copy") == 0 && strcmp(argv[0], "/mnt/copy") == 0 ? 7 : 62;
	}

	// an ELF program that the guest made by copying itself into the tree
	int in = open("/proc/self/exe", O_RDONLY);
	int out = open("/mnt/copy", O_CREAT | O_WRONLY | O_TRUNC, 0755);
	CHECK(10, in >= 0 && out >= 0);
	char buf[65536];
	ssize_t n;
	while ((n = read(in, buf, sizeof buf)) > 0) CHECK(11, write(out, buf, n) == n);
	CHECK(12, close(out) == 0 && close(in) == 0);
	CHECK(13, run("/mnt/copy", "child") == 7);

	// it has to be one that may be run, by the mode the tree says
	CHECK(14, chmod("/mnt/copy", 0644) == 0);
	CHECK(15, run("/mnt/copy", "child") == 100 + EACCES);
	CHECK(16, chmod("/mnt/copy", 0755) == 0 && run("/mnt/copy", "child") == 7);

	// a script, run by its interpreter, which is given the script's name as the guest wrote it
	CHECK(20, write_file("/mnt/script", "#!/bin/sh\n[ \"$0\" = /mnt/script ] || exit 3\nexit 4\n", 0755) == 0);
	CHECK(21, run("/mnt/script", "x") == 4);
	// the file changed is run as it is now
	CHECK(22, write_file("/mnt/script", "#!/bin/sh\nexit 5\n", 0755) == 0 && run("/mnt/script", "x") == 5);
	// a script whose interpreter is a program of the tree
	CHECK(23, write_file("/mnt/outer", "#!/mnt/script\n", 0755) == 0 && run("/mnt/outer", "x") == 5);
	// a program that is not there, and one that is a directory
	CHECK(24, run("/mnt/nowhere", "x") == 100 + ENOENT);
	CHECK(25, mkdir("/mnt/dir", 0755) == 0 && run("/mnt/dir", "x") == 100 + EACCES);
	// and one that is not a program
	CHECK(26, write_file("/mnt/text", "just text\n", 0755) == 0 && run("/mnt/text", "x") == 100 + ENOEXEC);

	// an exec that fails has left nothing of itself in the descriptors
	pid_t pid = fork();
	if (pid == 0) {
		int before = fds();
		execl("/mnt/text", "/mnt/text", (char *)NULL);
		int failed = errno;
		_exit(failed == ENOEXEC && before > 0 && fds() == before ? 0 : 70);
	}
	int status;
	CHECK(27, waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);

	// several at once run the one program
	pid_t kids[8];
	for (int i = 0; i < 8; i++) {
		if ((kids[i] = fork()) == 0) _exit(run("/mnt/copy", "child") == 7 ? 0 : 1);
	}
	int bad = 0;
	for (int i = 0; i < 8; i++) bad += waitpid(kids[i], &status, 0) != kids[i] || !WIFEXITED(status) || WEXITSTATUS(status) != 0;
	CHECK(30, bad == 0);

	// a program that runs is not written over, as Linux has it; one that is replaced by name goes on as it was, since what is run is another file
	int gate[2], ready[2];
	char c;
	CHECK(31, pipe(gate) == 0 && pipe(ready) == 0);
	pid = fork();
	if (pid == 0) {
		dup2(gate[0], 0);
		dup2(ready[1], 1);
		close(gate[0]);
		close(gate[1]);
		close(ready[0]);
		close(ready[1]);
		execl("/mnt/copy", "/mnt/copy", "wait", (char *)NULL);
		_exit(100 + errno);
	}
	close(gate[0]);
	close(ready[1]);
	CHECK(37, read(ready[0], &c, 1) == 1); // it has been run
	char junk[65536];
	memset(junk, 'X', sizeof junk);
	errno = 0;
	CHECK(38, open("/mnt/copy", O_WRONLY | O_TRUNC) == -1 && errno == ETXTBSY);
	CHECK(39, unlink("/mnt/copy") == 0);
	int w = open("/mnt/copy", O_WRONLY | O_CREAT | O_TRUNC, 0755);
	CHECK(32, w >= 0);
	for (int i = 0; i < 20; i++) CHECK(33, write(w, junk, sizeof junk) == sizeof junk);
	CHECK(34, close(w) == 0 && write(gate[1], "g", 1) == 1);
	CHECK(35, waitpid(pid, &status, 0) == pid);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 7) fprintf(stderr, "the program that was written over ended with status %#x\n", status);
	CHECK(36, WIFEXITED(status) && WEXITSTATUS(status) == 7);
	return 0;
}
`

// The supervisor's directory is made unusable (its parent is not there), so that the guest's programs run only if they are run from memory: a copy on disk could not be made.
func TestMemProgramsRun(t *testing.T) {
	requireProgramsRunFromTmpfs(t)
	store := t.TempDir()
	t.Setenv("TMPDIR", store+"/nowhere")
	runCGuestIn(t, tmpfsConfig(), memExecGuest)
	entries, err := os.ReadDir(store)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("the supervisor made %d things on the disk", len(entries))
	}
}

// The address of a socket that is bound to a name in a tmpfs is the name the guest bound it by, wherever the guest is told it: getsockname, getpeername, accept, recvfrom and recvmsg; and never the path of the real socket the supervisor made for it, which is the host's.
const memSockNameGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

static struct sockaddr_un addr(const char *path) {
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	strcpy(a.sun_path, path);
	return a;
}

// named is whether what the kernel said is the name, as it would have said it: the length of the family and the name and a NUL
static int named(const struct sockaddr_un *a, socklen_t len, const char *name) {
	return a->sun_family == AF_UNIX && strcmp(a->sun_path, name) == 0 && len == offsetof(struct sockaddr_un, sun_path) + strlen(name) + 1;
}

int main(void) {
	struct sockaddr_un a = addr("/mnt/srv"), got;
	socklen_t len;
	int status;

	int srv = socket(AF_UNIX, SOCK_STREAM, 0);
	CHECK(10, srv >= 0 && bind(srv, (struct sockaddr *)&a, sizeof a) == 0 && listen(srv, 4) == 0);
	len = sizeof got;
	CHECK(11, getsockname(srv, (struct sockaddr *)&got, &len) == 0 && named(&got, len, "/mnt/srv"));

	// a buffer that is too small is filled as far as it goes, and the length is that of the whole
	char small[8];
	memset(small, 'Z', sizeof small);
	len = 5;
	CHECK(30, getsockname(srv, (struct sockaddr *)small, &len) == 0 && len == offsetof(struct sockaddr_un, sun_path) + strlen("/mnt/srv") + 1);
	CHECK(31, memcmp(small + 2, "/mn", 3) == 0 && small[5] == 'Z');

	// a name that is relative is told as it was given
	CHECK(12, chdir("/mnt") == 0);
	struct sockaddr_un rel = addr("rel.sock");
	int r = socket(AF_UNIX, SOCK_STREAM, 0);
	CHECK(13, r >= 0 && bind(r, (struct sockaddr *)&rel, sizeof rel) == 0);
	len = sizeof got;
	CHECK(14, getsockname(r, (struct sockaddr *)&got, &len) == 0 && named(&got, len, "rel.sock"));
	CHECK(15, chdir("/") == 0);

	// the other end is told it too, and a client that has no name is told none
	int c = socket(AF_UNIX, SOCK_STREAM, 0);
	CHECK(20, c >= 0 && connect(c, (struct sockaddr *)&a, sizeof a) == 0);
	len = sizeof got;
	CHECK(21, getpeername(c, (struct sockaddr *)&got, &len) == 0 && named(&got, len, "/mnt/srv"));
	len = sizeof got;
	CHECK(22, getsockname(c, (struct sockaddr *)&got, &len) == 0 && len == sizeof(sa_family_t));
	len = sizeof got;
	int s = accept(srv, (struct sockaddr *)&got, &len);
	CHECK(23, s >= 0 && len == sizeof(sa_family_t));
	len = sizeof got;
	CHECK(24, getsockname(s, (struct sockaddr *)&got, &len) == 0 && named(&got, len, "/mnt/srv"));

	// with another socket bound, the beginning of a path that is cut short is not which of them it is, and is not left as the host's
	memset(small, 'Z', sizeof small);
	len = 5;
	CHECK(33, getsockname(srv, (struct sockaddr *)small, &len) == 0 && memchr(small + 2, 'Z', 3) == NULL && memcmp(small + 2, "/tm", 3) != 0 && small[5] == 'Z');
	memset(small, 'Z', sizeof small);
	len = 0;
	CHECK(32, getsockname(srv, (struct sockaddr *)small, &len) == 0 && small[2] == 'Z' && small[5] == 'Z'); // room for nothing: nothing is written (and the length is the kernel's, since there is no address to tell it by)

	// datagrams say who sent them, by recvfrom and by recvmsg
	struct sockaddr_un da = addr("/mnt/dgram"), sa = addr("/mnt/sender");
	int d = socket(AF_UNIX, SOCK_DGRAM, 0), e = socket(AF_UNIX, SOCK_DGRAM, 0);
	CHECK(40, bind(d, (struct sockaddr *)&da, sizeof da) == 0 && bind(e, (struct sockaddr *)&sa, sizeof sa) == 0);
	char buf[16];
	CHECK(41, sendto(e, "1", 1, 0, (struct sockaddr *)&da, sizeof da) == 1);
	len = sizeof got;
	CHECK(42, recvfrom(d, buf, sizeof buf, 0, (struct sockaddr *)&got, &len) == 1 && named(&got, len, "/mnt/sender"));
	CHECK(43, sendto(e, "2", 1, 0, (struct sockaddr *)&da, sizeof da) == 1);
	struct iovec iov = {buf, sizeof buf};
	struct msghdr m = {.msg_name = &got, .msg_namelen = sizeof got, .msg_iov = &iov, .msg_iovlen = 1};
	CHECK(44, recvmsg(d, &m, 0) == 1 && named(&got, m.msg_namelen, "/mnt/sender"));
	// a sender that has no name is told as none
	int u = socket(AF_UNIX, SOCK_DGRAM, 0);
	CHECK(45, sendto(u, "3", 1, 0, (struct sockaddr *)&da, sizeof da) == 1);
	len = sizeof got;
	CHECK(46, recvfrom(d, buf, sizeof buf, 0, (struct sockaddr *)&got, &len) == 1 && len == 0);
	// and a call that wants no address is not troubled
	CHECK(47, sendto(e, "4", 1, 0, (struct sockaddr *)&da, sizeof da) == 1 && recvfrom(d, buf, sizeof buf, 0, NULL, NULL) == 1);
	return 0;
}
`

func TestMemSocketNames(t *testing.T) { runCGuestIn(t, tmpfsConfig(), memSockNameGuest) }

// A watch of what is in a tmpfs is refused, since nothing that happens to it is something the kernel could tell the watcher of; a watch of the host's files is the kernel's.
const memInotifyGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

int main(void) {
	int fd = inotify_init1(IN_NONBLOCK);
	CHECK(10, fd >= 0);
	CHECK(11, creat("/mnt/f", 0600) >= 0);
	CHECK(12, inotify_add_watch(fd, "/mnt", IN_CREATE) < 0 && errno == ENOSPC); // a directory of the tree
	CHECK(13, inotify_add_watch(fd, "/mnt/f", IN_MODIFY) < 0 && errno == ENOSPC); // a file of it
	CHECK(14, inotify_add_watch(fd, "/mnt/missing", IN_MODIFY) < 0 && errno == ENOENT);
	CHECK(15, inotify_add_watch(fd, "/usr", IN_CREATE) >= 0); // the host's
	return 0;
}
`

func TestMemInotifyIsRefused(t *testing.T) {
	requireTree(t) // a tmpfs of the host's takes the watch, which tmpfsInotifyGuest says
	runCGuestIn(t, tmpfsConfig(), memInotifyGuest)
}

// Tasks that open files of a tmpfs at the same time are each given the file they asked for: a description is sent over a socket that its own hand-over listens on, so that the tasks do not take one another's connections (they once did, and an open was EIO, or a file that was written was empty).
const memConcurrentGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
	const int tasks = 8, rounds = 150;
	for (int k = 0; k < tasks; k++) {
		if (fork() == 0) {
			for (int i = 0; i < rounds; i++) {
				char name[64], data[300];
				snprintf(name, sizeof name, "/mnt/f-%d-%d", k, i);
				size_t n = 1 + (i * 7919 + k * 31) % sizeof data;
				memset(data, 'a' + (i + k) % 26, n);
				int fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0644);
				if (fd < 0) { fprintf(stderr, "open %s: %s\n", name, strerror(errno)); _exit(10); }
				if (write(fd, data, n) != (ssize_t)n) _exit(11);
				close(fd);
				fd = open(name, O_RDONLY);
				if (fd < 0) { fprintf(stderr, "reopen %s: %s\n", name, strerror(errno)); _exit(12); }
				struct stat s;
				char back[300];
				if (fstat(fd, &s) < 0 || (size_t)s.st_size != n || pread(fd, back, n, 0) != (ssize_t)n || memcmp(back, data, n)) {
					fprintf(stderr, "%s is not what was written\n", name);
					_exit(13);
				}
				close(fd);
			}
			_exit(0);
		}
	}
	int bad = 0, status;
	while (wait(&status) > 0)
		if (!WIFEXITED(status) || WEXITSTATUS(status)) bad++;
	return bad ? 1 : 0;
}
`

func TestMemConcurrentOpens(t *testing.T) { runCGuestIn(t, tmpfsConfig(), memConcurrentGuest) }
