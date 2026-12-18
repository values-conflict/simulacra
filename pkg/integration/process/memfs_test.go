//go:build linux && !posix_trap

package process_test

import (
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// tmpfsConfig is a simulation with an in-memory tmpfs at /mnt, over the host's tree.
func tmpfsConfig() simulation.Config {
	return simulation.Config{Mounts: []simulation.MountSpec{simulation.TmpfsMount("/mnt")}}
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
	FAILS(41, rename("/mnt/d/f", "/mnt/d"), EISDIR);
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
	FAILS(91, open("/mnt/fifo", O_RDONLY), ENXIO);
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
