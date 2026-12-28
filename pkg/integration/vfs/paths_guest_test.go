//go:build linux && !posix_trap

package vfs_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs/inode"
)

// pathsNamesGuest asks a root that cannot be changed for names that the kernel would answer for before it looked at the mount: one that is there is EEXIST for a name that is made, and one that is not is ENOENT for a name that is removed, and a name that would be new is the refusal of the mount.
const pathsNamesGuest = cHelpers + `
#include <sys/sysmacros.h>

int main(void) {
	WANT(mkdir("/etc", 0755), EEXIST);
	WANT(symlink("target", "/etc"), EEXIST);
	WANT(mknod("/etc", S_IFREG | 0644, 0), EEXIST);
	WANT(mknod("/etc", S_IFIFO | 0644, 0), EEXIST);
	WANT(link("/etc/passwd", "/etc"), EEXIST);
	WANT(mkdir("/a-name-that-is-new", 0755), EROFS);
	WANT(symlink("target", "/a-name-that-is-new"), EROFS);
	WANT(unlink("/etc/a-name-that-is-not-there"), ENOENT);
	WANT(rmdir("/a-name-that-is-not-there"), ENOENT);
	WANT(rename("/a-name-that-is-not-there", "/another"), ENOENT);
	WANT(truncate("/a-name-that-is-not-there", 0), ENOENT);
	WANT(chmod("/a-name-that-is-not-there", 0600), ENOENT);
	WANT(syscall(SYS_removexattr, "/a-name-that-is-not-there", "user.x"), ENOENT);
	return 0;
}
`

func TestPathsNamesOfAReadOnlyRoot(t *testing.T) {
	runCGuest(t, simulation.Config{ReadOnly: true}, pathsNamesGuest)
}

// pathsLinkGuest gives a name, in a mount that cannot be changed, to a file that it holds: the refusal is that of the mount, and a name that is not there is not there.
const pathsLinkGuest = cHelpers + `
int main(void) {
	char link[64];
	int fd = open("/made", O_CREAT | O_RDWR, 0644);
	if (fd < 0) { fprintf(stderr, "open: %s\n", strerror(errno)); return 1; }
	snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
	WANT(linkat(AT_FDCWD, link, AT_FDCWD, "/usr/a-name-that-is-new", AT_SYMLINK_FOLLOW), EROFS);
	WANT(linkat(AT_FDCWD, link, AT_FDCWD, "/made-too", AT_SYMLINK_FOLLOW), 0);
	WANT(unlink("/usr/a-name-that-is-not-there"), ENOENT); /* the mount is read-only, and the name is looked for first */
	return 0;
}
`

func TestPathsLinkOfAHeldFileIntoAReadOnlyMount(t *testing.T) {
	runCGuest(t, simulation.Config{InMemory: true, Mounts: []simulation.MountSpec{simulation.BindMount("/usr", "/usr").RO()}}, pathsLinkGuest)
}

// pathsGroupsGuest asks for the supplementary groups with less room than they take.
const pathsGroupsGuest = cHelpers + `
int main(void) {
	gid_t list[8];
	WANT(getgroups(1, list), EINVAL);
	if (getgroups(0, NULL) != 2 || getgroups(2, list) != 2 || list[0] != 4 || list[1] != 20 || getgroups(8, list) != 2) {
		fprintf(stderr, "the groups are not 4 and 20\n");
		return 1;
	}
	return 0;
}
`

func TestPathsGroupsWithLessRoomThanTheyTake(t *testing.T) {
	runCGuest(t, simulation.Config{InMemory: true, SupplementaryGroups: []uint32{4, 20}}, pathsGroupsGuest)
}

// pathsDevGuest asks for the attributes of a node that it made in /dev, which has no host file behind it: it has none.
const pathsDevGuest = cHelpers + `
#include <sys/sysmacros.h>
#include <sys/xattr.h>

int main(void) {
	char buf[64];
	if (mknod("/dev/paths-node", S_IFCHR | 0600, makedev(250, 7)) != 0) { fprintf(stderr, "mknod: %s\n", strerror(errno)); return 1; }
	WANT(getxattr("/dev/paths-node", "user.x", buf, sizeof buf), ENODATA);
	WANT(listxattr("/dev/paths-node", buf, sizeof buf), 0);
	WANT(llistxattr("/dev/paths-node", NULL, 0), 0);
	return 0;
}
`

func TestPathsAttributesOfANodeMadeInDev(t *testing.T) {
	lower, upper := reachable(t, t.TempDir()), reachable(t, t.TempDir())
	compileC(t, t.TempDir(), filepath.Join(lower, "guest"), pathsDevGuest, "-static", "-no-pie")
	runGuestProgram(t, writesRoot(lower, upper), "/guest")
}

// pathsChrootGuest is run in a jail of its own making, and finds that a name it opens, binds, or runs by is from the root of the jail: a file by openat2, a socket by its address, a script by the interpreter that it names.
const pathsChrootGuest = cHelpers + `
#include <stdint.h>
#include <sys/un.h>
#include <sys/wait.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

struct how { uint64_t flags, mode, resolve; };

static int copy(const char *from, const char *to, int mode) {
	char buf[65536];
	int in = open(from, O_RDONLY), out = open(to, O_CREAT | O_WRONLY | O_TRUNC, mode);
	if (in < 0 || out < 0) return 0;
	for (ssize_t n; (n = read(in, buf, sizeof buf)) > 0; )
		if (write(out, buf, n) != n) return 0;
	return close(in) == 0 && close(out) == 0;
}

static int reads(int fd, const char *want) {
	char buf[8] = {0};
	ssize_t n = read(fd, buf, sizeof buf - 1);
	return n >= 0 && !strcmp(buf, want);
}

int main(int argc, char **argv) {
	int fd;
	if (argc > 1) { /* the script's interpreter, run from the jail */
		fd = open("/file", O_RDONLY);
		return fd >= 0 && reads(fd, "in") ? 0 : 41;
	}
	CHECK(1, mkdir("/jail", 0755) == 0 && mkdir("/jail/bin", 0755) == 0);
	fd = open("/jail/file", O_CREAT | O_WRONLY, 0644);
	CHECK(2, fd >= 0 && write(fd, "in", 2) == 2 && close(fd) == 0);
	CHECK(3, copy("/guest", "/jail/bin/self", 0755));
	fd = open("/jail/bin/script", O_CREAT | O_WRONLY, 0755);
	CHECK(4, fd >= 0 && write(fd, "#!/bin/self\n", 12) == 12 && close(fd) == 0);
	CHECK(5, chroot("/jail") == 0 && chdir("/") == 0);

	/* openat2 reads an absolute name from the root of the jail, with the scope of its resolution or without */
	struct how how = {O_RDONLY, 0, 0};
	fd = syscall(SYS_openat2, AT_FDCWD, "/file", &how, sizeof how);
	CHECK(10, fd >= 0 && reads(fd, "in") && close(fd) == 0);
	how.resolve = 0x10; /* RESOLVE_IN_ROOT */
	fd = syscall(SYS_openat2, AT_FDCWD, "/file", &how, sizeof how);
	CHECK(11, fd >= 0 && reads(fd, "in") && close(fd) == 0);
	how.resolve = 0;
	errno = 0;
	CHECK(12, syscall(SYS_openat2, AT_FDCWD, "/jail/file", &how, sizeof how) == -1 && errno == ENOENT);

	/* a socket is bound and connected to by a name from the root of the jail */
	{
		struct sockaddr_un a = {.sun_family = AF_UNIX};
		struct stat st;
		strcpy(a.sun_path, "/sock");
		int server = socket(AF_UNIX, SOCK_STREAM, 0), client = socket(AF_UNIX, SOCK_STREAM, 0);
		CHECK(20, bind(server, (struct sockaddr *)&a, sizeof a) == 0 && listen(server, 1) == 0);
		CHECK(21, stat("/sock", &st) == 0 && S_ISSOCK(st.st_mode));
		CHECK(22, connect(client, (struct sockaddr *)&a, sizeof a) == 0);
		strcpy(a.sun_path, "/jail/sock");
		errno = 0;
		CHECK(23, connect(socket(AF_UNIX, SOCK_STREAM, 0), (struct sockaddr *)&a, sizeof a) == -1 && errno == ENOENT);
		close(client);
		close(server);
	}

	/* a script is run by the interpreter that it names, which is from the root of the jail */
	pid_t child = fork();
	if (child == 0) {
		execl("/bin/script", "script", "x", (char *)0);
		_exit(127);
	}
	int status = 0;
	CHECK(30, waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	return 0;
}
`

func TestPathsNamesInAJail(t *testing.T) {
	lower, upper := reachable(t, t.TempDir()), reachable(t, t.TempDir())
	compileC(t, t.TempDir(), filepath.Join(lower, "guest"), pathsChrootGuest, "-static", "-no-pie")
	runGuestProgram(t, writesRoot(lower, upper), "/guest")
}

// pathsNamelessGuest changes, by descriptor, files of a directory layer that have no name: one that it made and removed, a directory, and files of the host's below that it removed after it opened them.  A change that is the guest's own kernel's to make is refused the supervisor's descriptors (EACCES, which the guest accepts) until they can be handed over (PHASES.md, Phase 2 gaps).
const pathsNamelessGuest = cHelpers + `

int main(void) {
	struct timespec ts[2] = {{1000000000, 5}, {1500000000, 7}};
	int fd = open("/made", O_CREAT | O_RDWR, 0644);
	if (fd < 0 || unlink("/made") != 0) { fprintf(stderr, "made: %s\n", strerror(errno)); return 1; }
	WANT(syscall(SYS_utimensat, fd, NULL, (void *)1, 0), EFAULT);
	WANT(syscall(SYS_utimensat, fd, NULL, ts, 0), 0);
	PINNED(syscall(SYS_utimensat, fd, "", ts, AT_EMPTY_PATH)); /* a name is read, and it is the file's own */
	WANT(fchmod(fd, 0600), 0);

	/* a directory with no name is no regular file of a layer, which is all that there is a way to change */
	if (mkdir("/dd", 0755) != 0) { fprintf(stderr, "mkdir: %s\n", strerror(errno)); return 1; }
	int dir = open("/dd", O_RDONLY | O_DIRECTORY);
	if (dir < 0 || rmdir("/dd") != 0) { fprintf(stderr, "dir: %s\n", strerror(errno)); return 1; }
	WANT(fchmod(dir, 0700), EROFS);

	/* a file of the host's below, held open and then removed, has no name to be given another, which the kernel would have for it; one that is held and still has its name is linked */
	char link[64];
	int held = open("/etc/motd", O_RDONLY), named = open("/etc/hostname", O_RDONLY);
	if (held < 0 || named < 0 || unlink("/etc/motd") != 0) { fprintf(stderr, "held: %s\n", strerror(errno)); return 1; }
	snprintf(link, sizeof link, "/proc/self/fd/%d", held);
	WANT(linkat(AT_FDCWD, link, AT_FDCWD, "/etc/motd-again", AT_SYMLINK_FOLLOW), ENOENT);
	snprintf(link, sizeof link, "/proc/self/fd/%d", named);
	WANT(linkat(AT_FDCWD, link, AT_FDCWD, "/etc/hostname-again", AT_SYMLINK_FOLLOW), 0);
	return 0;
}
`

func TestPathsChangesByDescriptorOfFilesWithNoName(t *testing.T) {
	lower, upper := writesLower(t), reachable(t, t.TempDir())
	compileC(t, t.TempDir(), filepath.Join(lower, "guest"), pathsNamelessGuest, "-static", "-no-pie")
	runGuestProgram(t, writesRoot(lower, upper), "/guest")
}

// pathsUnlistableGuest opens and removes a directory of the host's tree that the host user may not list, as a root may of any: the supervisor cannot tell what is in it, and the refusal is the host's.
const pathsUnlistableGuest = cHelpers + `
int main(void) {
	WANT(open("/unlistable", O_RDONLY | O_DIRECTORY), EACCES);
	WANT(rmdir("/unlistable"), EACCES);
	WANT(rmdir("/unlistable-empty"), EACCES);
	return 0;
}
`

func TestPathsDirectoriesThatTheHostUserMayNotList(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists a directory whatever its mode, so there is none that the host user may not list")
	}
	lower, upper := reachable(t, t.TempDir()), reachable(t, t.TempDir())
	for _, dir := range []string{"unlistable", "unlistable-empty"} {
		path := filepath.Join(lower, dir)
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
		if dir == "unlistable" {
			if err := os.WriteFile(filepath.Join(path, "f"), []byte("f"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(path, 0o700) }) //nolint:errcheck // so that the directory can be removed
	}
	compileC(t, t.TempDir(), filepath.Join(lower, "guest"), pathsUnlistableGuest, "-static", "-no-pie")
	runGuestProgram(t, writesRoot(lower, upper), "/guest")
}

// pathsXattratGuest sets and removes an extended attribute with the calls that take a directory descriptor and the flags of the *at calls (setxattrat, removexattrat), whose structure of arguments has the size that the caller gives.
const pathsXattratGuest = cHelpers + `
#include <stdint.h>
#include <sys/xattr.h>

struct xattr_args { unsigned long long value; unsigned size, flags; };

static struct { struct xattr_args args; char tail[4080]; } big;

#define SETXATTRAT 463
#define REMOVEXATTRAT 466

int main(void) {
	char buf[64];
	struct xattr_args args = {(unsigned long long)(uintptr_t)"v1", 2, 0};
	int fd = open("/f", O_CREAT | O_WRONLY, 0644);
	if (fd < 0 || close(fd) || symlink("/f", "/l")) { fprintf(stderr, "setup: %s\n", strerror(errno)); return 1; }
	WANT(syscall(SETXATTRAT, AT_FDCWD, "/f", 0, "user.a", &args, sizeof args), 0);
	if (getxattr("/f", "user.a", buf, sizeof buf) != 2 || memcmp(buf, "v1", 2)) { fprintf(stderr, "the value is not v1\n"); return 1; }

	/* the flags of the call, and of the attribute */
	WANT(syscall(SETXATTRAT, AT_FDCWD, "/f", 0x4000, "user.a", &args, sizeof args), EINVAL);
	args.flags = XATTR_CREATE;
	WANT(syscall(SETXATTRAT, AT_FDCWD, "/f", 0, "user.a", &args, sizeof args), EEXIST);
	args.flags = 4;
	WANT(syscall(SETXATTRAT, AT_FDCWD, "/f", 0, "user.b", &args, sizeof args), EINVAL);
	args.flags = XATTR_REPLACE;
	WANT(syscall(SETXATTRAT, AT_FDCWD, "/f", 0, "user.b", &args, sizeof args), ENODATA);
	args.flags = 0;
	WANT(syscall(SETXATTRAT, AT_FDCWD, "/f", 0, "", &args, sizeof args), ERANGE);

	/* the size of the structure of arguments: less than the first version has, more than a page, more than is known of with something in it, and more with nothing in it */
	WANT(syscall(SETXATTRAT, AT_FDCWD, "/f", 0, "user.b", &args, 15), EINVAL);
	WANT(syscall(SETXATTRAT, AT_FDCWD, "/f", 0, "user.b", &args, 5000), E2BIG);
	big.args = args;
	WANT(syscall(SETXATTRAT, AT_FDCWD, "/f", 0, "user.b", &big, 32), 0);
	big.tail[3] = 1;
	WANT(syscall(SETXATTRAT, AT_FDCWD, "/f", 0, "user.c", &big, 32), E2BIG);
	WANT(syscall(SETXATTRAT, AT_FDCWD, "/f", 0, "user.c", (void *)1, sizeof args), EFAULT);

	/* a link: the attribute is the file's it leads to, unless the call says not to follow it, and a link has none of the user namespace */
	WANT(syscall(SETXATTRAT, AT_FDCWD, "/l", 0, "user.l", &args, sizeof args), 0);
	WANT(syscall(SETXATTRAT, AT_FDCWD, "/l", AT_SYMLINK_NOFOLLOW, "user.m", &args, sizeof args), EPERM);
	WANT(syscall(SETXATTRAT, AT_FDCWD, "/no-such-file", 0, "user.a", &args, sizeof args), ENOENT);

	/* removing */
	WANT(syscall(REMOVEXATTRAT, AT_FDCWD, "/f", 0, "user.a"), 0);
	WANT(syscall(REMOVEXATTRAT, AT_FDCWD, "/f", 0, "user.a"), ENODATA);
	WANT(syscall(REMOVEXATTRAT, AT_FDCWD, "/f", 0x4000, "user.b"), EINVAL);
	WANT(syscall(REMOVEXATTRAT, AT_FDCWD, "/f", 0, ""), ERANGE);
	WANT(syscall(REMOVEXATTRAT, AT_FDCWD, "/l", 0, "user.l"), 0);
	WANT(syscall(REMOVEXATTRAT, AT_FDCWD, "/l", AT_SYMLINK_NOFOLLOW, "user.b"), EPERM);
	WANT(syscall(REMOVEXATTRAT, AT_FDCWD, "/no-such-file", 0, "user.a"), ENOENT);
	return 0;
}
`

func TestPathsSetAndRemoveAnAttributeWithTheCallsThatTakeFlags(t *testing.T) {
	runCGuest(t, simulation.Config{InMemory: true}, pathsXattratGuest)
}

// pathsTimesGuest is a user who does not own a file that it may write: it may set its times to the time now (UTIME_NOW, for both or for one when the other is let be), and no other time, as the kernel has it.
const pathsTimesGuest = cHelpers + `
int main(void) {
	struct timespec both[2] = {{0, UTIME_NOW}, {0, UTIME_NOW}};
	struct timespec one[2] = {{0, UTIME_NOW}, {0, UTIME_OMIT}};
	struct timespec chosen[2] = {{0, UTIME_NOW}, {1000000000, 0}};
	WANT(utimensat(AT_FDCWD, "/shared", both, 0), 0);
	WANT(utimensat(AT_FDCWD, "/shared", one, 0), 0);
	WANT(utimensat(AT_FDCWD, "/shared", chosen, 0), EPERM);
	WANT(utimensat(AT_FDCWD, "/shared", NULL, 0), 0);
	WANT(utimensat(AT_FDCWD, "/readonly", both, 0), EACCES); /* it may not write that one */
	return 0;
}
`

func TestPathsTimeNowOfAFileThatIsNotTheCallers(t *testing.T) {
	lower, upper := reachable(t, t.TempDir()), reachable(t, t.TempDir())
	for name, mode := range map[string]os.FileMode{"shared": 0o666, "readonly": 0o644} {
		if err := os.WriteFile(filepath.Join(lower, name), []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(lower, name), mode); err != nil {
			t.Fatal(err)
		}
	}
	residual := `{"version":1,"/shared":{"uid":5000,"gid":5000,"mode":"0666"},"/readonly":{"uid":5000,"gid":5000,"mode":"0644"}}`
	if err := os.WriteFile(filepath.Join(lower, inode.ResidualFileName), []byte(residual), 0o644); err != nil {
		t.Fatal(err)
	}
	compileC(t, t.TempDir(), filepath.Join(lower, "guest"), pathsTimesGuest, "-static", "-no-pie")
	cfg := writesRoot(lower, upper)
	cfg.VirtualUID, cfg.VirtualGID = 1000, 1000
	runGuestProgram(t, cfg, "/guest")
}
