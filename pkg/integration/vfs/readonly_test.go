//go:build linux && !posix_trap

package vfs_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// cHelpers are shared by the C guests that expect particular outcomes.
const cHelpers = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* A result that is an error is one of the last 4095 values of the register, as the kernel has it: a pointer that a call returns (mmap) is a negative long where a 32-bit address is above 2 GB. */
#define ERRNO_RANGE(got) ((unsigned long)(got) > (unsigned long)-4096L)
/* The credential calls that the guests mean are the 32-bit ones of the ABIs that also have 16-bit ones (i386, ARM), which the C library's wrappers call: the 16-bit ones cannot hold an ID above 65535. */
#if defined(__i386__) || defined(__arm__)
#undef SYS_setuid
#undef SYS_setgid
#undef SYS_setreuid
#undef SYS_setregid
#undef SYS_setresuid
#undef SYS_setresgid
#undef SYS_setfsuid
#undef SYS_setfsgid
#undef SYS_setgroups
#undef SYS_getgroups
#undef SYS_getuid
#undef SYS_getgid
#undef SYS_geteuid
#undef SYS_getegid
#undef SYS_getresuid
#undef SYS_getresgid
#undef SYS_chown
#undef SYS_lchown
#undef SYS_fchown
#define SYS_setuid SYS_setuid32
#define SYS_setgid SYS_setgid32
#define SYS_setreuid SYS_setreuid32
#define SYS_setregid SYS_setregid32
#define SYS_setresuid SYS_setresuid32
#define SYS_setresgid SYS_setresgid32
#define SYS_setfsuid SYS_setfsuid32
#define SYS_setfsgid SYS_setfsgid32
#define SYS_setgroups SYS_setgroups32
#define SYS_getgroups SYS_getgroups32
#define SYS_getuid SYS_getuid32
#define SYS_getgid SYS_getgid32
#define SYS_geteuid SYS_geteuid32
#define SYS_getegid SYS_getegid32
#define SYS_getresuid SYS_getresuid32
#define SYS_getresgid SYS_getresgid32
#define SYS_chown SYS_chown32
#define SYS_lchown SYS_lchown32
#define SYS_fchown SYS_fchown32
#endif

#define WANT(call, err) do { errno = 0; long got = (long)(call); \
	if ((err) ? (got != -1 || errno != (err)) : ERRNO_RANGE(got)) { fprintf(stderr, "line %d: %s = %ld (%s), want %s\n", __LINE__, #call, got, strerror(errno), (err) ? strerror(err) : "success"); return 1; } } while (0)
/* A change to a file that is not of the tree is made by the guest's own kernel opening /proc/SUPERVISOR/fd/N, which a non-dumpable supervisor forbids, so it fails EACCES until descriptors are injected (Phase 8; PHASES.md, Phase 2 gaps).  What it must never fail with is EROFS, the answer for a file of the tree. */
#define PINNED(call) do { errno = 0; long got = (long)(call); \
	if (ERRNO_RANGE(got) && errno != EACCES) { fprintf(stderr, "line %d: %s = %ld (%s), want success or EACCES\n", __LINE__, #call, got, strerror(errno)); return 1; } } while (0)
`

// changesGuest tries every way a descriptor reaches a task to change the file VICTIM, which it may only read, and checks that what is not a file of the tree stays changeable.  Its standard input is a file it was given to read, and its standard output one it was given to write.
const changesGuest = cHelpers + `
#include <linux/fs.h>
#include <linux/openat2.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/xattr.h>
#include <termios.h>

static int reopened(int fd, int flags) {
	char path[64];
	snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
	return open(path, flags);
}

static int passed(int fd) {
	int pair[2], got = -1;
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return -1;
	char byte = 'x', control[CMSG_SPACE(sizeof fd)] = {0};
	struct iovec iov = {&byte, 1};
	struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control};
	struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
	c->cmsg_level = SOL_SOCKET, c->cmsg_type = SCM_RIGHTS, c->cmsg_len = CMSG_LEN(sizeof fd);
	memcpy(CMSG_DATA(c), &fd, sizeof fd);
	if (sendmsg(pair[0], &msg, 0) < 0 || recvmsg(pair[1], &msg, 0) < 0) return -1;
	memcpy(&got, CMSG_DATA(CMSG_FIRSTHDR(&msg)), sizeof got);
	return got;
}

/* every change through fd must be refused */
static int unchangeable(int fd) {
	WANT(fd, 0);
	WANT(fchmod(fd, 0777), EROFS);
	WANT(fchown(fd, getuid(), getgid()), EROFS);
	WANT(fsetxattr(fd, "user.x", "y", 1, 0), EROFS);
	WANT(fremovexattr(fd, "user.x"), EROFS);
	WANT(futimens(fd, 0), EROFS);
	WANT(syscall(SYS_utimensat, fd, 0, 0, 0), EROFS);
	WANT(futimesat(fd, 0, 0), EROFS);
	WANT(fchownat(fd, "", getuid(), getgid(), AT_EMPTY_PATH), EROFS);
	WANT(syscall(452 /* fchmodat2 */, fd, "", 0777, AT_EMPTY_PATH), EROFS);
	WANT(ftruncate(fd, 0), EROFS);
	WANT(reopened(fd, O_WRONLY), EROFS);
	WANT(reopened(fd, O_RDWR | O_APPEND), EROFS);
	WANT(reopened(fd, O_RDONLY | O_TRUNC), EROFS);
	int flags = 0;
	WANT(ioctl(fd, FS_IOC_SETFLAGS, &flags), EROFS);
	WANT(ioctl(fd, FICLONE, 0), EROFS);
	WANT(ioctl(fd, 0x4004bc00 /* nobody's */, &flags), ENOTTY);
	WANT(ioctl(fd, TCGETS, &(struct termios){0}), ENOTTY);
	WANT(ioctl(fd, FIONREAD, &flags), 0);
	return 0;
}

static struct open_how how = {.flags = O_RDONLY};
static volatile int stop;

static void *flip(void *unused) {
	while (!stop) how.flags = O_RDWR, how.flags = O_RDONLY;
	return 0;
}

int main(void) {
	int fd = open(VICTIM, O_RDONLY);
	if (unchangeable(fd)) return 1;
	if (unchangeable(reopened(fd, O_RDONLY))) return 1;
	if (unchangeable(reopened(reopened(fd, O_RDONLY), O_RDONLY))) return 1;
	if (unchangeable(passed(fd))) return 1;
	if (unchangeable(fcntl(fd, F_DUPFD, 50))) return 1;
	if (unchangeable(0)) return 1; /* handed to read, not to write */

	/* reopening keeps what the descriptor was */
	struct stat st;
	WANT(fstat(reopened(fd, O_RDONLY), &st), 0);
	if (st.st_uid != 555) { fprintf(stderr, "reopened: uid %u\n", st.st_uid); return 1; }

	/* by other links through /proc */
	if (chdir(DIR_)) return 2;
	WANT(open("/proc/self/cwd/victim", O_WRONLY), EROFS);
	WANT(open("/proc/self/root" VICTIM, O_WRONLY), EROFS);
	int through = open("/proc/self/cwd/victim", O_RDONLY);
	if (unchangeable(through)) return 1;
	char link[4096] = "";
	WANT(readlink("/proc/self/cwd", link, sizeof link - 1), 0);
	if (strcmp(link, DIR_)) { fprintf(stderr, "cwd link %s\n", link); return 1; }
	memset(link, 0, sizeof link);
	WANT(readlink("/proc/self/root", link, sizeof link - 1), 0);
	if (strcmp(link, "/")) { fprintf(stderr, "root link %s\n", link); return 1; }

	/* another thread cannot turn a read into a write behind the check */
	pthread_t t;
	pthread_create(&t, 0, flip, 0);
	for (int i = 0; i < 500; i++) {
		int got = syscall(SYS_openat2, AT_FDCWD, VICTIM, &how, sizeof how);
		if (got < 0) continue;
		if ((fcntl(got, F_GETFL) & O_ACCMODE) != O_RDONLY && write(got, "x", 1) == 1) { fprintf(stderr, "a race opened the victim for writing\n"); return 1; }
		close(got);
	}
	stop = 1;
	pthread_join(t, 0);

	/* what is not a file of the tree is the guest's to change */
	int mem = memfd_create("m", 0), pipes[2], flags = 0;
	WANT(mem, 0);
	WANT(ftruncate(mem, 10), 0);
	PINNED(fchmod(mem, 0700));
	PINNED(fchown(mem, -1, -1));
	PINNED(futimens(mem, 0));
	PINNED(fchownat(mem, "", -1, -1, AT_EMPTY_PATH));
	PINNED(syscall(452, mem, "", 0600, AT_EMPTY_PATH));
	PINNED(reopened(mem, O_RDWR));
	WANT(ioctl(mem, FS_IOC_SETFLAGS, &flags), EROFS); /* a filesystem's changes are refused whatever the descriptor */
	WANT(pipe(pipes), 0);
	PINNED(fchmod(pipes[1], 0600));
	PINNED(reopened(pipes[1], O_WRONLY));
	WANT(ioctl(pipes[0], FIONREAD, &flags), 0);
	PINNED(fchmod(1, 0640));
	PINNED(open("/dev/stdout", O_WRONLY | O_APPEND));
	WANT(access("/dev/stdout", W_OK), 0);
	int null = open("/dev/null", O_RDWR);
	WANT(ioctl(null, 0x4004bc00, &flags), ENOTTY); /* the device's own answer */
	WANT(open("/dev/kmsg", O_WRONLY), 0);
	WANT(open("/dev/console", O_WRONLY), 0);
	WANT(fchmod(999, 0600), EBADF);
	return 0;
}
`

func TestDescriptorsCannotChangeTheTree(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	for name, content := range map[string]string{
		"victim":                   "original\n",
		"input":                    "given to read\n",
		".simulacra-residual.json": `{"version":1,"/victim":{"uid":555}}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	binary := filepath.Join(t.TempDir(), "guest")
	compileC(t, t.TempDir(), binary, changesGuest, `-DVICTIM="`+victim+`"`, `-DDIR_="`+dir+`"`)
	before, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}

	input, err := os.Open(filepath.Join(dir, "input"))
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close() //nolint:errcheck // read only
	output, err := os.Create(filepath.Join(t.TempDir(), "output"))
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close() //nolint:errcheck // inspected below
	outputBefore, err := output.Stat()
	if err != nil {
		t.Fatal(err)
	}
	stdin, stdout := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = input, output
	defer func() { os.Stdin, os.Stdout = stdin, stdout }()
	// the Residual is the directory's: bind it onto itself
	runGuestProgram(t, simulation.Config{ReadOnly: true, Mounts: []simulation.MountSpec{simulation.BindMount(dir, dir).RO()}}, binary) // read-only, the host's tree under it too: the descriptors are of files of the host

	content, err := os.ReadFile(victim)
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "original\n" || after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("the victim changed: %q, mode %v, modified %v", content, after.Mode(), after.ModTime())
	}
	// the guest's fchmod of it is refused (EACCES, which the guest accepts) while the supervisor is non-dumpable and the descriptor cannot be injected (Phase 8; PHASES.md, Phase 2 gaps); either way the file is not the victim and must not be changed to anything else
	if info, err := output.Stat(); err != nil || (info.Mode().Perm() != 0o640 && info.Mode().Perm() != outputBefore.Mode().Perm()) {
		t.Errorf("the output the guest was given: %v, %v; want mode 0640 or its original %v", info.Mode(), err, outputBefore.Mode())
	}
}

// refusedGuest calls what would act on the host's filesystems, in a root of its own.  HOSTFILE exists outside it.
const refusedGuest = cHelpers + `
#include <sys/mount.h>
#include <sys/swap.h>

int main(void) {
	char handle[256] = {0};
	int id;
	*(unsigned int *)handle = 128;
	WANT(syscall(SYS_name_to_handle_at, AT_FDCWD, HOSTFILE, handle, &id, 0), EOPNOTSUPP);
	WANT(syscall(SYS_name_to_handle_at, AT_FDCWD, "/no-such", handle, &id, 0), EOPNOTSUPP);
	WANT(syscall(SYS_open_by_handle_at, AT_FDCWD, handle, O_RDONLY), EPERM);
	WANT(chroot("/"), 0); /* served (a root that is moved to where it is): see TestChroot */
	WANT(mount("none", "/sub", "ext4", 0, 0), EPERM); /* a type that is not served: a tmpfs is, in the process tests */
	WANT(mount("/sub", "/sub", 0, MS_BIND, 0), EPERM);
	WANT(umount2("/sub", 0), EINVAL); /* it is no mount point */
	WANT(syscall(SYS_pivot_root, "/", "/sub"), EPERM);
	WANT(syscall(428 /* open_tree */, AT_FDCWD, HOSTFILE, 0), ENOSYS);
	WANT(syscall(430 /* fsopen */, "tmpfs", 0), ENOSYS);
	WANT(syscall(457 /* statmount */, 0, 0, 0, 0), ENOSYS);
	WANT(syscall(458 /* listmount */, 0, 0, 0, 0), ENOSYS);
	WANT(syscall(468 /* file_getattr */, AT_FDCWD, HOSTFILE, 0, 0, 0), ENOSYS);
	WANT(syscall(SYS_fanotify_init, 0x200 /* FAN_REPORT_FID */, O_RDONLY), EPERM);
	WANT(syscall(SYS_acct, HOSTFILE), EPERM);
	WANT(swapon(HOSTFILE, 0), EPERM);
	WANT(syscall(SYS_quotactl, 0, HOSTFILE, 0, 0), EPERM);
	WANT(syscall(SYS_bpf, 6 /* BPF_OBJ_PIN */, handle, sizeof handle), EPERM);
#ifdef SYS_uselib /* the architectures that never had it have no number for it */
	WANT(syscall(SYS_uselib, HOSTFILE), ENOSYS);
#endif

	/* the supervisor's own file cannot be made, at the top of a layer; elsewhere the name is ordinary */
	WANT(open("/.simulacra-residual.json", O_WRONLY | O_CREAT, 0600), EACCES);
	WANT(mkdir("/.simulacra-residual.json", 0700), EACCES);
	WANT(symlink("x", "/.simulacra-residual.json"), EACCES);
	WANT(open("/.simulacra-residual.json", O_RDONLY), ENOENT);
	WANT(open("/sub/.simulacra-residual.json", O_WRONLY | O_CREAT, 0600), EROFS);

	/* the process's own links lead into the root it was given */
	WANT(open("/proc/self/root" HOSTFILE, O_RDONLY), ENOENT);
	WANT(open("/proc/self/root/guest", O_RDONLY), 0);
	return 0;
}
`

func TestRefusedSyscalls(t *testing.T) {
	hostFile := filepath.Join(t.TempDir(), "host-only")
	if err := os.WriteFile(hostFile, []byte("host\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for _, dir := range []string{"sub", "proc"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	compileC(t, t.TempDir(), filepath.Join(root, "guest"), refusedGuest, "-static", `-DHOSTFILE="`+hostFile+`"`)
	runGuestProgram(t, privateRoot(root), "/guest")
}

// devGuest checks every default of the synthetic /dev against the specification.
const devGuest = cHelpers + `
#include <sys/sysmacros.h>

static const struct { const char *name; unsigned mode, major, minor; const char *target; } devices[] = {
	{"null", S_IFCHR | 0666, 1, 3}, {"zero", S_IFCHR | 0666, 1, 5}, {"full", S_IFCHR | 0666, 1, 7},
	{"random", S_IFCHR | 0666, 1, 8}, {"urandom", S_IFCHR | 0666, 1, 9}, {"kmsg", S_IFCHR | 0666, 1, 11},
	{"tty", S_IFCHR | 0666, 5, 0}, {"console", S_IFCHR | 0600, 5, 1}, {"ptmx", S_IFCHR | 0666, 5, 2},
	{"fd", S_IFLNK | 0777, 0, 0, "/proc/self/fd"}, {"stdin", S_IFLNK | 0777, 0, 0, "/proc/self/fd/0"},
	{"stdout", S_IFLNK | 0777, 0, 0, "/proc/self/fd/1"}, {"stderr", S_IFLNK | 0777, 0, 0, "/proc/self/fd/2"},
	{"pts", S_IFDIR | 0755}, {"shm", S_IFDIR | 01777}, {"mqueue", S_IFDIR | 0755}, {"net", S_IFDIR | 0755}, {"mapper", S_IFDIR | 0755},
};

int main(void) {
	int bad = 0;
	for (size_t i = 0; i < sizeof devices / sizeof *devices; i++) {
		char path[64], target[64] = "";
		snprintf(path, sizeof path, "/dev/%s", devices[i].name);
		struct stat st;
		if (lstat(path, &st)) { fprintf(stderr, "%s: %s\n", path, strerror(errno)); bad = 1; continue; }
		if (devices[i].target && readlink(path, target, sizeof target - 1) < 0) target[0] = 0;
		if (st.st_mode != devices[i].mode || major(st.st_rdev) != devices[i].major || minor(st.st_rdev) != devices[i].minor || st.st_uid || st.st_gid || (devices[i].target && strcmp(target, devices[i].target))) {
			fprintf(stderr, "%s: mode %o rdev %u/%u owner %u:%u link %s\n", path, st.st_mode, major(st.st_rdev), minor(st.st_rdev), st.st_uid, st.st_gid, target);
			bad = 1;
		}
	}
	return bad;
}
`

// a root with no /dev of its own is given the synthetic one
func TestSyntheticDevInPrivateRoot(t *testing.T) {
	root := t.TempDir()
	compileC(t, t.TempDir(), filepath.Join(root, "guest"), devGuest, "-static")
	runGuestProgram(t, privateRoot(root), "/guest")
}
