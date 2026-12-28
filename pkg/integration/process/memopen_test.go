//go:build linux && !posix_trap

package process_test

import (
	"context"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
)

// memopenSkip is the status that a guest ends with when it cannot do what its test needs (a host that refuses it a seccomp filter), which the test turns into a skip.
const memopenSkip = 77

// memopenRun compiles program and runs it as a guest in cfg, expecting success, or a skip where the guest says it cannot be made to do what it is for.
func memopenRun(t *testing.T, cfg simulation.Config, program string) {
	t.Helper()
	binary := compileCGuest(t, program)
	cfg.ReadOnly = true
	rt := supervisor.New(cfg)
	defer rt.Close()
	result, err := rt.Run(context.Background(), binary)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode == memopenSkip {
		t.Skip("the host does not let a guest install a seccomp filter")
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (its stderr above names the failure)", result.ExitCode)
	}
}

// A file of a tree is given to the guest by calls that run in the guest, which its own filter or limits can refuse: where the kernel's open of a file of its own would not have needed them.  The open then fails with what the refused call said (the error of the mapping, the socket and the connection; EIO where the description cannot be received or put where the guest wants it, which the guest has no call of its own to be told of), and nothing of the supervisor's is left in the guest's table: the next descriptor is the one that was free.
const memopenRefusedGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

// the call that maps memory, which the supervisor makes in the guest's own ABI: a 32-bit one has only the one that takes its offset in pages
#if defined(__arm__) || defined(__i386__)
#define MAPPING SYS_mmap2
#else
#define MAPPING SYS_mmap
#endif

// every call of the supervisor's that the guest's own filter can refuse: its number, or 0 for none, and whether the address space is limited
struct refusal { int nr; int limit_as; };

// a filter that fails the call nr with EPERM, and lets every other through
static int refuse(int nr) {
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog program = { .len = sizeof filter / sizeof filter[0], .filter = filter };
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return -1;
	return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program);
}

struct outcome { int opened, before, after; };

// the lowest free descriptor, as a file that is not in a tree gives it (the kernel's own open)
static int lowest(void) {
	int fd = open("/dev/null", O_RDONLY);
	if (fd >= 0) close(fd);
	return fd;
}

// open of a file of the tree in a process of its own that has the refusal, so that it takes nothing of the others with it
static int attempt(struct refusal r, struct outcome *out) {
	int fds[2];
	if (pipe(fds) < 0) return -1;
	pid_t child = fork();
	if (child == 0) {
		close(fds[0]);
		struct outcome o = {0};
		o.before = lowest();
		if (r.nr && refuse(r.nr) < 0) _exit(77);
		if (r.limit_as) {
			struct rlimit limit = {1 << 20, 1 << 20}; // less than the process has mapped already
			if (setrlimit(RLIMIT_AS, &limit) < 0) _exit(78);
		}
		int fd = open("/mnt/f", O_RDWR | O_CREAT, 0600);
		o.opened = fd < 0 ? -errno : fd;
		if (fd >= 0) close(fd);
		o.after = lowest();
		if (write(fds[1], &o, sizeof o) != sizeof o) _exit(3);
		_exit(0);
	}
	close(fds[1]);
	int status = 0;
	ssize_t n = read(fds[0], out, sizeof *out);
	close(fds[0]);
	waitpid(child, &status, 0);
	if (WIFEXITED(status) && WEXITSTATUS(status) == 77) return 77;
	return n == sizeof *out && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

int main(void) {
	struct outcome o;
	CHECK(10, attempt((struct refusal){0, 0}, &o) == 0 && o.opened >= 3 && o.before == o.after); // nothing refused: the file is opened
	int built = attempt((struct refusal){MAPPING, 0}, &o);
	if (built == 77) return 77;
	CHECK(11, built == 0 && o.opened == -EPERM && o.before == o.after);
	CHECK(12, attempt((struct refusal){SYS_socket, 0}, &o) == 0 && o.opened == -EPERM && o.before == o.after);
	CHECK(13, attempt((struct refusal){SYS_connect, 0}, &o) == 0 && o.opened == -EPERM && o.before == o.after);
	CHECK(14, attempt((struct refusal){SYS_recvmsg, 0}, &o) == 0 && o.opened == -EIO && o.before == o.after);
	CHECK(15, attempt((struct refusal){SYS_dup3, 0}, &o) == 0 && o.opened == -EIO && o.before == o.after);
	CHECK(16, attempt((struct refusal){0, 1}, &o) == 0 && o.opened == -ENOMEM && o.before == o.after);
	return 0;
}
`

func TestMemopenHandOverCallsTheGuestRefuses(t *testing.T) {
	requireTree(t)
	memopenRun(t, tmpfsConfig(), memopenRefusedGuest)
}

// A tmpfs that has been remounted read-only keeps its files readable and opens none of them for writing, whether the open writes or only truncates, and has no room for a file with no name; one with no inode left says so to a file with no name, as it does to one that is made with a name.
const memopenReadOnlyGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define FAILS(n, call, want) CHECK(n, (call) < 0 && errno == (want))

int main(void) {
	char buf[8] = {0};
	CHECK(1, mkdir("/mnt/m", 0755) == 0 && mkdir("/mnt/n", 0755) == 0);

	// a file that has data, in a tree that is then not to be written
	CHECK(10, mount("tmpfs", "/mnt/m", "tmpfs", 0, NULL) == 0);
	int fd = open("/mnt/m/f", O_CREAT | O_WRONLY, 0644);
	CHECK(11, fd >= 0 && write(fd, "hello", 5) == 5 && close(fd) == 0);
	CHECK(12, mount(NULL, "/mnt/m", NULL, MS_REMOUNT | MS_RDONLY, NULL) == 0);
	FAILS(13, open("/mnt/m/f", O_WRONLY), EROFS);
	FAILS(14, open("/mnt/m/f", O_RDWR), EROFS);
	FAILS(15, open("/mnt/m/f", O_RDONLY | O_TRUNC), EROFS);
	FAILS(16, open("/mnt/m/f", O_WRONLY | O_APPEND), EROFS);
	fd = open("/mnt/m/f", O_RDONLY);
	CHECK(17, fd >= 0 && read(fd, buf, sizeof buf) == 5 && memcmp(buf, "hello", 5) == 0 && close(fd) == 0);
	FAILS(18, open("/mnt/m", O_TMPFILE | O_RDWR, 0600), EROFS);
	CHECK(19, mount(NULL, "/mnt/m", NULL, MS_REMOUNT, NULL) == 0);
	fd = open("/mnt/m/f", O_WRONLY | O_TRUNC);
	CHECK(20, fd >= 0 && close(fd) == 0); // writable again

	// a tmpfs with room for few files: the files with no name use its inodes too, and the one that does not fit is ENOSPC
	CHECK(30, mount("tmpfs", "/mnt/n", "tmpfs", 0, "nr_inodes=3") == 0);
	int held[8], n = 0;
	for (; n < 8; n++) {
		held[n] = open("/mnt/n", O_TMPFILE | O_RDWR, 0600);
		if (held[n] < 0) break;
	}
	CHECK(31, n >= 1 && n < 8 && errno == ENOSPC);
	FAILS(32, open("/mnt/n/named", O_CREAT | O_RDWR, 0600), ENOSPC);
	CHECK(33, close(held[0]) == 0);
	held[0] = open("/mnt/n", O_TMPFILE | O_RDWR, 0600);
	CHECK(34, held[0] >= 0); // the one that was let go has its room again
	return 0;
}
`

func TestMemopenReadOnlyTmpfsAndOneWithNoRoom(t *testing.T) {
	requireTree(t)
	memopenRun(t, tmpfsConfig(), memopenReadOnlyGuest)
}
