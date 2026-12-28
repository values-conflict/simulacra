//go:build linux && !posix_trap

package process_test

import (
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// socksHeader is what the guests of these tests have in common.
const socksHeader = `
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
`

// socksPriorityGuest asks for the I/O priority of the tasks of a user (the best of them is the answer), and for what the kernel refuses of what it is asked to set.
const socksPriorityGuest = socksHeader + `
#define IOPRIO_WHO_PROCESS 1
#define IOPRIO_WHO_USER 3
#define PRIO(class, data) (((class) << 13) | (data))
static long ioprio_get(int which, int who) { return syscall(SYS_ioprio_get, which, who); }
static long ioprio_set(int which, int who, int value) { return syscall(SYS_ioprio_set, which, who, value); }

int main(void) {
	int ready[2];
	CHECK(1, pipe(ready) == 0);
	pid_t child = fork();
	if (child == 0) {
		char c;
		if (read(ready[0], &c, 1) != 1) _exit(1); /* it is held until it is told to go: its priority is the parent's to set */
		_exit(0);
	}

	/* no one has said what theirs is: it is the middle of the best effort class */
	CHECK(2, ioprio_get(IOPRIO_WHO_USER, 0) == PRIO(2, 4));
	/* one task has: the better of the two */
	CHECK(3, ioprio_set(IOPRIO_WHO_PROCESS, child, PRIO(2, 1)) == 0);
	CHECK(4, ioprio_get(IOPRIO_WHO_USER, 0) == PRIO(2, 1));
	CHECK(5, ioprio_set(IOPRIO_WHO_PROCESS, child, PRIO(2, 6)) == 0 && ioprio_get(IOPRIO_WHO_USER, 0) == PRIO(2, 4));
	/* of two classes, the lower number is the better, whichever of the tasks it is: one that is idle is not */
	CHECK(6, ioprio_set(IOPRIO_WHO_PROCESS, child, PRIO(3, 0)) == 0 && ioprio_get(IOPRIO_WHO_USER, 0) == PRIO(2, 4));
	CHECK(7, ioprio_set(IOPRIO_WHO_PROCESS, 0, PRIO(3, 0)) == 0 && ioprio_set(IOPRIO_WHO_PROCESS, child, PRIO(2, 5)) == 0 && ioprio_get(IOPRIO_WHO_USER, 0) == PRIO(2, 5));

	/* what the kernel refuses of a value is refused of every task of the user */
	errno = 0;
	CHECK(10, ioprio_set(IOPRIO_WHO_USER, 0, PRIO(7, 0)) == -1 && errno == EINVAL);
	/* and of a nice value that the host does not let a task that is not root have: the guest is virtual root, and the supervisor is not */
	errno = 0;
	int r = setpriority(PRIO_USER, 0, -5);
	CHECK(11, r == 0 || errno == EACCES || errno == EPERM);

	CHECK(20, write(ready[1], "x", 1) == 1);
	int status = 0;
	CHECK(21, waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	return 0;
}
`

func TestSocksIOPriorityOfAUser(t *testing.T) {
	// the guest's tasks have the I/O priority that this process has, and the guest expects none that was set
	if r, _, errno := syscall.Syscall(unix.SYS_IOPRIO_GET, 1, 0, 0); errno != 0 || r != 0 {
		t.Skipf("this process has an I/O priority of its own (%#x, %v), which its guests inherit", r, errno)
	}
	runCGuestIn(t, simulation.Config{}, socksPriorityGuest)
}

// socksLimitsGuest changes limits that only the simulation keeps, as virtual root and as another user.
const socksLimitsGuest = socksHeader + `
int main(void) {
	struct rlimit rl;
	CHECK(1, getrlimit(RLIMIT_NPROC, &rl) == 0 && rl.rlim_cur == 100 && rl.rlim_max == 200);
	/* root may raise a hard limit: nothing of the host's is touched by a limit that is the simulation's */
	struct rlimit up = {100, 300};
	CHECK(2, setrlimit(RLIMIT_NPROC, &up) == 0);
	CHECK(3, getrlimit(RLIMIT_NPROC, &rl) == 0 && rl.rlim_max == 300);
	/* and a user who is not root may not */
	CHECK(4, setresgid(1000, 1000, 1000) == 0 && setresuid(1000, 1000, 1000) == 0);
	up.rlim_max = 400;
	errno = 0;
	CHECK(5, setrlimit(RLIMIT_NPROC, &up) == -1 && errno == EPERM);
	CHECK(6, getrlimit(RLIMIT_NPROC, &rl) == 0 && rl.rlim_max == 300);
	struct rlimit down = {50, 250};
	CHECK(7, setrlimit(RLIMIT_NPROC, &down) == 0 && getrlimit(RLIMIT_NPROC, &rl) == 0 && rl.rlim_cur == 50 && rl.rlim_max == 250);
	return 0;
}

`

// socksHostLimitGuest lowers a limit that the host keeps, as virtual root, and then raises it again, which the host is the one to say whether it may: the supervisor is not root where the host refuses (and is where it does not).
const socksHostLimitGuest = socksHeader + `
int main(void) {
	struct rlimit rl, down = {20, 40}, up = {20, 80};
	CHECK(1, getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_max >= 80);
	CHECK(2, setrlimit(RLIMIT_NOFILE, &down) == 0 && getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_max == 40);
	errno = 0;
	int r = setrlimit(RLIMIT_NOFILE, &up);
	CHECK(3, r == 0 || errno == EPERM);
	CHECK(4, getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_max == (r == 0 ? 80 : 40));
	return 0;
}
`

func TestSocksHostLimitsAreTheHostsToRaise(t *testing.T) {
	runCGuestIn(t, simulation.Config{}, socksHostLimitGuest)
}

func TestSocksVirtualLimitsAreRaisedByRoot(t *testing.T) {
	entry, err := simulation.ParseUlimit("nproc=100:200")
	if err != nil {
		t.Fatal(err)
	}
	runCGuestIn(t, simulation.Config{Ulimits: []simulation.UlimitEntry{entry}}, socksLimitsGuest)
}

// socksHostLimitsGuest names a process that is not in the simulation, the one that started it, in prlimit.
const socksHostLimitsGuest = socksHeader + `
int main(void) {
	struct rlimit rl;
	errno = 0;
	int r = prlimit(getppid(), RLIMIT_NOFILE, 0, &rl);
	if (r != 0) {
		fprintf(stderr, "prlimit of the parent: %d (errno %d: %s)\n", r, errno, strerror(errno));
		return 1;
	}
	return 0;
}
`

func TestSocksLimitsOfAProcessThatIsNoGuests(t *testing.T) {
	// the first process of a guest has no parent in a namespace of its own, so the IDs of the host are what name the one that started it: its limits are the kernel's to say
	runCGuestIn(t, simulation.Config{PIDHost: true}, socksHostLimitsGuest)
}

// socksPeerGuest asks a socket who is at the other end of it: the process by the number it has in the guest's view, and the user it is.
const socksPeerGuest = socksHeader + `
static int peer(int fd, struct ucred *c) {
	socklen_t len = sizeof *c;
	memset(c, 0xff, sizeof *c);
	return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, c, &len);
}

int main(void) {
	alarm(30); /* a failure of the child is a wait that does not end */
	struct ucred c;
	/* a pair of sockets is of the process that made it */
	int sv[2];
	CHECK(1, socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	CHECK(2, peer(sv[0], &c) == 0 && c.pid == getpid() && c.uid == getuid() && c.gid == getgid());
	CHECK(3, c.uid == 0 && c.gid == 0); /* the guest is root, whoever the host's user is */

	/* only as much as the room is given for */
	socklen_t len = 4;
	memset(&c, 0xff, sizeof c);
	CHECK(4, getsockopt(sv[0], SOL_SOCKET, SO_PEERCRED, &c, &len) == 0 && len == 4 && c.pid == getpid() && c.uid == 0xffffffffu);
	len = 10; /* a word and a half */
	memset(&c, 0xff, sizeof c);
	CHECK(5, getsockopt(sv[0], SOL_SOCKET, SO_PEERCRED, &c, &len) == 0 && len == 10 && c.pid == getpid() && c.uid == 0);
	len = sizeof c;
	CHECK(6, getsockopt(sv[0], SOL_SOCKET, SO_PEERCRED, 0, &len) == -1 && errno == EFAULT);
	CHECK(7, getsockopt(sv[0], SOL_SOCKET, SO_TYPE, &c, &len) == 0); /* another option is the kernel's own */

	/* a connection: the one who connects is who the other end is told of, as the user it has become */
	int l = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	strcpy(a.sun_path, "/tmp/socks-peer");
	unlink(a.sun_path);
	CHECK(10, bind(l, (void *)&a, sizeof a) == 0 && chmod(a.sun_path, 0777) == 0 && listen(l, 1) == 0); /* the child is another user */
	pid_t child = fork();
	if (child == 0) {
		if (setresgid(2000, 2000, 2000) || setresuid(2000, 2000, 2000)) _exit(1);
		int s = socket(AF_UNIX, SOCK_STREAM, 0);
		if (connect(s, (void *)&a, sizeof a)) _exit(2);
		struct ucred mine;
		if (peer(s, &mine) || mine.pid != getppid() || mine.uid != 0) _exit(3); /* the server, who is root */
		char b;
		if (read(s, &b, 1) < 0) _exit(4);
		_exit(0);
	}
	int accepted = accept(l, 0, 0);
	CHECK(11, accepted >= 0 && peer(accepted, &c) == 0);
	CHECK(12, c.pid == child && c.uid == 2000 && c.gid == 2000);
	close(accepted);
	int status = 0;
	CHECK(13, waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	unlink(a.sun_path);
	return 0;
}
`

func TestSocksPeerOfASocket(t *testing.T) {
	runCGuestIn(t, simulation.Config{InMemory: true}, socksPeerGuest)
}
