//go:build linux && !posix_trap

package process_test

import (
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// userPriorityGuest is virtual root with a child that is virtual user 2000, and selects tasks by user in the priority calls: only the guest's own tasks are of any user, and what a user may do to another's is the kernel's rule.
const userPriorityGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

#define IOPRIO_WHO_USER 3
#define PRIO(class, data) (((class) << 13) | (data))
static long ioprio_get(int which, int who) { return syscall(SYS_ioprio_get, which, who); }
static long ioprio_set(int which, int who, int value) { return syscall(SYS_ioprio_set, which, who, value); }

/* the nice value of a task, which -1 can be one of */
static int nice_of(int which, id_t who) { errno = 0; return getpriority(which, who); }

int main(void) {
	int ready[2];
	if (pipe(ready)) return 100;
	pid_t child = fork();
	if (child == 0) {
		if (setuid(2000)) _exit(1);
		write(ready[1], "r", 1);
		pause();
		_exit(0);
	}
	char c;
	CHECK(1, read(ready[0], &c, 1) == 1); /* the child is of user 2000 now */

	CHECK(2, nice_of(PRIO_USER, 0) == 0 && nice_of(PRIO_USER, 2000) == 0);
	CHECK(3, setpriority(PRIO_USER, 2000, 7) == 0);
	CHECK(4, nice_of(PRIO_PROCESS, child) == 7 && nice_of(PRIO_PROCESS, 0) == 0); /* the user's tasks, and no one else's */
	CHECK(5, nice_of(PRIO_USER, 2000) == 7 && nice_of(PRIO_USER, 0) == 0);
	CHECK(6, setpriority(PRIO_USER, 0, 3) == 0 && nice_of(PRIO_PROCESS, 0) == 3 && nice_of(PRIO_PROCESS, child) == 7); /* 0 is the caller's own user */
	CHECK(7, nice_of(PRIO_USER, 0) == 3);
	errno = 0;
	CHECK(8, setpriority(PRIO_USER, 4242, 1) == -1 && errno == ESRCH); /* nobody's tasks */
	errno = 0;
	CHECK(9, getpriority(PRIO_USER, 4242) == -1 && errno == ESRCH);
	CHECK(10, setpriority(PRIO_USER, 2000, 100) == 0 && nice_of(PRIO_PROCESS, child) == 19); /* as far as it goes */

	CHECK(20, ioprio_set(IOPRIO_WHO_USER, 2000, PRIO(2, 6)) == 0 && ioprio_get(IOPRIO_WHO_USER, 2000) == PRIO(2, 6));
	CHECK(21, ioprio_set(IOPRIO_WHO_USER, 0, PRIO(2, 1)) == 0 && ioprio_get(IOPRIO_WHO_USER, 0) == PRIO(2, 1));
	CHECK(22, ioprio_get(IOPRIO_WHO_USER, 2000) == PRIO(2, 6));
	errno = 0;
	CHECK(23, ioprio_get(IOPRIO_WHO_USER, 4242) == -1 && errno == ESRCH);

	/* a user who is not 2000 changes none of its tasks, though it would be the host's own */
	CHECK(30, setresuid(1000, 1000, 0) == 0);
	errno = 0;
	CHECK(31, setpriority(PRIO_USER, 2000, 9) == -1 && errno == EPERM);
	errno = 0;
	CHECK(32, ioprio_set(IOPRIO_WHO_USER, 2000, PRIO(2, 1)) == -1 && errno == EPERM);
	CHECK(33, nice_of(PRIO_PROCESS, child) == 19 && ioprio_get(IOPRIO_WHO_USER, 2000) == PRIO(2, 6));
	CHECK(34, setpriority(PRIO_USER, 1000, 4) == 0 && nice_of(PRIO_PROCESS, 0) == 4); /* its own, as of the real user ID it has now */
	errno = 0;
	CHECK(35, setpriority(PRIO_USER, 1000, 1) == -1 && errno == EACCES); /* and not to a priority above what it has */

	CHECK(40, setresuid(-1, 0, -1) == 0 && kill(child, SIGKILL) == 0);
	int status = 0;
	CHECK(41, waitpid(child, &status, 0) == child && WIFSIGNALED(status));
	return 0;
}
`

func TestUserPriority(t *testing.T) {
	runCGuestIn(t, simulation.Config{}, userPriorityGuest)
}
