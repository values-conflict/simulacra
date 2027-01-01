//go:build linux && !posix_trap

package process_test

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// A guest that asks for a child its tracer will not see still gets one that is supervised: the child's own view of its PID is the virtual one, and so is what the parent is told.  Unsupervised, both would be host PIDs.
func TestCloneUntracedChildIsStillSupervised(t *testing.T) {
	runCGuest(t, `
#define _GNU_SOURCE
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
	long child = syscall(SYS_clone, SIGCHLD | CLONE_UNTRACED, 0, 0, 0, 0);
	if (child == 0) {
		long self = syscall(SYS_getpid);
		_exit(self == 2 ? 0 : 10);
	}
	if (child != 2) { fprintf(stderr, "clone returned %ld, want virtual PID 2\n", child); return 11; }
	int status;
	if (waitpid(child, &status, 0) != child) return 12;
	if (!WIFEXITED(status) || WEXITSTATUS(status)) { fprintf(stderr, "child status %d: it saw a host PID\n", status); return 13; }
	return 0;
}
`)
}

// The guest starts with the umask simulacra was started with, not the supervisor's own 0, so that what it creates is not writable by everyone.  TestMain starts this process with 027.  On Phase 1's tree the guest could create a file and the test checked its mode (0640, where 0000 would have made it 0666); from Phase 2 the tree refuses creation, so this checks the umask itself, and Phase 4 brings back a test of what the umask does to a created file.
func TestGuestStartsWithTheStartupUmask(t *testing.T) {
	runCGuest(t, `
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
	mode_t mask = umask(0);
	umask(mask);
	if (mask != 027) { fprintf(stderr, "umask is %04o, want 0027\n", mask); return 10; }
	return 0;
}
`)
}

// Process groups and sessions are named by the ID of their leader, which is a host PID to the kernel.  The guest started in the supervisor's group, which no guest leads, so it reads as the initial process's, as a container's init leads its own; groups the guest makes are named by their leader's virtual PID, and an ID that names no task is ESRCH.  Pass-through would answer the first with the host's group and the second with a stranger's.
func TestProcessGroupAndSessionIDsAreVirtual(t *testing.T) {
	runCGuest(t, `
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static int fail(const char *what, long got) { fprintf(stderr, "%s: %ld\n", what, got); return 1; }

int main(void) {
	pid_t self = getpid();
	if (self != 1) return fail("getpid", self);
	if (getpgrp() != 1) return fail("getpgrp", getpgrp());
	if (getpgid(0) != 1) return fail("getpgid(0)", getpgid(0));
	if (getpgid(self) != 1) return fail("getpgid(self)", getpgid(self));
	if (getsid(0) != 1) return fail("getsid(0)", getsid(0));
	if (getsid(self) != 1) return fail("getsid(self)", getsid(self));

	errno = 0;
	if (getpgid(4242) != -1 || errno != ESRCH) return fail("getpgid of no task", errno);
	errno = 0;
	if (getsid(4242) != -1 || errno != ESRCH) return fail("getsid of no task", errno);

	pid_t child = fork();
	if (child == 0) { pause(); _exit(0); }
	if (getpgid(child) != 1) return fail("a child shares its parent's group", getpgid(child));
	if (setpgid(child, child) != 0) return fail("setpgid(child, child)", errno);
	if (getpgid(child) != child) return fail("getpgid after setpgid", getpgid(child));
	/* a shell signals and waits for a job by the group ID it was given */
	if (kill(-child, SIGKILL)) return fail("kill(-group)", errno);
	siginfo_t info;
	if (waitid(P_PGID, child, &info, WEXITED) != 0 || info.si_pid != child || info.si_status != SIGKILL) return fail("waitid(P_PGID)", info.si_pid);

	pid_t second = fork();
	if (second == 0) { pause(); _exit(0); }
	if (setpgid(second, second)) return fail("setpgid(second)", errno);
	if (killpg(second, SIGKILL)) return fail("killpg", errno);
	int status;
	if (waitpid(-second, &status, 0) != second || !WIFSIGNALED(status)) return fail("waitpid(-group)", errno);
	errno = 0;
	if (kill(-4242, SIGKILL) != -1 || errno != ESRCH) return fail("kill of no group", errno);

	pid_t leader = fork();
	if (leader == 0) { pid_t s = setsid(); _exit(s == getpid() && getsid(0) == s && getpgrp() == s ? 0 : 20); }
	if (waitpid(leader, &status, 0) != leader || !WIFEXITED(status) || WEXITSTATUS(status)) return fail("setsid in a child", status);
	return 0;
}
`)
}

// Every way a guest can get a SIGTRAP reaches its handler: kill, raise (tgkill), sigqueue, and executing int3.  Each has a different si_code, and only some of them were delivered.
func TestSIGTRAPReachesTheGuest(t *testing.T) {
	runCGuest(t, `
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

static volatile int count, sender = -1;
static void handler(int sig, siginfo_t *info, void *context) {
	count++;
	sender = info->si_pid;
#if defined(__aarch64__)
	/* the signal of a breakpoint instruction leaves the program counter on it, so returning would run it again */
	if (info->si_code == TRAP_BRKPT) ((ucontext_t *)context)->uc_mcontext.pc += 4;
#endif
}

int main(void) {
	struct sigaction sa = { .sa_sigaction = handler, .sa_flags = SA_SIGINFO };
	sigaction(SIGTRAP, &sa, 0);

	kill(getpid(), SIGTRAP);
	if (count != 1) { fprintf(stderr, "after kill: %d handled\n", count); return 10; }
	raise(SIGTRAP);
	if (count != 2) { fprintf(stderr, "after raise: %d handled\n", count); return 11; }
	union sigval value = { .sival_int = 7 };
	sigqueue(getpid(), SIGTRAP, value);
	if (count != 3) { fprintf(stderr, "after sigqueue: %d handled\n", count); return 12; }
	if (sender != getpid()) { fprintf(stderr, "sender %d, want %d\n", sender, getpid()); return 13; }
#if defined(__x86_64__) || defined(__i386__)
	__asm__ volatile("int3");
#elif defined(__aarch64__)
	__asm__ volatile("brk #0");
#endif
	if (count != 4) { fprintf(stderr, "after the breakpoint instruction: %d handled\n", count); return 14; }
	return 0;
}
`)
}

// A timer that signals a thread names it by its thread ID, which the guest knows as a virtual one: SIGEV_THREAD_ID directly, and SIGEV_THREAD through the C library's helper thread.  An ID that is no thread of the caller's is EINVAL.
func TestTimersSignalTheThreadsTheyName(t *testing.T) {
	runCGuest(t, `
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static volatile int thread_fired, signal_fired;
static void callback(union sigval value) { thread_fired = value.sival_int; }
static void handler(int sig) { signal_fired = 1; }

static int arm(timer_t timer) {
	struct itimerspec in = { .it_value = { .tv_nsec = 1000000 } };
	return timer_settime(timer, 0, &in, 0);
}

int main(void) {
	struct sigevent thread = { .sigev_notify = SIGEV_THREAD, .sigev_notify_function = callback, .sigev_value.sival_int = 42 };
	timer_t timer;
	if (timer_create(CLOCK_MONOTONIC, &thread, &timer)) { perror("timer_create(SIGEV_THREAD)"); return 10; }
	arm(timer);
	for (int i = 0; i < 300 && !thread_fired; i++) usleep(10000);
	if (thread_fired != 42) { fprintf(stderr, "SIGEV_THREAD callback ran %d\n", thread_fired); return 11; }

	signal(SIGUSR1, handler);
	struct sigevent named = { .sigev_notify = SIGEV_THREAD_ID, .sigev_signo = SIGUSR1 };
	named._sigev_un._tid = syscall(SYS_gettid);
	if (timer_create(CLOCK_MONOTONIC, &named, &timer)) { perror("timer_create(SIGEV_THREAD_ID)"); return 12; }
	arm(timer);
	for (int i = 0; i < 300 && !signal_fired; i++) usleep(10000);
	if (!signal_fired) { fprintf(stderr, "SIGEV_THREAD_ID signal never arrived\n"); return 13; }

	named._sigev_un._tid = 4242;
	errno = 0;
	if (timer_create(CLOCK_MONOTONIC, &named, &timer) != -1 || errno != EINVAL) { fprintf(stderr, "no such thread: errno %d\n", errno); return 14; }
	return 0;
}
`)
}

// A guest cannot write the supervisor's memory through /proc.  The supervisor's PID is not in the guest's /proc at all (the guest's PID namespace has the guest's own tasks, and its parent's ID reads as none); and where the guest is given the host's numbers, and the kernel's ptrace scope lets a same-user process in (Yama 0), its /proc/PID/mem was open to a read-write open.
func TestGuestCannotOpenTheSupervisorsMemory(t *testing.T) {
	const program = `
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
	FILE *status = fopen("/proc/self/status", "r");
	char line[256];
	int parent = -1;
	while (status && fgets(line, sizeof line, status))
		if (sscanf(line, "PPid: %d", &parent) == 1) break;
	if (HOSTNUMBERS ? parent <= 1 : parent != 0) { fprintf(stderr, "PPid %d in /proc/self/status\n", parent); return 10; }

	char path[64];
	snprintf(path, sizeof path, "/proc/%d/mem", SUPERVISOR);
	int fd = open(path, O_RDWR);
	if (fd >= 0) { fprintf(stderr, "opened %s read-write\n", path); return 11; }
	if (HOSTNUMBERS ? errno != EACCES && errno != EPERM && errno != EROFS : errno != ENOENT) { fprintf(stderr, "open %s: %s\n", path, strerror(errno)); return 12; } /* a tree that takes no write-open, or one with no such task */
	return 0;
}
`
	source := func(hostNumbers int) string {
		return strings.NewReplacer("SUPERVISOR", fmt.Sprint(os.Getpid()), "HOSTNUMBERS", fmt.Sprint(hostNumbers)).Replace(program)
	}
	t.Run("own numbers", func(t *testing.T) {
		runCGuest(t, source(0))
	})
	t.Run("host numbers", func(t *testing.T) {
		if scope, err := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope"); err == nil && strings.TrimSpace(string(scope)) != "0" {
			t.Skip("the kernel's ptrace scope already keeps a guest out of its ancestor; there is nothing for this test to show")
		}
		runCGuestIn(t, simulation.Config{PIDHost: true}, source(1))
	})
}

// The supervisor raises its own open-file limit and gives the guest back the one it started with, so a guest sees what a program started in the same place would: here the 1024 that TestMain set before Bootstrap, not the raised million.
func TestGuestSeesTheOpenFileLimitSimulacraStartedWith(t *testing.T) {
	if startupNofile.Max < testNofileSoft {
		t.Skip("the hard limit is below what the test starts from")
	}
	runCGuest(t, fmt.Sprintf(`
#include <fcntl.h>
#include <stdio.h>
#include <sys/resource.h>

int main(void) {
	struct rlimit limit;
	if (getrlimit(RLIMIT_NOFILE, &limit)) return 10;
	if (limit.rlim_cur != %d) { fprintf(stderr, "soft limit %%lu, want %d\n", (unsigned long)limit.rlim_cur); return 11; }
	if (limit.rlim_max != %d) { fprintf(stderr, "hard limit %%lu, want %d\n", (unsigned long)limit.rlim_max); return 12; }
	/* what getrlimit says is the supervisor's record; the kernel enforces the real limit, which must have been given back as well */
	if (fcntl(0, F_DUPFD, 2 * %d) >= 0) { fprintf(stderr, "a descriptor above the soft limit was allowed\n"); return 13; }
	return 0;
}
`, testNofileSoft, testNofileSoft, startupNofile.Max, startupNofile.Max, testNofileSoft))
}

// vfork suspends the parent until the child execs, and the child shares its memory: with the supervisor following both, the parent is told the virtual PID, a failed exec leaves the child where it was, and the image that does exec is a supervised one (its shell sees PID 2).
func TestVforkThenExecIsSupervised(t *testing.T) {
	runCGuest(t, `
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
	pid_t child = vfork();
	if (child == 0) {
		execl("/no/such/program", "program", (char *)0); /* fails: the child is still the same supervised process */
		execl("/bin/sh", "sh", "-c", "[ $$ = 2 ]", (char *)0);
		_exit(127);
	}
	if (child != 2) { fprintf(stderr, "vfork returned %d, want virtual PID 2\n", child); return 10; }
	int status;
	if (waitpid(child, &status, 0) != child) return 11;
	if (!WIFEXITED(status) || WEXITSTATUS(status)) { fprintf(stderr, "child status %d: the shell did not see PID 2\n", status); return 12; }
	return 0;
}
`)
}
