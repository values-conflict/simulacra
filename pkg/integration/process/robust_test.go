//go:build linux && !posix_trap

package process_test

import "testing"

// robustGuest kills the owner of a robust mutex every way an owner can go: a waiter must be told each time.
const robustGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static pthread_mutex_t *m;
static int failures;

static void reset(void) {
	pthread_mutexattr_t attr;
	pthread_mutexattr_init(&attr);
	pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST);
	pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED);
	m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	pthread_mutex_init(m, &attr);
}

static void owner_died(const char *how) {
	struct timespec deadline;
	clock_gettime(CLOCK_REALTIME, &deadline);
	deadline.tv_sec += 5;
	int err = pthread_mutex_timedlock(m, &deadline);
	if (err != EOWNERDEAD) {
		fprintf(stderr, "%s: %s, want EOWNERDEAD\n", how, err ? strerror(err) : "locked cleanly");
		failures++;
	}
}

static void *lock_and_return(void *arg) { pthread_mutex_lock(m); return 0; }
static void *lock_and_stay(void *arg) { pthread_mutex_lock(m); pause(); return 0; }
static void *lock_and_exec(void *arg) { pthread_mutex_lock(m); execl("/bin/true", "true", (char *)0); _exit(1); }

/* contended: the waiter is already asleep in the kernel when the owner goes */
static void *contend(void *arg) { owner_died("waiter asleep when the owner thread returned"); return 0; }
static void *hold_briefly(void *arg) { pthread_mutex_lock(m); usleep(200000); return 0; }

static void child_dies(const char *how, void (*die)(void)) {
	reset();
	pid_t child = fork();
	if (child == 0) die();
	waitpid(child, 0, 0);
	owner_died(how);
}

static void by_exit(void) { pthread_mutex_lock(m); _exit(0); }
static void by_exit_group(void) {
	pthread_t t;
	pthread_create(&t, 0, lock_and_stay, 0);
	usleep(100000);
	_exit(0);
}
static void by_abort(void) {
	struct rlimit none = {0, 0};
	setrlimit(RLIMIT_CORE, &none);
	pthread_mutex_lock(m);
	abort();
}
static void by_exec(void) { lock_and_exec(0); }
static int *recorded; /* shared: the thread ID of the owner that is about to exec */
static void *record_lock_and_exec(void *arg) { *recorded = gettid(); return lock_and_exec(arg); }
static void by_thread_exec(void) {
	pthread_t t;
	pthread_create(&t, 0, record_lock_and_exec, 0);
	pause();
}

int main(void) {
	pthread_t t, w;

	reset();
	pthread_create(&t, 0, lock_and_return, 0);
	pthread_join(t, 0);
	owner_died("thread returned");

	reset();
	pthread_create(&t, 0, hold_briefly, 0);
	usleep(50000);
	pthread_create(&w, 0, contend, 0);
	pthread_join(t, 0);
	pthread_join(w, 0);

	child_dies("process exited", by_exit);
	child_dies("exit_group with another thread holding it", by_exit_group);
	child_dies("process aborted", by_abort);
	child_dies("process called execve", by_exec);

	/* the kernel renames an exec'ing thread to the leader before releasing its locks, so even a real host leaves this one held, naming the old thread */
	recorded = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	reset();
	if (fork() == 0) by_thread_exec();
	wait(0);
	int owner = *(int *)m & 0x3fffffff; /* the lock word is the first member */
	if (owner != *recorded) {
		fprintf(stderr, "lock word after a second thread called execve names %d, want %d\n", owner, *recorded);
		failures++;
	}

	reset();
	pid_t child = fork();
	if (child == 0) { pthread_mutex_lock(m); pause(); }
	usleep(200000);
	kill(child, SIGKILL);
	waitpid(child, 0, 0);
	owner_died("process killed with SIGKILL");

	/* a failed execve releases nothing: the owner must still be able to unlock */
	reset();
	pthread_mutex_lock(m);
	execl("/nonexistent", "nonexistent", (char *)0);
	int err = pthread_mutex_unlock(m);
	if (err) {
		fprintf(stderr, "unlock after a failed execve: %s\n", strerror(err));
		failures++;
	}
	return failures != 0;
}
`

func TestRobustMutexes(t *testing.T) { runCGuest(t, robustGuest) }
