//go:build linux && !posix_trap

package process_test

import "testing"

// The supervisor sets a task up to run calls of its own (the ones that give a guest a descriptor of a file of a tmpfs), and the kernel takes a signal as a task returns to user mode, which is after the supervisor has set the registers and before the instruction that uses them.  A handler that runs there makes syscalls of its own, and an rt_sigreturn that puts the registers back: none of them is the supervisor's call, and taking the sigreturn's exit stop for the exit of a connect once gave a guest EIO from open (found on the emulated arm64 machine, where a Go guest's preemption signals are common; here a thread sends them without pause).
const memSignalGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

static volatile sig_atomic_t seen;
static volatile sig_atomic_t stop;
static pthread_t victim;

static void handler(int sig) { seen++; }

static void *storm(void *arg) {
	while (!stop) {
		pthread_kill(victim, SIGUSR1);
		usleep(100);
	}
	return 0;
}

int main(void) {
	struct sigaction sa = { .sa_handler = handler, .sa_flags = SA_RESTART };
	CHECK(10, sigaction(SIGUSR1, &sa, 0) == 0);
	int fd = open("/mnt/f", O_CREAT | O_WRONLY, 0600);
	CHECK(11, fd >= 0 && write(fd, "x", 1) == 1 && close(fd) == 0);

	victim = pthread_self();
	pthread_t thread;
	CHECK(12, pthread_create(&thread, 0, storm, 0) == 0);
	int failed = 0;
	for (int i = 0; i < 300 && !failed; i++) {
		fd = open("/mnt/f", i % 2 ? O_RDONLY : O_RDONLY | O_CLOEXEC); // a file of the tree is opened by the kernel on a descriptor it is given
		char c = 0;
		if (fd < 0 || read(fd, &c, 1) != 1 || c != 'x' || close(fd) != 0) {
			fprintf(stderr, "open %d: fd %d, errno %d: %s\n", i, fd, errno, strerror(errno));
			failed = 1;
		}
	}
	stop = 1;
	pthread_join(thread, 0);
	CHECK(13, !failed);
	CHECK(14, seen > 0); // the test saw what it is about
	return 0;
}
`

func TestSignalDuringInjectedCalls(t *testing.T) { runCGuestIn(t, tmpfsConfig(), memSignalGuest) }
