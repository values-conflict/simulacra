//go:build linux && !posix_trap

package process_test

import (
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// What a read of a signalfd says of the task that sent a signal is the guest's number for it: a signal of a kill by a child, the end of a child, and a signal that the task sends itself (whose sender is the guest's own); a record that is of a signal the guest's process queued with its own ID is left as it was; and a read of any other descriptor is not looked at, whatever number it has.
func TestSignalfdSenders(t *testing.T) {
	runCGuestIn(t, simulation.Config{VirtualUID: 0, VirtualGID: 0}, `
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

int main(void) {
	sigset_t mask;
	sigemptyset(&mask);
	sigaddset(&mask, SIGUSR1);
	sigaddset(&mask, SIGUSR2);
	sigaddset(&mask, SIGCHLD);
	CHECK(1, sigprocmask(SIG_BLOCK, &mask, NULL) == 0);
	int sfd = signalfd(-1, &mask, SFD_CLOEXEC);
	CHECK(2, sfd >= 0);
	struct signalfd_siginfo info;

	/* a signal that a child sends with kill: it is the child's number, which is 2, and not the host's */
	pid_t child = fork();
	if (child == 0) {
		kill(getppid(), SIGUSR1);
		_exit(0);
	}
	CHECK(3, child == 2);
	CHECK(4, read(sfd, &info, sizeof info) == sizeof info && info.ssi_signo == SIGUSR1);
	CHECK(5, info.ssi_pid == (unsigned)child);

	/* the end of the child, which the kernel says by the host's number */
	CHECK(6, read(sfd, &info, sizeof info) == sizeof info && info.ssi_signo == SIGCHLD);
	CHECK(7, info.ssi_pid == (unsigned)child);
	int status;
	CHECK(8, waitpid(child, &status, 0) == child);

	/* a signal that the task sends itself, and one that another guest process queues with its own number, as a library does */
	CHECK(9, kill(getpid(), SIGUSR2) == 0);
	CHECK(10, read(sfd, &info, sizeof info) == sizeof info && info.ssi_signo == SIGUSR2 && info.ssi_pid == (unsigned)getpid());
	union sigval value = { .sival_int = 7 };
	CHECK(11, sigqueue(getpid(), SIGUSR1, value) == 0);
	CHECK(12, read(sfd, &info, sizeof info) == sizeof info && info.ssi_signo == SIGUSR1 && info.ssi_pid == (unsigned)getpid() && info.ssi_int == 7);

	/* two records in one read, and a read that is shorter than one */
	CHECK(13, kill(getpid(), SIGUSR1) == 0 && kill(getpid(), SIGUSR2) == 0);
	struct signalfd_siginfo two[2];
	ssize_t got = read(sfd, two, sizeof two);
	CHECK(14, got == sizeof two && two[0].ssi_pid == (unsigned)getpid() && two[1].ssi_pid == (unsigned)getpid());
	errno = 0;
	char few[16];
	CHECK(15, read(sfd, few, sizeof few) == -1 && errno == EINVAL);

	/* a call that fails makes no descriptor to note; the mask of one that there is can be changed, and what it reports is still the guest's */
	errno = 0;
	CHECK(18, signalfd(999, &mask, 0) == -1 && errno == EBADF);
	sigset_t only_usr2;
	sigemptyset(&only_usr2);
	sigaddset(&only_usr2, SIGUSR2);
	CHECK(19, signalfd(sfd, &only_usr2, 0) == sfd);
	CHECK(20, kill(getpid(), SIGUSR2) == 0 && read(sfd, &info, sizeof info) == sizeof info && info.ssi_signo == SIGUSR2 && info.ssi_pid == (unsigned)getpid());

	/* a pipe that has the number that a signalfd had is a pipe: what is read from it is what was written, whatever it looks like */
	close(sfd);
	int fds[2];
	CHECK(16, pipe(fds) == 0);
	unsigned char record[128], back[128];
	memset(record, 0x5a, sizeof record);
	CHECK(17, write(fds[1], record, sizeof record) == sizeof record && read(fds[0], back, sizeof back) == sizeof back && !memcmp(record, back, sizeof record));
	return 0;
}
`)
}
