//go:build linux && !posix_trap

package process_test

import "testing"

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

// The guest starts with the umask simulacra was started with, not the supervisor's own 0, so that what it creates is not writable by everyone.  TestMain starts this process with 027.
func TestGuestStartsWithTheStartupUmask(t *testing.T) {
	runCGuest(t, `
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
	mode_t mask = umask(0);
	umask(mask);
	if (mask != 027) { fprintf(stderr, "umask is %04o, want 0027\n", mask); return 10; }

	char path[64];
	snprintf(path, sizeof path, "/tmp/sim-umask-%d", (int)getpid());
	int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0666);
	if (fd < 0) return 12;
	struct stat st;
	fstat(fd, &st);
	unlink(path);
	if ((st.st_mode & 0777) != 0640) { fprintf(stderr, "created with %04o, want 0640\n", st.st_mode & 0777); return 13; }
	return 0;
}
`)
}
