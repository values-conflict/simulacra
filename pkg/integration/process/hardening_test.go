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
