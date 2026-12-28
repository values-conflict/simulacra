/* What a process is told by the calls that set and get the flags of a process that the supervisor keeps for it (whether it may be dumped, whether it adopts the orphans of its descendants), and what the flag does: who a process is given for its parent when the parent is gone.  The helpers are in common.h, which is put before this. */
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>

static int subreaper(void) {
	int v = -1;
	if (prctl(PR_GET_CHILD_SUBREAPER, &v) < 0) return -errno;
	return v;
}

/* who adopts a grandchild whose parent is gone: the process that runs this, if it is a subreaper, or a process that is not it if it is not.  The grandchild says whether its new parent is this process. */
static void adoption(const char *label) {
	int fds[2];
	if (pipe(fds) < 0) return;
	fflush(stdout);
	pid_t me = getpid();
	pid_t child = fork();
	if (child == 0) {
		pid_t grandchild = fork();
		if (grandchild == 0) {
			pid_t parent = getppid();
			for (int i = 0; i < 4000 && getppid() == parent; i++) usleep(1000);
			char c = getppid() == me ? '1' : '0';
			if (write(fds[1], &c, 1) != 1) _exit(2);
			_exit(0);
		}
		_exit(0); /* the parent of the grandchild goes first */
	}
	close(fds[1]);
	waitpid(child, 0, 0);
	char c = '?';
	if (read(fds[0], &c, 1) != 1) c = '?';
	printf("%s: %c\n", label, c);
	close(fds[0]);
	while (waitpid(-1, 0, WNOHANG) > 0) {}
}

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	mkdir(argv[1], 0755);

	/* whether the process may be dumped: 0 and 1 are the values, and nothing else is */
	N("dumpable-at-start", prctl(PR_GET_DUMPABLE));
	T("dumpable-set-2", prctl(PR_SET_DUMPABLE, 2));
	T("dumpable-set-minus-1", prctl(PR_SET_DUMPABLE, -1));
	N("dumpable-after-the-refused", prctl(PR_GET_DUMPABLE));
	T("dumpable-set-0", prctl(PR_SET_DUMPABLE, 0));
	N("dumpable-after-0", prctl(PR_GET_DUMPABLE));
	T("dumpable-set-1", prctl(PR_SET_DUMPABLE, 1));
	N("dumpable-after-1", prctl(PR_GET_DUMPABLE));

	/* whether the process adopts the orphans of its descendants: it is the process's own, and a child is not given it */
	N("subreaper-at-start", subreaper());
	adoption("adopted-without-being-a-subreaper");
	T("subreaper-set", prctl(PR_SET_CHILD_SUBREAPER, 1));
	N("subreaper-after-set", subreaper());
	adoption("adopted-by-a-subreaper");
	T("subreaper-set-any-nonzero", prctl(PR_SET_CHILD_SUBREAPER, 7));
	N("subreaper-after-set-nonzero", subreaper());
	{
		int fds[2];
		if (pipe(fds) < 0) return 2;
		fflush(stdout);
		pid_t child = fork();
		if (child == 0) {
			char c = '0' + subreaper();
			if (write(fds[1], &c, 1) != 1) _exit(2);
			_exit(0);
		}
		char c = '?';
		if (read(fds[0], &c, 1) != 1) c = '?';
		printf("subreaper-in-a-child: %c\n", c);
		waitpid(child, 0, 0);
		close(fds[0]);
		close(fds[1]);
	}
	T("subreaper-clear", prctl(PR_SET_CHILD_SUBREAPER, 0));
	N("subreaper-after-clear", subreaper());
	adoption("adopted-after-the-flag-is-cleared");

	/* a process that is not the first one makes itself a subreaper: the kernel adopts for it, and the guest's tree has to say as much */
	fflush(stdout);
	pid_t child = fork();
	if (child == 0) {
		prctl(PR_SET_CHILD_SUBREAPER, 1);
		adoption("adopted-by-a-subreaper-that-is-not-the-first-process");
		fflush(stdout);
		_exit(0);
	}
	waitpid(child, 0, 0);
	return 0;
}
