/* What a program is told when it opens for writing, or truncates, a file that a process runs (the kernel's ETXTBSY), and that it is told so no longer once that process has ended.  The program makes a copy of itself, and runs it.  The helpers (T, N, opn, ...) and the includes are in common.h, which the test puts before this. */
#include <sys/wait.h>

int main(int argc, char **argv) {
	char c = 0;
	if (argc < 2) return 2;
	if (argc > 2) { /* the copy: say that it runs, and run until it is let go */
		if (write(1, "r", 1) != 1) return 1;
		return read(0, &c, 1) < 0;
	}
	umask(022);
	mkdir(argv[1], 0755);
	if (chdir(argv[1]) < 0) {
		perror("chdir");
		return 2;
	}
	{
		char data[65536];
		int in = open("/proc/self/exe", O_RDONLY), out = open("copy", O_WRONLY | O_CREAT | O_TRUNC, 0755);
		if (in < 0 || out < 0) return 3;
		for (ssize_t n; (n = read(in, data, sizeof data)) > 0; )
			if (write(out, data, n) != n) return 4;
		close(in);
		close(out);
	}
	int up[2], down[2];
	if (pipe(up) < 0 || pipe(down) < 0) return 5;
	fflush(stdout);
	pid_t child = fork();
	if (child == 0) {
		dup2(down[0], 0);
		dup2(up[1], 1);
		close(up[0]);
		close(up[1]);
		close(down[0]);
		close(down[1]);
		execl("./copy", "./copy", argv[1], "child", (char *)0);
		_exit(127);
	}
	close(up[1]);
	close(down[0]);
	N("copy-runs", read(up[0], &c, 1));
	opn("busy-open-for-write", "copy", O_WRONLY, 0);
	opn("busy-open-for-read-and-write", "copy", O_RDWR, 0);
	opn("busy-open-append", "copy", O_WRONLY | O_APPEND, 0);
	opn("busy-open-for-read-with-truncate", "copy", O_RDONLY | O_TRUNC, 0);
	opn("busy-open-for-read", "copy", O_RDONLY, 0);
	T("busy-truncate", truncate("copy", 0));
	T("busy-chmod", chmod("copy", 0755));
	st("busy-stat", "copy");
	close(down[1]); /* let it go */
	int status = 0;
	N("copy-ended", waitpid(child, &status, 0) == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	opn("open-for-write-after-it-ended", "copy", O_WRONLY, 0);
	T("truncate-after-it-ended", truncate("copy", 0));
	st("copy-after", "copy");
	return 0;
}
