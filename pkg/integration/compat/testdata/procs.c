/* what a program sees of processes, signals, pipes, sockets and the like: the numbers of processes are not printed (they are the guest's own on simulacra), only what they say of each other.  The helpers are in common.h, which is put before this. */
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <netinet/in.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>

static volatile sig_atomic_t got, got_code, got_pid_is_self;
static void handler(int sig, siginfo_t *info, void *ctx) {
	got = sig;
	got_code = info->si_code;
	got_pid_is_self = info->si_pid == getpid();
}

static void yes(const char *label, int cond) { printf("%s: %s\n", label, cond ? "yes" : "no"); }

/* what became of a child: how it ended */
static void ended(const char *label, pid_t child) {
	int status = 0;
	pid_t r = waitpid(child, &status, 0);
	if (r != child) {
		printf("%s: waitpid %s\n", label, r < 0 ? errname(errno) : "returned another");
	} else if (WIFEXITED(status)) {
		printf("%s: exited %d\n", label, WEXITSTATUS(status));
	} else if (WIFSIGNALED(status)) {
		printf("%s: signaled %d%s\n", label, WTERMSIG(status), WCOREDUMP(status) ? " core" : "");
	} else {
		printf("%s: status %d\n", label, status);
	}
}

static void *thread_main(void *arg) {
	*(long *)arg = syscall(SYS_gettid);
	return 0;
}

int main(int argc, char **argv) {
	char buf[64];
	setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0}); /* a child that aborts leaves no file in the directory of the test */
	struct sigaction sa = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO | SA_RESTART};
	sigaction(SIGUSR1, &sa, 0);
	signal(SIGPIPE, SIG_IGN);

	/* who the process is */
	yes("pid-positive", getpid() > 0);
	yes("ppid-positive", getppid() > 0);
	yes("tid-is-pid", syscall(SYS_gettid) == getpid());
	yes("pgrp-is-an-id", getpgrp() > 0);
	yes("getuid-is-the-user", getuid() == (uid_t)atoi(argc > 2 ? argv[2] : "-1") || argc < 3);

	/* children, and what is made of them */
	{
		pid_t c = fork();
		if (c == 0) _exit(getppid() > 0 ? 7 : 8);
		yes("fork-gave-a-pid", c > 0 && c != getpid());
		ended("child-exit-7", c);
		N("wait-with-no-children", waitpid(-1, 0, 0));
		N("wait-for-no-such-child", waitpid(123456789, 0, 0));
	}
	{
		pid_t c = fork();
		if (c == 0) {
			pause();
			_exit(0);
		}
		T("kill-child-alive", kill(c, 0));
		T("kill-child-sigkill", kill(c, SIGKILL));
		ended("child-killed", c);
		T("kill-child-after-reap", kill(c, 0));
	}
	{
		pid_t c = fork();
		if (c == 0) {
			signal(SIGABRT, SIG_DFL);
			abort();
		}
		ended("child-abort", c);
	}
	{
		pid_t c = fork();
		if (c == 0) {
			pid_t me = getpid();
			yes("child-ppid-is-parent", getppid() > 0);
			yes("child-pgrp-before-setsid", getpgrp() != me);
			yes("child-setsid", setsid() == me);
			yes("child-is-session-leader", getsid(0) == me && getpgrp() == me);
			yes("child-setsid-again", setsid() == -1 && errno == EPERM);
			_exit(0);
		}
		ended("child-session", c);
	}
	{
		pid_t c = fork();
		if (c == 0) {
			pid_t me = getpid();
			T("child-setpgid-self", setpgid(0, 0));
			yes("child-pgrp-is-pid", getpgrp() == me && getpgid(0) == me);
			T("setpgid-of-no-one", setpgid(123456789, 0));
			_exit(0);
		}
		ended("child-pgrp", c);
	}
	{
		pid_t c = fork();
		if (c == 0) {
			char *const args[] = {"/bin/sh", "-c", "exit 3", 0};
			execv("/bin/sh", args);
			_exit(99);
		}
		ended("exec-sh", c);
	}
	{
		pid_t c = fork();
		if (c == 0) {
			execl("/nonexistent/program", "x", (char *)0);
			_exit(errno == ENOENT ? 10 : 11);
		}
		ended("exec-missing", c);
	}
	{
		pid_t c = fork();
		if (c == 0) {
			execl("/etc", "x", (char *)0);
			_exit(errno == EACCES ? 10 : 11);
		}
		ended("exec-directory", c);
	}
	{
		pid_t c = fork();
		if (c == 0) {
			execl("/etc/passwd", "x", (char *)0);
			_exit(errno == EACCES ? 10 : 11);
		}
		ended("exec-not-executable", c);
	}

	/* signals */
	got = 0;
	T("kill-self", kill(getpid(), SIGUSR1));
	printf("handler-ran: sig %d code %d from-self %d\n", got, got_code, got_pid_is_self);
	{
		sigset_t set, old, pending;
		sigemptyset(&set);
		sigaddset(&set, SIGUSR1);
		got = 0;
		T("block", sigprocmask(SIG_BLOCK, &set, &old));
		kill(getpid(), SIGUSR1);
		yes("blocked-not-delivered", got == 0);
		sigpending(&pending);
		yes("pending", sigismember(&pending, SIGUSR1));
		T("unblock", sigprocmask(SIG_UNBLOCK, &set, 0));
		yes("delivered-when-unblocked", got == SIGUSR1);
	}
	{
		sigset_t set;
		sigemptyset(&set);
		sigaddset(&set, SIGUSR1);
		struct timespec ts = {0, 100000000};
		sigprocmask(SIG_BLOCK, &set, 0);
		kill(getpid(), SIGUSR1);
		siginfo_t info;
		int sig = sigtimedwait(&set, &info, &ts);
		printf("sigtimedwait: sig %d code %d from-self %d\n", sig, sig > 0 ? info.si_code : 0, sig > 0 ? info.si_pid == getpid() : 0);
		sigprocmask(SIG_UNBLOCK, &set, 0);
		T("sigtimedwait-none", sigtimedwait(&set, &info, &ts));
	}
	{
		struct itimerval it = {{0, 0}, {0, 50000}};
		signal(SIGALRM, (void (*)(int))handler); /* only the number is looked at */
		struct sigaction al = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO};
		sigaction(SIGALRM, &al, 0);
		got = 0;
		setitimer(ITIMER_REAL, &it, 0);
		struct timespec ts = {2, 0}, rest = {0, 0};
		int r = nanosleep(&ts, &rest);
		printf("sleep-interrupted: %d errno %s, signal %d, time left %d\n", r, r < 0 ? errname(errno) : "-", got, rest.tv_sec >= 1);
	}
	T("kill-bad-signal", kill(getpid(), 65));
	T("kill-no-such-process", kill(123456789, 0));
	T("sigaction-sigkill", sigaction(SIGKILL, &sa, 0));
	{
		struct sigaction ign = {.sa_handler = SIG_IGN};
		T("sigaction-ignore", sigaction(SIGUSR2, &ign, 0));
		got = 0;
		kill(getpid(), SIGUSR2);
		yes("ignored", got == 0);
	}

	/* pipes */
	{
		int p[2];
		T("pipe", pipe(p));
		N("write-pipe", write(p[1], "abc", 3));
		struct pollfd pf = {p[0], POLLIN, 0};
		N("poll-readable", poll(&pf, 1, 0));
		printf("poll-revents: %d\n", pf.revents);
		N("read-pipe", read(p[0], buf, sizeof buf));
		fcntl(p[0], F_SETFL, O_NONBLOCK);
		N("read-empty-nonblocking", read(p[0], buf, 1));
		close(p[1]);
		N("read-eof", read(p[0], buf, 1));
		pf.revents = 0;
		poll(&pf, 1, 0);
		printf("poll-eof-revents: %d\n", pf.revents);
		close(p[0]);
		T("pipe-nonblock-cloexec", pipe2(p, O_NONBLOCK | O_CLOEXEC));
		printf("pipe-flags: %d %d\n", fcntl(p[0], F_GETFL) & O_NONBLOCK ? 1 : 0, fcntl(p[0], F_GETFD) & FD_CLOEXEC ? 1 : 0);
		close(p[0]);
		N("write-to-a-pipe-no-one-reads", write(p[1], "x", 1));
		close(p[1]);
	}

	/* descriptors */
	{
		int fd = dup(1);
		yes("dup", fd > 2);
		yes("dup2-same", dup2(fd, fd) == fd);
		N("dup2-bad", dup2(999, 10));
		int e = fcntl(fd, F_DUPFD_CLOEXEC, 20);
		yes("dupfd-at-least", e >= 20);
		printf("dupfd-cloexec: %d\n", fcntl(e, F_GETFD) & FD_CLOEXEC ? 1 : 0);
		N("close-twice", (close(e), close(e)));
		close(fd);
	}

	/* sockets */
	{
		int sv[2];
		T("socketpair", socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
		N("send", send(sv[0], "hello", 5, 0));
		N("recv", recv(sv[1], buf, sizeof buf, 0));
		shutdown(sv[0], SHUT_WR);
		N("recv-after-shutdown", recv(sv[1], buf, sizeof buf, 0));
		struct msghdr m = {0};
		char cbuf[CMSG_SPACE(sizeof(int))];
		struct iovec iov = {"x", 1};
		m.msg_iov = &iov;
		m.msg_iovlen = 1;
		m.msg_control = cbuf;
		m.msg_controllen = sizeof cbuf;
		struct cmsghdr *c = CMSG_FIRSTHDR(&m);
		c->cmsg_level = SOL_SOCKET;
		c->cmsg_type = SCM_RIGHTS;
		c->cmsg_len = CMSG_LEN(sizeof(int));
		int pass = 1;
		memcpy(CMSG_DATA(c), &pass, sizeof pass);
		int dg[2];
		socketpair(AF_UNIX, SOCK_DGRAM, 0, dg);
		N("send-a-descriptor", sendmsg(dg[0], &m, 0));
		struct msghdr r = {0};
		char data[8], rc[CMSG_SPACE(sizeof(int))];
		struct iovec riov = {data, sizeof data};
		r.msg_iov = &riov;
		r.msg_iovlen = 1;
		r.msg_control = rc;
		r.msg_controllen = sizeof rc;
		N("recv-a-descriptor", recvmsg(dg[1], &r, 0));
		struct cmsghdr *rcm = CMSG_FIRSTHDR(&r);
		int got_fd = -1;
		if (rcm && rcm->cmsg_type == SCM_RIGHTS) memcpy(&got_fd, CMSG_DATA(rcm), sizeof got_fd);
		yes("descriptor-arrived", got_fd >= 0);
		struct sockaddr_un a = {.sun_family = AF_UNIX};
		strcpy(a.sun_path, "/nonexistent/socket");
		int s = socket(AF_UNIX, SOCK_STREAM, 0);
		T("connect-no-such-socket", connect(s, (struct sockaddr *)&a, sizeof a));
		close(s);
	}
	{
		int s = socket(AF_INET, SOCK_STREAM, 0);
		struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
		T("listen-bind", bind(s, (struct sockaddr *)&a, sizeof a));
		T("listen", listen(s, 1));
		socklen_t len = sizeof a;
		getsockname(s, (struct sockaddr *)&a, &len);
		int c = socket(AF_INET, SOCK_STREAM, 0);
		T("connect-loopback", connect(c, (struct sockaddr *)&a, sizeof a));
		int acc = accept(s, 0, 0);
		yes("accepted", acc >= 0);
		N("loopback-send", send(c, "ping", 4, 0));
		N("loopback-recv", recv(acc, buf, sizeof buf, 0));
		close(acc);
		close(c);
		close(s);
	}

	/* threads, names, limits */
	{
		pthread_t t;
		long tid = 0;
		pthread_create(&t, 0, thread_main, &tid);
		pthread_join(t, 0);
		yes("thread-has-its-own-tid", tid > 0 && tid != getpid());
		T("prctl-set-name", prctl(PR_SET_NAME, "compat-name"));
		prctl(PR_GET_NAME, buf);
		printf("prctl-name: %s\n", buf);
		struct rlimit rl;
		T("getrlimit", getrlimit(RLIMIT_NOFILE, &rl));
		struct rlimit lower = {rl.rlim_cur > 64 ? 64 : rl.rlim_cur, rl.rlim_max};
		T("setrlimit-lower", setrlimit(RLIMIT_NOFILE, &lower));
		getrlimit(RLIMIT_NOFILE, &rl);
		printf("rlimit-after: %ld\n", (long)rl.rlim_cur);
		struct rlimit higher = {rl.rlim_max, rl.rlim_max};
		higher.rlim_max = rl.rlim_max == RLIM_INFINITY ? RLIM_INFINITY - 1 : rl.rlim_max + 1;
		T("setrlimit-above-hard", setrlimit(RLIMIT_NOFILE, &higher));
		umask(027);
		printf("umask: %03o\n", (unsigned)umask(022));
		struct timespec a, b;
		clock_gettime(CLOCK_MONOTONIC, &a);
		struct timespec ts = {0, 20000000};
		nanosleep(&ts, 0);
		clock_gettime(CLOCK_MONOTONIC, &b);
		yes("time-moves-on", (b.tv_sec - a.tv_sec) * 1000000000L + (b.tv_nsec - a.tv_nsec) >= 20000000);

		/* a signalfd says who sent the signals: the child that killed, and the child that ended */
		sigset_t sfd_mask;
		sigemptyset(&sfd_mask);
		sigaddset(&sfd_mask, SIGUSR1);
		sigaddset(&sfd_mask, SIGCHLD);
		sigprocmask(SIG_BLOCK, &sfd_mask, NULL);
		int sfd = signalfd(-1, &sfd_mask, 0);
		struct signalfd_siginfo ssi;
		pid_t sender = fork();
		if (sender == 0) {
			kill(getppid(), SIGUSR1);
			_exit(0);
		}
		yes("signalfd-kill", sfd >= 0 && read(sfd, &ssi, sizeof ssi) == sizeof ssi && ssi.ssi_signo == SIGUSR1 && ssi.ssi_pid == (unsigned)sender);
		yes("signalfd-child-ended", read(sfd, &ssi, sizeof ssi) == sizeof ssi && ssi.ssi_signo == SIGCHLD && ssi.ssi_pid == (unsigned)sender);
		waitpid(sender, NULL, 0);
		close(sfd);
	}
	return 0;
}
