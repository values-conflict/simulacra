/* what a program sees of the other processes and threads it names, waits for, signals and sets limits of: the calls that take a process or a group or a thread by number, with the numbers that are not any, and the flags of the waits.  The numbers of processes are not printed (they are the guest's own on simulacra), only what they say of each other.  The helpers are in common.h, which is put before this. */
#include <linux/capability.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>

#ifndef F_OWNER_TID
#define F_OWNER_TID 0
#define F_OWNER_PID 1
#define F_OWNER_PGRP 2
#endif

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
		printf("%s: signaled %d\n", label, WTERMSIG(status));
	} else {
		printf("%s: status %d\n", label, status);
	}
}

static long tid_of_caller(void) { return syscall(SYS_gettid); }

/* a child that stays until it is told to go (or is killed), and one that has already gone */
static pid_t waiting_child(int *release) {
	int p[2];
	if (pipe(p)) exit(2);
	pid_t c = fork();
	if (c == 0) {
		close(p[1]);
		char b;
		if (read(p[0], &b, 1) < 0) _exit(3);
		_exit(7);
	}
	close(p[0]);
	*release = p[1];
	return c;
}

static volatile sig_atomic_t got, got_value;
static void handler(int sig, siginfo_t *info, void *ctx) {
	got = sig;
	got_value = info->si_value.sival_int;
}

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	setvbuf(stdout, 0, _IONBF, 0); /* what was printed before a crash is kept */
	umask(022);
	mkdir(argv[1], 0755);
	if (chdir(argv[1]) < 0) {
		perror("chdir");
		return 2;
	}
	setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0});
	struct sigaction sa = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO | SA_RESTART};
	sigaction(SIGUSR1, &sa, 0);
	signal(SIGPIPE, SIG_IGN);

	/* the capabilities of a process, which are asked of it by number (0 is the caller) */
	{
		struct __user_cap_header_struct hdr = {_LINUX_CAPABILITY_VERSION_3, 0};
		struct __user_cap_data_struct data[2];
		T("capget-the-caller", syscall(SYS_capget, &hdr, data));
		hdr.pid = getpid();
		T("capget-by-the-pid", syscall(SYS_capget, &hdr, data));
		yes("capget-leaves-the-pid", hdr.pid == getpid());
		hdr.pid = 123456789;
		T("capget-no-such-process", syscall(SYS_capget, &hdr, data));
		hdr.pid = -1;
		T("capget-negative-process", syscall(SYS_capget, &hdr, data));
		hdr.pid = 0;
		hdr.version = 0;
		T("capget-no-version", syscall(SYS_capget, &hdr, data));
		printf("capget-version-it-wants: %#x\n", hdr.version);
		hdr.version = _LINUX_CAPABILITY_VERSION_3;
		T("capget-version-only", syscall(SYS_capget, &hdr, 0));
		T("capget-bad-header", syscall(SYS_capget, (void *)8, data));
		hdr.pid = getpid();
		syscall(SYS_capget, &hdr, data);
		T("capset-the-same", syscall(SYS_capset, &hdr, data));
		hdr.pid = 123456789;
		T("capset-another-process", syscall(SYS_capset, &hdr, data));
	}

	/* who a descriptor's signals are for */
	{
		int p[2];
		pipe(p);
		int fd = p[0];
		N("getown-none", syscall(SYS_fcntl, fd, F_GETOWN)); /* the C library asks F_GETOWN_EX for it, and the call is made by number */
		T("setown-the-process", fcntl(fd, F_SETOWN, getpid()));
		yes("getown-says-the-process", syscall(SYS_fcntl, fd, F_GETOWN) == getpid());
		T("setown-no-such-process", fcntl(fd, F_SETOWN, 123456789));
		struct f_owner_ex ex = {F_OWNER_TID, (pid_t)tid_of_caller()};
		T("setown-ex-the-thread", fcntl(fd, F_SETOWN_EX, &ex));
		memset(&ex, 0, sizeof ex);
		T("getown-ex", fcntl(fd, F_GETOWN_EX, &ex));
		yes("getown-ex-says-the-thread", ex.type == F_OWNER_TID && ex.pid == tid_of_caller());
		ex = (struct f_owner_ex){F_OWNER_PID, getpid()};
		T("setown-ex-the-process", fcntl(fd, F_SETOWN_EX, &ex));
		memset(&ex, 0, sizeof ex);
		T("getown-ex-after-the-process", fcntl(fd, F_GETOWN_EX, &ex));
		yes("getown-ex-says-the-process", ex.type == F_OWNER_PID && ex.pid == getpid());
		ex = (struct f_owner_ex){F_OWNER_TID, 123456789};
		T("setown-ex-no-such-thread", fcntl(fd, F_SETOWN_EX, &ex));
		ex = (struct f_owner_ex){99, getpid()};
		T("setown-ex-no-such-kind", fcntl(fd, F_SETOWN_EX, &ex));
		T("setown-ex-bad-address", fcntl(fd, F_SETOWN_EX, (void *)8));
		T("getown-ex-bad-address", fcntl(fd, F_GETOWN_EX, (void *)8));
		/* a group of processes is for the supervisor to answer for */
		ex = (struct f_owner_ex){F_OWNER_PGRP, getpgrp()};
		T("setown-ex-the-group", fcntl(fd, F_SETOWN_EX, &ex));
		T("setown-the-group", fcntl(fd, F_SETOWN, -getpgrp()));
		T("setown-none", fcntl(fd, F_SETOWN, 0));
		N("getown-after-none", syscall(SYS_fcntl, fd, F_GETOWN));
		memset(&ex, 0, sizeof ex);
		T("getown-ex-none", fcntl(fd, F_GETOWN_EX, &ex));
		yes("getown-ex-none-says-nobody", ex.pid == 0);
		close(p[0]);
		close(p[1]);
	}

	/* the lock that another process holds names it */
	{
		int fd = open("lockfile", O_CREAT | O_RDWR, 0644);
		struct flock fl = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 0};
		int ready[2], done[2];
		pipe(ready);
		pipe(done);
		pid_t c = fork();
		if (c == 0) {
			struct flock mine = fl;
			if (fcntl(fd, F_SETLK, &mine) < 0) _exit(1);
			write(ready[1], "r", 1);
			char b;
			read(done[0], &b, 1);
			_exit(0);
		}
		char b;
		read(ready[0], &b, 1);
		struct flock q = fl;
		T("getlk", fcntl(fd, F_GETLK, &q));
		yes("getlk-says-it-is-held", q.l_type == F_WRLCK);
		yes("getlk-names-the-holder", q.l_pid == c);
		q = fl;
		T("ofd-getlk", fcntl(fd, F_OFD_GETLK, &q));
		yes("ofd-getlk-says-it-is-held", q.l_type == F_WRLCK);
		yes("ofd-getlk-names-no-process", q.l_pid == -1 || q.l_pid == c);
		q = fl;
		T("getlk-bad-address", fcntl(fd, F_GETLK, (void *)8));
		q = fl;
		T("getlk-64-bit-offsets", fcntl(fd, 12, &q)); /* the command of a 32-bit task's wide offsets: a 64-bit one has no such */
		write(done[1], "x", 1);
		ended("holder", c);
		close(fd);
	}

	/* a timer says which thread it is for */
	{
		struct sigevent sev;
		timer_t timer;
		memset(&sev, 0, sizeof sev);
		sev.sigev_notify = SIGEV_SIGNAL;
		sev.sigev_signo = SIGUSR2;
		int raw_timer = -1;
		T("timer-with-no-event", syscall(SYS_timer_create, CLOCK_MONOTONIC, 0, &raw_timer)); /* the C library makes an event of its own for none */
		syscall(SYS_timer_delete, raw_timer);
		T("timer-for-a-signal", timer_create(CLOCK_MONOTONIC, &sev, &timer));
		timer_delete(timer);
		sev.sigev_notify = SIGEV_NONE;
		T("timer-for-nothing", timer_create(CLOCK_MONOTONIC, &sev, &timer));
		timer_delete(timer);
		sev.sigev_notify = SIGEV_THREAD_ID;
		sev.sigev_signo = SIGUSR2;
		sev._sigev_un._tid = tid_of_caller();
		T("timer-for-the-thread", timer_create(CLOCK_MONOTONIC, &sev, &timer));
		timer_delete(timer);
		sev._sigev_un._tid = 123456789;
		T("timer-for-no-such-thread", timer_create(CLOCK_MONOTONIC, &sev, &timer));
		sev._sigev_un._tid = 0;
		T("timer-for-thread-zero", timer_create(CLOCK_MONOTONIC, &sev, &timer));
		sev._sigev_un._tid = -1;
		T("timer-for-a-negative-thread", timer_create(CLOCK_MONOTONIC, &sev, &timer));
		int release;
		pid_t c = waiting_child(&release);
		sev._sigev_un._tid = c;
		T("timer-for-a-child", timer_create(CLOCK_MONOTONIC, &sev, &timer));
		T("timer-bad-event-address", syscall(SYS_timer_create, CLOCK_MONOTONIC, (void *)8, &timer));
		close(release);
		ended("timer-child", c);
	}

	/* waiting, by what is waited for and how */
	{
		N("wait-for-a-group-that-is-none", waitpid(-123456789, 0, 0));
		N("wait-for-the-lowest-number", waitpid(INT_MIN, 0, 0));
		siginfo_t info;
		T("waitid-no-children", waitid(P_ALL, 0, &info, WEXITED | WNOHANG));
		T("waitid-no-such-process", waitid(P_PID, 123456789, &info, WEXITED));
		T("waitid-no-such-group", waitid(P_PGID, 123456789, &info, WEXITED));
		T("waitid-no-such-kind", waitid(99, 0, &info, WEXITED));
		T("waitid-nothing-to-wait-for", waitid(P_ALL, 0, &info, 0));
		T("wait4-no-such-option", syscall(SYS_wait4, -1, 0, (int)0x80000000, 0));

		int release;
		pid_t c = waiting_child(&release);
		memset(&info, 1, sizeof info);
		T("waitid-nothing-yet", waitid(P_PID, c, &info, WEXITED | WNOHANG));
		yes("waitid-nothing-yet-says-no-process", info.si_pid == 0);
		N("wait-nothing-yet", waitpid(c, 0, WNOHANG));
		N("wait-for-the-clone-children", waitpid(c, 0, __WCLONE | WNOHANG));
		N("wait-for-all-the-children", waitpid(c, 0, __WALL | WNOHANG));
		T("waitid-all-nothing-yet", waitid(P_ALL, 0, &info, WEXITED | WNOHANG));
		write(release, "x", 1);
		close(release);
		memset(&info, 0, sizeof info);
		T("waitid-peek", waitid(P_PID, c, &info, WEXITED | WNOWAIT));
		yes("waitid-peek-names-it", info.si_pid == c && info.si_code == CLD_EXITED && info.si_status == 7 && info.si_signo == SIGCHLD);
		memset(&info, 0, sizeof info);
		T("waitid-reap", waitid(P_PID, c, &info, WEXITED));
		yes("waitid-reap-names-it", info.si_pid == c && info.si_code == CLD_EXITED && info.si_status == 7);
		T("waitid-reaped", waitid(P_PID, c, &info, WEXITED));
		/* a child that is gone, waited for by anyone, and by its group */
		c = fork();
		if (c == 0) {
			setpgid(0, 0);
			_exit(5);
		}
		struct timespec ts = {0, 100000000};
		nanosleep(&ts, 0);
		memset(&info, 0, sizeof info);
		T("waitid-its-group", waitid(P_PGID, c, &info, WEXITED));
		yes("waitid-its-group-names-it", info.si_pid == c && info.si_status == 5);
		c = fork();
		if (c == 0) _exit(6);
		nanosleep(&ts, 0);
		memset(&info, 0, sizeof info);
		T("waitid-anyone", waitid(P_ALL, 0, &info, WEXITED));
		yes("waitid-anyone-names-it", info.si_pid == c && info.si_status == 6);
		/* the address of the answer is not one: the child is waited for all the same */
		c = fork();
		if (c == 0) _exit(0);
		nanosleep(&ts, 0);
		T("waitid-bad-address", waitid(P_PID, c, (siginfo_t *)8, WEXITED));
		T("waitid-bad-address-then-no-child", waitid(P_PID, c, &info, WEXITED));
		int status = 0;
		/* a child that is waited for with the numbers of its resources */
		c = fork();
		if (c == 0) _exit(2);
		struct rusage ru;
		yes("wait4-with-usage-names-it", wait4(c, &status, 0, &ru) == c);
		T("wait4-bad-status-address", wait4(-1, (int *)8, WNOHANG, 0));
	}

	/* signals, by whom they are for */
	{
		T("kill-the-group-with-no-signal", kill(0, 0));
		T("kill-the-group-bad-signal", kill(0, 65));
		T("kill-the-group-negative-signal", kill(0, -1));
		T("kill-the-lowest-number", kill(INT_MIN, 0));
		T("kill-no-such-group", kill(-123456789, 0));
		T("kill-no-such-group-bad-signal", kill(-123456789, 65));
		T("kill-no-such-process-bad-signal", kill(123456789, 65));
		int release;
		pid_t c = waiting_child(&release);
		T("kill-everyone", kill(-1, 0));
		T("kill-everyone-bad-signal", kill(-1, 65));
		T("kill-the-process-bad-signal", kill(c, 65));
		close(release);
		ended("kill-child", c);

		/* a group that a child leads */
		int ready[2];
		pipe(ready);
		c = fork();
		if (c == 0) {
			setpgid(0, 0);
			write(ready[1], "r", 1);
			pause();
			_exit(0);
		}
		char b;
		read(ready[0], &b, 1);
		T("kill-its-group-with-no-signal", kill(-c, 0));
		T("kill-its-group", kill(-c, SIGKILL));
		ended("kill-group-child", c);
		/* a group whose only member has gone and is not waited for yet */
		c = fork();
		if (c == 0) {
			setpgid(0, 0);
			_exit(0);
		}
		struct timespec ts = {0, 100000000};
		nanosleep(&ts, 0);
		T("kill-a-group-of-the-dead", kill(-c, 0));
		T("kill-the-dead", kill(c, 0));
		ended("kill-dead-child", c);
		T("kill-the-group-of-the-reaped", kill(-c, 0));

		/* a thread by number */
		T("tgkill-the-thread", syscall(SYS_tgkill, getpid(), tid_of_caller(), 0));
		T("tgkill-no-such-thread", syscall(SYS_tgkill, getpid(), 123456789, 0));
		T("tgkill-no-such-process", syscall(SYS_tgkill, 123456789, tid_of_caller(), 0));
		T("tgkill-negative-process", syscall(SYS_tgkill, -1, tid_of_caller(), 0));
		T("tgkill-negative-thread", syscall(SYS_tgkill, getpid(), -1, 0));
		T("tgkill-bad-signal", syscall(SYS_tgkill, getpid(), tid_of_caller(), 65));
		T("tkill-the-thread", syscall(SYS_tkill, tid_of_caller(), 0));
		T("tkill-no-such-thread", syscall(SYS_tkill, 123456789, 0));
		T("tkill-negative-thread", syscall(SYS_tkill, -1, 0));
		T("tkill-zero", syscall(SYS_tkill, 0, 0));
		got = 0;
		T("tgkill-with-a-signal", syscall(SYS_tgkill, getpid(), tid_of_caller(), SIGUSR1));
		yes("tgkill-delivered", got == SIGUSR1);

		/* a signal with a value, by the number of a process or a thread */
		got = got_value = 0;
		union sigval v = {.sival_int = 42};
		T("sigqueue-the-process", sigqueue(getpid(), SIGUSR1, v));
		yes("sigqueue-delivered-with-its-value", got == SIGUSR1 && got_value == 42);
		T("sigqueue-no-such-process", sigqueue(123456789, SIGUSR1, v));
		siginfo_t info;
		memset(&info, 0, sizeof info);
		info.si_signo = SIGUSR1;
		info.si_code = SI_QUEUE;
		info.si_value.sival_int = 43;
		got = got_value = 0;
		T("rt-sigqueueinfo", syscall(SYS_rt_sigqueueinfo, getpid(), SIGUSR1, &info));
		yes("rt-sigqueueinfo-delivered-with-its-value", got == SIGUSR1 && got_value == 43);
		T("rt-tgsigqueueinfo", syscall(SYS_rt_tgsigqueueinfo, getpid(), tid_of_caller(), SIGUSR1, &info));
		T("rt-tgsigqueueinfo-no-such-thread", syscall(SYS_rt_tgsigqueueinfo, getpid(), 123456789, SIGUSR1, &info));
		T("rt-sigqueueinfo-bad-address", syscall(SYS_rt_sigqueueinfo, getpid(), SIGUSR1, (void *)8));
		info.si_code = SI_USER;
		T("rt-sigqueueinfo-as-a-signal-of-kill", syscall(SYS_rt_sigqueueinfo, getpid(), SIGUSR1, &info));
	}

	/* the limits of a process, by its number or its own */
	{
		struct rlimit rl;
		T("getrlimit-no-such-resource", syscall(SYS_getrlimit, 16, &rl));
		T("getrlimit-negative-resource", syscall(SYS_getrlimit, -1, &rl));
		T("setrlimit-no-such-resource", syscall(SYS_setrlimit, 16, &rl));
		T("getrlimit-bad-address", syscall(SYS_getrlimit, RLIMIT_NOFILE, (void *)8));
		getrlimit(RLIMIT_NOFILE, &rl);
		unsigned long words[2]; /* the kernel's own struct rlimit, which is two words of the ABI's width */
		T("getrlimit-by-number", syscall(SYS_getrlimit, RLIMIT_NOFILE, words));
		T("setrlimit-by-number", syscall(SYS_setrlimit, RLIMIT_NOFILE, words));
		T("setrlimit-bad-address", syscall(SYS_setrlimit, RLIMIT_NOFILE, (void *)8));
		T("prlimit-no-such-resource", prlimit(0, 16, 0, &rl));
		T("prlimit-no-such-process", prlimit(123456789, RLIMIT_NOFILE, 0, &rl));
		getrlimit(RLIMIT_NOFILE, &rl);
		struct rlimit backwards = {rl.rlim_max, rl.rlim_max > 3 ? 3 : 0};
		T("setrlimit-soft-above-hard", setrlimit(RLIMIT_NOFILE, &backwards));
		T("prlimit-soft-above-hard", prlimit(0, RLIMIT_NOFILE, &backwards, 0));
		struct rlimit old;
		T("prlimit-get-the-caller", prlimit(0, RLIMIT_NOFILE, 0, &old));
		T("prlimit-get-by-the-pid", prlimit(getpid(), RLIMIT_NOFILE, 0, &old));
		T("prlimit-bad-new-address", prlimit(0, RLIMIT_NOFILE, (void *)8, 0));
		T("prlimit-bad-old-address", prlimit(0, RLIMIT_NOFILE, 0, (void *)8));
		/* a child's own, which a parent may read and lower */
		int release;
		pid_t c = waiting_child(&release);
		T("prlimit-get-of-a-child", prlimit(c, RLIMIT_NOFILE, 0, &old));
		struct rlimit lower = {40, old.rlim_max};
		T("prlimit-lower-of-a-child", prlimit(c, RLIMIT_NOFILE, &lower, &old));
		T("prlimit-read-what-was-lowered", prlimit(c, RLIMIT_NOFILE, 0, &old));
		printf("prlimit-child-soft-after: %ld\n", (long)old.rlim_cur);
		getrlimit(RLIMIT_NOFILE, &old);
		printf("prlimit-own-soft-unchanged: %d\n", old.rlim_cur != 40);
		struct rlimit above = {old.rlim_max == RLIM_INFINITY ? 40 : old.rlim_max, old.rlim_max == RLIM_INFINITY ? RLIM_INFINITY - 1 : old.rlim_max + 1};
		T("prlimit-raise-a-childs-hard", prlimit(c, RLIMIT_NOFILE, &above, 0));
		close(release);
		ended("prlimit-child", c);
		T("prlimit-of-the-reaped", prlimit(c, RLIMIT_NOFILE, 0, &old));
		/* a limit that is only the supervisor's to keep, which is raised past the hard one as another is */
		getrlimit(RLIMIT_NPROC, &old);
		struct rlimit nproc = {old.rlim_max == RLIM_INFINITY ? 100000 : old.rlim_max, old.rlim_max == RLIM_INFINITY ? 100000 : old.rlim_max};
		T("setrlimit-nproc-lower", setrlimit(RLIMIT_NPROC, &nproc));
		nproc.rlim_max++;
		T("setrlimit-nproc-raise-the-hard-limit", setrlimit(RLIMIT_NPROC, &nproc));
		getrlimit(RLIMIT_STACK, &old);
		yes("stack-limit-is-one", old.rlim_cur > 0);
		struct rlimit stack = {old.rlim_cur == RLIM_INFINITY ? 1 << 20 : old.rlim_cur / 2, old.rlim_max};
		T("setrlimit-stack-lower", setrlimit(RLIMIT_STACK, &stack));
		getrlimit(RLIMIT_STACK, &old);
		yes("stack-limit-went-down", old.rlim_cur == stack.rlim_cur);
	}
	return 0;
}
