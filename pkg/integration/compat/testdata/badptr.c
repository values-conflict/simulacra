/* What a program is told when it hands a call an address that is not its own, or a length that no buffer is: an address that nothing maps, a page that nothing may touch, a name that runs into one with no end before it, and a buffer with less room than the answer takes.  The supervisor reads and writes the program's memory itself for the calls that it serves, so each is to answer as the kernel does: EFAULT where the kernel touches the address, and what the kernel checks first (a descriptor that is not one, a name that is not there) where it does not get so far.  Each line is one call, and says what it answered.  */
#include <linux/futex.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>

/* A library that handles the address itself is killed by a bad one, where the kernel would have answered EFAULT: a 32-bit one converts the answer of a `stat` from a buffer of its own into the program's, and the times of `utimensat` from the program's into one of its own.  The call is then said to have been killed, and the ones after it go on, which they would not if the program had been (and a program that is killed says nothing of what is left). */
static sigjmp_buf killed;
static void kill_call(int sig) { siglongjmp(killed, 1); }
#undef T
#undef N
#define T(label, call) do { if (sigsetjmp(killed, 1)) { printf("%s: SIGSEGV\n", label); break; } errno = 0; long r_ = (long)(call); if (r_ < 0) printf("%s: %s\n", label, errname(errno)); else printf("%s: ok\n", label); } while (0)
#define N(label, call) do { if (sigsetjmp(killed, 1)) { printf("%s: SIGSEGV\n", label); break; } errno = 0; long r_ = (long)(call); if (r_ < 0) printf("%s: %s\n", label, errname(errno)); else printf("%s: %ld\n", label, r_); } while (0)

/* The calls that the host does not answer for itself are left out: a filter in front of the kernel (a container's profile is one) answers EPERM before the kernel has looked at an address of the call, where the supervisor has none, and answers as the kernel does.  They are named in the second argument, with a comma before and after each. */
static const char *left_out = "";
static int asked(const char *call) {
	char name[32];
	snprintf(name, sizeof name, ",%s,", call);
	return strstr(left_out, name) == NULL;
}

/* a name that is not the program's: one that nothing maps, one in a page that nothing may touch, and one at the end of a page with no end of its own before the page that follows */
static char *addr[3];
static const char *an[3] = {"bad", "none", "edge"};
/* each call has the name as it was first made: a call that fails to write an answer into the readable bytes of the last has written what it could of it, as the kernel does, and a later name would be that */
#define P(name, expr) do { for (int i_ = 0; i_ < 3; i_++) { memcpy(addr[2], "abcd", 4); char *p = addr[i_]; char l_[64]; snprintf(l_, sizeof l_, "%s-%s", name, an[i_]); T(l_, expr); } } while (0)

/* the calls whose library form is not the kernel's on a 32-bit machine, which convert between the two with a buffer of their own: the kernel's, with the address that was given, is what the supervisor is asked */
#ifdef SYS_fstatat64
#define K_FSTATAT(dir, path, buf, flags) syscall(SYS_fstatat64, dir, path, buf, flags)
#define K_FSTAT(fd, buf) syscall(SYS_fstat64, fd, buf)
#else
#define K_FSTATAT(dir, path, buf, flags) syscall(SYS_newfstatat, dir, path, buf, flags)
#define K_FSTAT(fd, buf) syscall(SYS_fstat, fd, buf)
#endif
#ifdef SYS_utimensat_time64
#define K_UTIMENSAT(dir, path, times, flags) syscall(SYS_utimensat_time64, dir, path, times, flags)
#else
#define K_UTIMENSAT(dir, path, times, flags) syscall(SYS_utimensat, dir, path, times, flags)
#endif

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	if (argc > 2) left_out = argv[2];
	setvbuf(stdout, NULL, _IOLBF, 0); /* a line is out before the call after it, and a child that is forked has none of its own to flush */
	signal(SIGPIPE, SIG_IGN);
	signal(SIGSEGV, kill_call);
	signal(SIGBUS, kill_call);
	umask(022);
	mkdir(argv[1], 0755);
	if (chdir(argv[1]) < 0) {
		perror("chdir");
		return 2;
	}
	long pg = sysconf(_SC_PAGESIZE);
	char *two = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	mprotect(two + pg, pg, PROT_NONE);
	char *none = mmap(NULL, pg, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	char *edge = two + pg - 4;  /* four bytes of name, and then the page that nothing may touch */
	memcpy(edge, "abcd", 4);
	char *room = two + pg - 8; /* eight bytes of room for an answer */
	char *bad = (char *)1;
	addr[0] = bad;
	addr[1] = none;
	addr[2] = edge;
	char buf[4096];
	struct stat sb;
	memset(buf, 0, sizeof buf);

	put("a", "hello");
	symlink("a", "l");
	mkdir("d", 0755);
	int f = open("a", O_RDWR);
	int dfd = open(".", O_RDONLY | O_DIRECTORY);
	int sock = socket(AF_UNIX, SOCK_STREAM, 0);
	int ifd = inotify_init1(0);

	/* names, by every call that takes one */
	P("open", open(p, O_RDONLY));
	P("open-creat", open(p, O_CREAT | O_WRONLY, 0600));
	P("creat", creat(p, 0600));
	P("openat", openat(AT_FDCWD, p, O_RDONLY));
	P("openat-dirfd", openat(dfd, p, O_RDONLY));
	P("openat-notdir", openat(f, p, O_RDONLY));
	P("stat", stat(p, &sb));
	P("lstat", lstat(p, &sb));
	P("fstatat", fstatat(AT_FDCWD, p, &sb, AT_SYMLINK_NOFOLLOW));
	P("fstatat-dirfd", fstatat(dfd, p, &sb, 0));
	P("statx", syscall(SYS_statx, AT_FDCWD, p, 0, 0xfff, buf));
	P("access", access(p, F_OK));
	P("faccessat", faccessat(AT_FDCWD, p, F_OK, 0));
	P("faccessat-flags", faccessat(AT_FDCWD, p, F_OK, AT_EACCESS));
	P("readlink", readlink(p, buf, sizeof buf));
	P("readlinkat", readlinkat(AT_FDCWD, p, buf, sizeof buf));
	P("chdir", chdir(p));
	if (asked("chroot")) P("chroot", chroot(p));
	P("truncate", truncate(p, 0));
	P("statfs", statfs(p, (struct statfs *)buf));
	P("mkdir", mkdir(p, 0755));
	P("mkdirat", mkdirat(AT_FDCWD, p, 0755));
	P("rmdir", rmdir(p));
	P("unlink", unlink(p));
	P("unlinkat", unlinkat(AT_FDCWD, p, 0));
	P("unlinkat-dir", unlinkat(AT_FDCWD, p, AT_REMOVEDIR));
	P("mknod", mknod(p, S_IFIFO | 0600, 0));
	P("mknodat", mknodat(AT_FDCWD, p, S_IFIFO | 0600, 0));
	P("chmod", chmod(p, 0600));
	P("fchmodat", fchmodat(AT_FDCWD, p, 0600, 0));
	P("chown", chown(p, -1, -1));
	P("lchown", lchown(p, -1, -1));
	P("fchownat", fchownat(AT_FDCWD, p, -1, -1, 0));
	P("rename-from", rename(p, "x"));
	P("rename-to", rename("a", p));
	P("renameat-from", renameat(AT_FDCWD, p, AT_FDCWD, "x"));
	P("renameat-to", renameat(AT_FDCWD, "a", AT_FDCWD, p));
	P("renameat2-from", syscall(SYS_renameat2, AT_FDCWD, p, AT_FDCWD, "x", 0));
	P("renameat2-to", syscall(SYS_renameat2, AT_FDCWD, "a", AT_FDCWD, p, 0));
	P("link-from", link(p, "x"));
	P("link-to", link("a", p));
	P("linkat-from", linkat(AT_FDCWD, p, AT_FDCWD, "x", 0));
	P("linkat-to", linkat(AT_FDCWD, "a", AT_FDCWD, p, 0));
	P("symlink-target", symlink(p, "x"));
	P("symlink-name", symlink("a", p));
	P("symlinkat-target", symlinkat(p, AT_FDCWD, "x"));
	P("symlinkat-name", symlinkat("a", AT_FDCWD, p));
	P("utimensat", utimensat(AT_FDCWD, p, NULL, 0));
	P("inotify-add-watch", inotify_add_watch(ifd, p, IN_ALL_EVENTS));
	P("execve", execve(p, argv, NULL));
	P("execveat", syscall(SYS_execveat, AT_FDCWD, p, argv, NULL, 0));
	if (asked("mount")) {
		P("mount-source", mount(p, "d", "tmpfs", 0, NULL));
		P("mount-target", mount("none", p, "tmpfs", 0, NULL));
		P("mount-type", mount("none", "d", p, 0, NULL));
	}
	if (asked("umount2")) P("umount2", umount2(p, 0));
	P("setxattr-path", setxattr(p, "user.x", "v", 1, 0));
	P("setxattr-name", setxattr("a", p, "v", 1, 0));
	P("setxattr-value", setxattr("a", "user.x", p, 100, 0)); /* more than the four bytes before the page that nothing may touch, so that none is set */
	P("lsetxattr-name", lsetxattr("l", p, "v", 1, 0));
	P("fsetxattr-name", fsetxattr(f, p, "v", 1, 0));
	P("getxattr-path", getxattr(p, "user.x", buf, sizeof buf));
	P("getxattr-name", getxattr("a", p, buf, sizeof buf));
	P("getxattr-buf", getxattr("a", "user.x", p, 10));
	P("lgetxattr-name", lgetxattr("l", p, buf, sizeof buf));
	P("fgetxattr-name", fgetxattr(f, p, buf, sizeof buf));
	P("listxattr-path", listxattr(p, buf, sizeof buf));
	P("listxattr-buf", listxattr("a", p, 10));
	P("removexattr-path", removexattr(p, "user.x"));
	P("removexattr-name", removexattr("a", p));
#ifdef SYS_utime
	P("utime", syscall(SYS_utime, p, NULL));
	P("utime-times", syscall(SYS_utime, "a", p));
#endif
#ifdef SYS_utimes
	P("utimes", syscall(SYS_utimes, p, NULL));
	P("utimes-times", syscall(SYS_utimes, "a", p));
#endif
#ifdef SYS_futimesat
	P("futimesat", syscall(SYS_futimesat, AT_FDCWD, p, NULL));
	P("futimesat-times", syscall(SYS_futimesat, AT_FDCWD, "a", p));
#endif
	P("utimensat-times", K_UTIMENSAT(AT_FDCWD, "a", p, 0));
#ifdef SYS_openat2
	P("openat2-how", syscall(SYS_openat2, AT_FDCWD, "a", p, 24));
	P("openat2-path", syscall(SYS_openat2, AT_FDCWD, p, buf, 24));
#endif
#ifdef SYS_faccessat2
	P("faccessat2", syscall(SYS_faccessat2, AT_FDCWD, p, F_OK, 0));
#endif

	/* where an answer goes */
	P("getcwd", getcwd(p, 100) == NULL ? -1 : 0);
	P("readlink-buf", readlink("l", p, 100));
	P("readlinkat-buf", readlinkat(AT_FDCWD, "l", p, 100));
	P("fstat-buf", K_FSTAT(f, p));
	P("stat-buf", K_FSTATAT(AT_FDCWD, "a", p, 0));
	P("lstat-buf", K_FSTATAT(AT_FDCWD, "l", p, AT_SYMLINK_NOFOLLOW));
	P("fstatat-buf", K_FSTATAT(AT_FDCWD, "a", p, 0));
	P("statx-buf", syscall(SYS_statx, AT_FDCWD, "a", 0, 0xfff, p));
	P("statx-fd-buf", syscall(SYS_statx, f, "", AT_EMPTY_PATH, 0xfff, p));
	P("statfs-buf", statfs("a", (struct statfs *)p));
	P("fstatfs-buf", fstatfs(f, (struct statfs *)p));
	P("getdents64-buf", syscall(SYS_getdents64, dfd, p, 1024));
#ifdef SYS_getdents
	P("getdents-buf", syscall(SYS_getdents, dfd, p, 1024));
#endif
	P("getrlimit-buf", getrlimit(RLIMIT_NOFILE, (struct rlimit *)p));
	P("setrlimit-buf", setrlimit(RLIMIT_NOFILE, (struct rlimit *)p));
	P("prlimit-new", prlimit(0, RLIMIT_NOFILE, (struct rlimit *)p, NULL));
	P("prlimit-old", prlimit(0, RLIMIT_NOFILE, NULL, (struct rlimit *)p));
	P("getresuid-buf", getresuid((uid_t *)p, (uid_t *)p, (uid_t *)p));
	P("getresgid-buf", getresgid((gid_t *)p, (gid_t *)p, (gid_t *)p));
	P("getgroups-buf", getgroups(64, (gid_t *)p) < 0 ? -1 : 0);
	P("capget", syscall(SYS_capget, p, p));
	P("capset", syscall(SYS_capset, p, p));
	P("rt_sigtimedwait", syscall(SYS_rt_sigtimedwait, p, NULL, NULL, 8));
	P("sched-setaffinity", syscall(SYS_sched_setaffinity, 0, 128, p));
	P("sched-getaffinity", syscall(SYS_sched_getaffinity, 0, 128, p));
	P("sched-setparam", syscall(SYS_sched_setparam, 0, p));
	P("sched-getparam", syscall(SYS_sched_getparam, 0, p));
	P("sched-setscheduler", syscall(SYS_sched_setscheduler, 0, SCHED_OTHER, p));
	P("sched-rr-get-interval", syscall(SYS_sched_rr_get_interval, 0, p));
	P("sched-setattr", syscall(SYS_sched_setattr, 0, p, 0));
	P("sched-getattr", syscall(SYS_sched_getattr, 0, p, 56, 0));
	P("get-robust-list", syscall(SYS_get_robust_list, 0, p, p));
	P("rt-sigqueueinfo", syscall(SYS_rt_sigqueueinfo, getpid(), 0, p));
	P("rt-tgsigqueueinfo", syscall(SYS_rt_tgsigqueueinfo, getpid(), syscall(SYS_gettid), 0, p));
	P("process-vm-readv", syscall(SYS_process_vm_readv, getpid(), p, 1, p, 1, 0));
	P("process-vm-writev", syscall(SYS_process_vm_writev, getpid(), p, 1, p, 1, 0));
	P("prctl-set-name", prctl(PR_SET_NAME, (unsigned long)p));
	P("prctl-get-name", prctl(PR_GET_NAME, (unsigned long)p));
	P("timer-create-id", syscall(SYS_timer_create, CLOCK_REALTIME, NULL, p));
	P("timer-create-event", syscall(SYS_timer_create, CLOCK_REALTIME, p, buf));
	P("set-tid-address", syscall(SYS_set_tid_address, p) < 0 ? -1 : 0);
	P("clone3", syscall(SYS_clone3, p, 88));
	P("io-uring-setup", syscall(SYS_io_uring_setup, 1, p));
	P("perf-event-open", syscall(SYS_perf_event_open, p, 0, -1, -1, 0));
	{
		int zero = 0;
		P("futex-wait-timeout", syscall(SYS_futex, &zero, FUTEX_WAIT, 0, p));
		P("futex-wait-word", syscall(SYS_futex, p, FUTEX_WAIT, 0, NULL));
		P("futex-wake-word", syscall(SYS_futex, p, FUTEX_WAKE, 1));
	}
	P("ioctl-fionread", ioctl(f, FIONREAD, p));
	P("ioctl-tcgets", ioctl(f, 0x5401, p));
	P("fcntl-getlk", fcntl(f, F_GETLK, p));
	P("fcntl-setlk", fcntl(f, F_SETLK, p));
	P("fcntl-setlkw", fcntl(f, F_SETLKW, p));
	P("fcntl-getown-ex", fcntl(f, F_GETOWN_EX, p));
	P("read-buf", read(f, p, 10));
	P("pread-buf", pread(f, p, 10, 0));
	P("write-buf", write(f, p, 10));
	P("pwrite-buf", pwrite(f, p, 10, 0));
	P("writev-iov", writev(f, (struct iovec *)p, 2));
	P("pwritev-iov", pwritev(f, (struct iovec *)p, 2, 0));
	P("pwritev2-iov", pwritev2(f, (struct iovec *)p, 2, 0, 0));
	P("readv-iov", readv(f, (struct iovec *)p, 2));
	{
		struct iovec one = {NULL, 10}, two_[2] = {{buf, 4}, {NULL, 4}};
		for (int i = 0; i < 3; i++) {
			char l[64];
			one.iov_base = addr[i];
			two_[1].iov_base = addr[i];
			snprintf(l, sizeof l, "writev-base-%s", an[i]);
			T(l, writev(f, &one, 1));
			snprintf(l, sizeof l, "writev-second-base-%s", an[i]);
			T(l, writev(f, two_, 2));
			snprintf(l, sizeof l, "pwritev-base-%s", an[i]);
			T(l, pwritev(f, &one, 1, 0));
		}
	}

	/* sockets and children */
	P("connect-addr", connect(sock, (struct sockaddr *)p, 16));
	P("bind-addr", bind(sock, (struct sockaddr *)p, 16));
	P("getsockname-addr", getsockname(sock, (struct sockaddr *)p, (socklen_t *)p));
	P("getpeername-addr", getpeername(sock, (struct sockaddr *)p, (socklen_t *)p));
	P("accept-addr", accept(sock, (struct sockaddr *)p, (socklen_t *)p));
	P("accept4-addr", accept4(sock, (struct sockaddr *)p, (socklen_t *)p, 0));
	P("sendto-addr", sendto(sock, "x", 1, 0, (struct sockaddr *)p, 16));
	P("sendto-buf", sendto(sock, p, 1, 0, NULL, 0));
	P("recvfrom-addr", recvfrom(sock, buf, 1, MSG_DONTWAIT, (struct sockaddr *)p, (socklen_t *)p));
	P("sendmsg-msg", sendmsg(sock, (struct msghdr *)p, 0));
	P("recvmsg-msg", recvmsg(sock, (struct msghdr *)p, MSG_DONTWAIT));
	P("sendmmsg-msgs", sendmmsg(sock, (struct mmsghdr *)p, 1, 0));
	P("recvmmsg-msgs", recvmmsg(sock, (struct mmsghdr *)p, 1, MSG_DONTWAIT, NULL));
	P("wait4-nochild", wait4(-1, (int *)p, WNOHANG, NULL));
	P("waitid-nochild", waitid(P_ALL, 0, (siginfo_t *)p, WEXITED | WNOHANG));
	for (int i = 0; i < 3; i++) {
		char l[64];
		pid_t c = fork();
		if (c == 0) _exit(0);
		snprintf(l, sizeof l, "wait4-status-%s", an[i]);
		T(l, wait4(c, (int *)addr[i], 0, NULL));
		int s;
		waitpid(c, &s, WNOHANG);
		c = fork();
		if (c == 0) _exit(0);
		snprintf(l, sizeof l, "waitid-info-%s", an[i]);
		T(l, waitid(P_PID, c, (siginfo_t *)addr[i], WEXITED));
		waitpid(c, &s, WNOHANG);
		c = fork();
		if (c == 0) _exit(0);
		snprintf(l, sizeof l, "wait4-rusage-%s", an[i]);
		T(l, syscall(SYS_wait4, c, &s, 0, addr[i]));
		waitpid(c, &s, WNOHANG);
	}

	/* a buffer with less room than the answer takes, and a length that no buffer is */
	T("getcwd-room", getcwd(room, 4096) == NULL ? -1 : 0);
	T("getcwd-zero", getcwd(buf, 0) == NULL ? -1 : 0);
	T("getcwd-huge", getcwd(buf, (size_t)-1) == NULL ? -1 : 0);
	N("readlink-room", readlink("l", room, 4096));
	N("readlink-huge", readlink("l", buf, (size_t)-1));
	N("readlink-int-min", readlink("l", buf, (size_t)1 << 31));
	N("readlink-zero", readlink("l", buf, 0));
	T("fstat-room", K_FSTAT(f, room));
	T("statx-room", syscall(SYS_statx, AT_FDCWD, "a", 0, 0xfff, room));
	T("statfs-room", statfs("a", (struct statfs *)room));
	T("getdents64-room", syscall(SYS_getdents64, dfd, room, 4096));
	T("getdents64-zero", syscall(SYS_getdents64, dfd, buf, 0));
	T("getdents64-huge", syscall(SYS_getdents64, dfd, buf, (unsigned)-1));
	T("getresuid-room", getresuid((uid_t *)(two + pg - 8), (uid_t *)(two + pg - 4), (uid_t *)(two + pg - 2)));
	memcpy(edge, "abcd", 4);
	N("write-edge", write(f, edge, 100));
	N("pwrite-edge", pwrite(f, edge, 100, 0));
	T("write-huge", write(f, buf, (size_t)1 << (8 * sizeof(size_t) - 2)));
	T("write-neg", write(f, buf, (size_t)-1));
	T("pwrite-neg-offset", pwrite(f, buf, 1, -1));
	T("read-huge", read(f, buf, (size_t)-1));
	T("getxattr-huge", getxattr("a", "user.x", buf, (size_t)-1));
	T("listxattr-huge", listxattr("a", buf, (size_t)-1));
	T("listxattr-room", listxattr("a", room, 4096));
	T("writev-iovcnt-huge", writev(f, (struct iovec *)buf, 1 << 20));
	T("writev-iovcnt-neg", writev(f, (struct iovec *)buf, -1));

	/* a call with a descriptor that is not one is told so before the address is touched (where the kernel looks first) */
	T("fstat-badfd", fstat(999, (struct stat *)bad));
	T("write-badfd", write(999, bad, 10));
	T("getdents64-badfd", syscall(SYS_getdents64, 999, bad, 1024));
	T("fstatfs-badfd", fstatfs(999, (struct statfs *)bad));
	T("fcntl-badfd", fcntl(999, F_GETLK, bad));
	T("ioctl-badfd", ioctl(999, FIONREAD, bad));
	T("fgetxattr-badfd", fgetxattr(999, "user.x", bad, 10));
	T("sendto-badfd", sendto(999, bad, 1, 0, NULL, 0));
	T("connect-badfd", connect(999, (struct sockaddr *)bad, 16));
	T("inotify-add-watch-badfd", inotify_add_watch(999, "a", IN_ALL_EVENTS));
	T("inotify-add-watch-notinotify", inotify_add_watch(f, "a", IN_ALL_EVENTS));
	T("bind-badfd", bind(999, (struct sockaddr *)bad, 16));
	T("sendto-addr-badfd", sendto(999, "x", 1, 0, (struct sockaddr *)bad, 16));
	T("sendmsg-badfd", sendmsg(999, (struct msghdr *)bad, 0));
	T("sendmmsg-badfd", sendmmsg(999, (struct mmsghdr *)bad, 1, 0));
	T("recvmsg-badfd", recvmsg(999, (struct msghdr *)bad, 0));
	T("recvfrom-badfd", recvfrom(999, buf, 1, MSG_DONTWAIT, (struct sockaddr *)bad, (socklen_t *)bad));
	T("accept-badfd", accept(999, (struct sockaddr *)bad, (socklen_t *)bad));
	T("getsockname-badfd", getsockname(999, (struct sockaddr *)bad, (socklen_t *)bad));
	T("getpeername-badfd", getpeername(999, (struct sockaddr *)bad, (socklen_t *)bad));

	/* and one that is not a socket, which the kernel is as quick to refuse */
	T("connect-notsocket", connect(f, (struct sockaddr *)bad, 16));
	T("bind-notsocket", bind(f, (struct sockaddr *)bad, 16));
	T("sendto-addr-notsocket", sendto(f, "x", 1, 0, (struct sockaddr *)bad, 16));
	T("sendmsg-notsocket", sendmsg(f, (struct msghdr *)bad, 0));
	T("sendmmsg-notsocket", sendmmsg(f, (struct mmsghdr *)bad, 1, 0));
	T("recvmsg-notsocket", recvmsg(f, (struct msghdr *)bad, 0));
	T("accept-notsocket", accept(f, (struct sockaddr *)bad, (socklen_t *)bad));
	T("getsockname-notsocket", getsockname(f, (struct sockaddr *)bad, (socklen_t *)bad));

	/* a name for a socket that nothing has, handed to a descriptor that is not one: the name is not looked up, and nothing is made of it */
	{
		struct sockaddr_un un = {AF_UNIX, "s"};
		T("connect-path-badfd", connect(999, (struct sockaddr *)&un, sizeof un));
		T("bind-path-badfd", bind(999, (struct sockaddr *)&un, sizeof un));
		T("bind-path-notsocket", bind(f, (struct sockaddr *)&un, sizeof un));
		st("bind-path-made", "s");
	}
	return 0;
}
