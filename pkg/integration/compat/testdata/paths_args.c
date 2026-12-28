/* What the calls that take a name, or a name and a directory descriptor, answer to arguments at the edge of what they accept: flags that they do not know, a descriptor that is a file, a pipe or closed, an empty name, a name that leads nowhere, a buffer with less room than the answer.  The helpers (T, N, st, sf, describe, ...) and the includes are in common.h, which the test puts before this. */
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <sys/uio.h>
#include <utime.h>
#include <sys/time.h>
#include <sys/vfs.h>

#ifndef SYS_fchmodat2
#define SYS_fchmodat2 452
#endif
#ifndef SYS_faccessat2
#define SYS_faccessat2 439
#endif

static char big[65537];

/* the calls that the host's kernel is not asked to answer, which the test names after the directory: where a filter in front of it (a container's) answers for them first, its answer is no one that the supervisor is to give */
static const char *left_out = ",";
static int asked(const char *name) {
	char word[32];
	snprintf(word, sizeof word, ",%s,", name);
	return strstr(left_out, word) == NULL;
}

/* how many names of the user namespace the list has, which is none for a file that nothing set one on (the others are the filesystem's own, a label of the host's security module) */
static long user_names(ssize_t n, const char *list) {
	long count = 0;
	if (n < 0) return n;
	for (const char *p = list; p < list + n; p += strlen(p) + 1)
		if (!strncmp(p, "user.", 5)) count++;
	return count;
}

int main(int argc, char **argv) {
	char buf[512];
	struct stat s;
	if (argc > 2) left_out = argv[2];
	if (argc < 2) return 2;
	umask(022);
	mkdir(argv[1], 0755);
	if (chdir(argv[1]) < 0) {
		perror("chdir");
		return 2;
	}
	put("a", "x");
	mkdir("d", 0755);
	symlink("a", "s");
	symlink("a-long-target-name", "lng");
	symlink("nodir/x", "dnd");
	symlink("a/x", "dfile");
	symlink("nothing", "dang");

	/* stat by the calls that the C library no longer makes, which a program that makes the system call itself still does */
#if defined(__x86_64__) && defined(SYS_stat)
	describe("stat-legacy", syscall(SYS_stat, "a", &s), &s);
	describe("stat-legacy-through-link", syscall(SYS_stat, "s", &s), &s);
	describe("lstat-legacy-link", syscall(SYS_lstat, "s", &s), &s);
	describe("stat-legacy-missing", syscall(SYS_stat, "missing", &s), &s);
	describe("lstat-legacy-dangling", syscall(SYS_lstat, "dang", &s), &s);
	describe("stat-legacy-dangling", syscall(SYS_stat, "dang", &s), &s);
#endif
	describe("fstatat-empty-path-of-the-working-directory", fstatat(AT_FDCWD, "", &s, AT_EMPTY_PATH), &s);
	describe("fstatat-empty-path-without-the-flag", fstatat(AT_FDCWD, "", &s, 0), &s);
	if (asked("faccessat2")) T("faccessat-empty-path-of-the-working-directory", syscall(SYS_faccessat2, AT_FDCWD, "", F_OK, AT_EMPTY_PATH));

	/* a link is read as far as the buffer goes, and no further */
	N("readlink-truncated", readlink("lng", buf, 4));
	N("readlink-exact", readlink("lng", buf, 17));
	N("readlink-roomy", readlink("lng", buf, sizeof buf));
	N("readlinkat-truncated", readlinkat(AT_FDCWD, "lng", buf, 1));

	/* the working directory, with less room than its name takes */
	T("getcwd-no-room", syscall(SYS_getcwd, buf, 2));
	T("getcwd-zero-room", syscall(SYS_getcwd, buf, 0));
	{
		int home = open(".", O_RDONLY | O_DIRECTORY);
		mkdir("noacc", 0700);
		chmod("noacc", 0);
		T("chdir-without-search", chdir("noacc"));
		fchdir(home); /* a user who may enter it (root) has to come out again */
		close(home);
		chmod("noacc", 0700);
	}
	T("chdir-to-a-file", chdir("a"));
	T("chdir-to-a-missing-name", chdir("missing"));

	/* a directory descriptor that is not one: a file, a pipe, a socket, nothing */
	{
		int file = open("a", O_RDONLY), pair[2], sock = socket(AF_UNIX, SOCK_STREAM, 0);
		if (pipe(pair) < 0) return 2;
		T("openat-dirfd-a-file", openat(file, "x", O_RDONLY));
		T("openat-dirfd-a-pipe", openat(pair[0], "x", O_RDONLY));
		T("openat-dirfd-a-socket", openat(sock, "x", O_RDONLY));
		T("openat-dirfd-closed", openat(99, "x", O_RDONLY));
		T("openat-dirfd-ignored-by-an-absolute-name", openat(pair[0], "/", O_RDONLY | O_DIRECTORY));
		T("mkdirat-dirfd-a-pipe", mkdirat(pair[0], "x", 0755));
		T("unlinkat-dirfd-a-pipe", unlinkat(pair[0], "x", 0));
		T("fstatat-dirfd-a-pipe", fstatat(pair[0], "x", &s, 0));
		T("fstatat-empty-path-of-a-pipe", fstatat(pair[0], "", &s, AT_EMPTY_PATH));
		T("fstatat-empty-path-of-a-socket", fstatat(sock, "", &s, AT_EMPTY_PATH));
		T("faccessat-dirfd-a-pipe", faccessat(pair[0], "x", F_OK, 0));
		if (asked("faccessat2")) T("faccessat-empty-path-of-a-pipe", syscall(SYS_faccessat2, pair[0], "", F_OK, AT_EMPTY_PATH));
		if (asked("faccessat2")) T("faccessat-empty-path-of-a-closed-descriptor", syscall(SYS_faccessat2, 99, "", F_OK, AT_EMPTY_PATH));
		if (asked("faccessat2")) T("faccessat-empty-path-of-a-file", syscall(SYS_faccessat2, file, "", R_OK, AT_EMPTY_PATH));
		if (asked("faccessat2")) T("faccessat-bad-flags", syscall(SYS_faccessat2, AT_FDCWD, "a", F_OK, 0x4000));
		T("renameat-dirfd-a-pipe", renameat(pair[0], "x", AT_FDCWD, "y"));
		T("linkat-dirfd-a-pipe", linkat(pair[0], "x", AT_FDCWD, "y", 0));
		T("utimensat-dirfd-a-pipe", utimensat(pair[0], "x", NULL, 0));
		T("fchdir-a-file", fchdir(file));
		T("fchdir-a-pipe", fchdir(pair[0]));
		{
			int nul = open("/dev/null", O_RDONLY), status = open("/proc/self/status", O_RDONLY), exe = open("/proc/self/exe", O_RDONLY), mem = syscall(SYS_memfd_create, "m", 0), ev = syscall(SYS_eventfd2, 0, 0);
			T("openat-dirfd-dev-null", openat(nul, "x", O_RDONLY));
			T("openat-dirfd-proc-status", openat(status, "x", O_RDONLY));
			T("openat-dirfd-proc-exe", openat(exe, "x", O_RDONLY));
			T("openat-dirfd-memfd", openat(mem, "x", O_RDONLY));
			T("openat-dirfd-eventfd", openat(ev, "x", O_RDONLY));
			T("mkdirat-dirfd-dev-null", mkdirat(nul, "x", 0755));
			T("fstatat-dirfd-proc-status", fstatat(status, "x", &s, 0));
			T("fstatat-empty-path-of-proc-status", fstatat(status, "", &s, AT_EMPTY_PATH));
			if (asked("faccessat2")) T("faccessat-empty-path-of-proc-status", syscall(SYS_faccessat2, status, "", F_OK, AT_EMPTY_PATH));
			if (asked("faccessat2")) T("faccessat-empty-path-of-memfd", syscall(SYS_faccessat2, mem, "", F_OK, AT_EMPTY_PATH));
			T("fchdir-dev-null", fchdir(nul));
			close(nul);
			close(status);
			close(exe);
			close(mem);
			close(ev);
		}
		close(file);
		close(pair[0]);
		close(pair[1]);
		close(sock);
	}

	/* flags that the kernel does not know */
	{
		int file = open("a", O_RDONLY);
		struct timespec ts[2] = {{1000000000, 0}, {1000000000, 0}};
		T("fchownat-bad-flags", fchownat(AT_FDCWD, "a", -1, -1, 0x4000));
		T("fchownat-empty-path", fchownat(file, "", -1, -1, AT_EMPTY_PATH));
		T("fchownat-nofollow", fchownat(AT_FDCWD, "s", -1, -1, AT_SYMLINK_NOFOLLOW));
		if (asked("fchmodat2")) T("fchmodat2-bad-flags", syscall(SYS_fchmodat2, AT_FDCWD, "a", 0644, 0x4000));
		if (asked("fchmodat2")) T("fchmodat2-empty-path", syscall(SYS_fchmodat2, file, "", 0644, AT_EMPTY_PATH));
		if (asked("fchmodat2")) T("fchmodat2-empty-path-with-a-name", syscall(SYS_fchmodat2, AT_FDCWD, "a", 0644, AT_EMPTY_PATH));
		if (asked("fchmodat2")) T("fchmodat2-nofollow-a-link", syscall(SYS_fchmodat2, AT_FDCWD, "s", 0644, AT_SYMLINK_NOFOLLOW));
		if (asked("fchmodat2")) T("fchmodat2-nofollow-a-file", syscall(SYS_fchmodat2, AT_FDCWD, "a", 0644, AT_SYMLINK_NOFOLLOW));
		T("utimensat-bad-flags", utimensat(AT_FDCWD, "a", ts, 0x4000));
		T("utimensat-null-path-with-flags", syscall(SYS_utimensat, file, NULL, ts, AT_SYMLINK_NOFOLLOW));
		T("utimensat-null-path", syscall(SYS_utimensat, file, NULL, ts, 0));
		T("utimensat-empty-path", utimensat(file, "", ts, AT_EMPTY_PATH));
		T("unlinkat-bad-flags", unlinkat(AT_FDCWD, "a", 0x4000));
		T("renameat2-flags-in-conflict", renameat2(AT_FDCWD, "a", AT_FDCWD, "a2", RENAME_NOREPLACE | RENAME_EXCHANGE));
		T("faccessat-nofollow-a-link", faccessat(AT_FDCWD, "dang", F_OK, AT_SYMLINK_NOFOLLOW));
		T("faccessat-follow-a-dangling-link", faccessat(AT_FDCWD, "dang", F_OK, 0));
		/* both times now is the time as a write would set it, and as one who may write it may; one that is a time is the owner's alone (the file is the user's own, so what is asked is the answer of each call) */
		ts[0].tv_nsec = UTIME_NOW;
		ts[1].tv_nsec = UTIME_NOW;
		T("utimensat-both-now", utimensat(AT_FDCWD, "a", ts, 0));
		ts[1].tv_nsec = 0;
		T("utimensat-atime-now", utimensat(AT_FDCWD, "a", ts, 0));
		ts[0].tv_nsec = UTIME_OMIT;
		ts[1].tv_nsec = UTIME_NOW;
		T("utimensat-mtime-now", utimensat(AT_FDCWD, "a", ts, 0));
		close(file);
	}

	/* the calls that older systems have, whose times are in microseconds, or none at all */
#ifdef SYS_utime
	{
		struct utimbuf ub = {1100000000, 1200000000};
		T("utime-times", syscall(SYS_utime, "a", &ub));
		times("a-after-utime", "a");
		T("utime-now", syscall(SYS_utime, "a", NULL));
		T("utime-missing", syscall(SYS_utime, "missing", &ub));
	}
#endif
#ifdef SYS_utimes
	{
		struct timeval tv[2] = {{1300000000, 250000}, {1400000000, 750000}};
		T("utimes-times", syscall(SYS_utimes, "a", tv));
		times("a-after-utimes", "a");
		tv[1].tv_usec = 1000000;
		T("utimes-bad-microseconds", syscall(SYS_utimes, "a", tv));
		T("utimes-now", syscall(SYS_utimes, "a", NULL));
	}
#endif
#ifdef SYS_futimesat
	{
		struct timeval tv[2] = {{1500000000, 500000}, {1600000000, 1}};
		T("futimesat-times", syscall(SYS_futimesat, AT_FDCWD, "a", tv));
		times("a-after-futimesat", "a");
	}
#endif
#ifdef SYS_mknod
	T("mknod-legacy-fifo", syscall(SYS_mknod, "legacy-fifo", S_IFIFO | 0644, 0));
	st("legacy-fifo", "legacy-fifo");
	T("mknod-legacy-exists", syscall(SYS_mknod, "legacy-fifo", S_IFIFO | 0644, 0));
#endif

	/* a name that is made where a link that leads nowhere is */
	opn("create-through-a-link-into-a-missing-directory", "dnd", O_CREAT | O_WRONLY, 0600);
	opn("create-through-a-link-into-a-file", "dfile", O_CREAT | O_WRONLY, 0600);
	opn("create-excl-through-a-link-into-a-missing-directory", "dnd", O_CREAT | O_EXCL | O_WRONLY, 0600);

	/* a name that is made where a chain of links ends is made as far along the chain as the kernel follows */
	{
		for (int length = 38; length <= 42; length++) {
			char from[32], to[32], label[96];
			for (int i = 0; i < length; i++) {
				snprintf(from, sizeof from, "c%d-%d", length, i);
				if (i + 1 < length) snprintf(to, sizeof to, "c%d-%d", length, i + 1);
				else snprintf(to, sizeof to, "end%d", length);
				symlink(to, from);
			}
			snprintf(from, sizeof from, "c%d-0", length);
			snprintf(label, sizeof label, "create-through-a-chain-of-%d-links", length);
			opn(label, from, O_CREAT | O_WRONLY, 0600);
			snprintf(label, sizeof label, "open-a-chain-of-%d-links", length);
			opn(label, from, O_RDONLY, 0);
		}
	}

	/* a name of any length is read to its end, and then it is too long */
	{
		static char name[8192];
		memset(name, 'n', sizeof name - 1);
		T("stat-name-over-a-page", stat(name, &s));
		T("symlink-target-over-a-page", symlink(name, "longtarget"));
		T("setxattr-name-over-a-page", setxattr("a", name, "v", 1, 0));
		T("getxattr-name-over-a-page", getxattr("a", name, buf, sizeof buf));
		name[255] = 0;
		T("stat-name-of-255", stat(name, &s));
		memset(name, '/', 5000);
		T("stat-slashes-over-a-page", stat(name, &s));
	}

	/* the root and the nodes of /proc are not the layer's to change */
	T("mkdir-in-proc-exists", mkdir("/proc/self", 0755));
	T("unlink-in-proc-missing", unlink("/proc/no-such-entry"));
	T("rmdir-in-proc-missing", rmdir("/proc/no-such-entry"));
	T("chmod-in-proc-missing", chmod("/proc/no-such-entry", 0644));
	T("truncate-in-proc-missing", truncate("/proc/no-such-entry", 0));

	/* the size of a value that an extended attribute is set to */
	T("setxattr-value-over-the-limit", setxattr("a", "user.big", big, sizeof big, 0));
	T("lsetxattr-value-over-the-limit", lsetxattr("a", "user.big", big, sizeof big, 0));
	T("setxattr-missing-file-and-value-over-the-limit", setxattr("missing", "user.big", big, sizeof big, 0));
	/* what a filesystem says of itself, of a name and of a descriptor (what it says is its own: only that it does, and what it refuses, is the same on each) */
	{
		struct statfs sfs;
		char raw[256]; /* room for the structure of any ABI */
		int file = open("a", O_RDONLY), dir = open("d", O_RDONLY | O_DIRECTORY), path = open("a", O_PATH), nul = open("/dev/null", O_RDONLY), pair[2];
		if (pipe(pair) < 0) return 2;
		T("statfs-file", statfs("a", &sfs));
		T("statfs-directory", statfs("d", &sfs));
		T("statfs-directory-slash", statfs("d/", &sfs));
		T("statfs-link", statfs("s", &sfs));
		T("statfs-missing", statfs("missing", &sfs));
		T("statfs-through-a-file", statfs("a/x", &sfs));
		T("statfs-empty-name", statfs("", &sfs));
		T("statfs-root", statfs("/", &sfs));
		T("statfs-proc", statfs("/proc/self", &sfs));
		T("fstatfs-file", fstatfs(file, &sfs));
		T("fstatfs-directory", fstatfs(dir, &sfs));
		T("fstatfs-device", fstatfs(nul, &sfs));
		T("fstatfs-pipe", fstatfs(pair[0], &sfs));
		T("fstatfs-opath", fstatfs(path, &sfs));
		T("fstatfs-closed", fstatfs(99, &sfs));
		T("fstatfs-standard-input", fstatfs(0, &sfs));
		T("statfs-raw-structure-of-the-abi", syscall(SYS_statfs, "a", raw));
		T("fstatfs-raw-structure-of-the-abi", syscall(SYS_fstatfs, file, raw));
#ifdef SYS_statfs64 /* of a 32-bit ABI, which is given the size of the structure first */
		T("statfs64-size-of-the-structure", syscall(SYS_statfs64, "a", 84, raw));
		T("statfs64-size-too-small", syscall(SYS_statfs64, "a", 83, raw));
		T("statfs64-size-too-large", syscall(SYS_statfs64, "a", 100, raw));
		T("statfs64-size-zero", syscall(SYS_statfs64, "a", 0, raw));
		T("fstatfs64-size-of-the-structure", syscall(SYS_fstatfs64, file, 84, raw));
		T("fstatfs64-size-too-small", syscall(SYS_fstatfs64, file, 83, raw));
		T("fstatfs64-size-too-large", syscall(SYS_fstatfs64, file, 100, raw));
#endif
		close(file);
		close(dir);
		close(path);
		close(nul);
		close(pair[0]);
		close(pair[1]);
	}

	/* the attributes of the file that a descriptor holds, asked for by the link of the descriptor in /proc: a file that has none has none */
	{
		int fd = open("a", O_RDONLY), pair[2];
		char link[64];
		if (pipe(pair) < 0) return 2;
		snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
		N("listxattr-by-the-link-of-a-descriptor-has-no-user-names", user_names(listxattr(link, buf, sizeof buf), buf));
		N("getxattr-by-the-link-of-a-descriptor", getxattr(link, "user.none", buf, sizeof buf));
		snprintf(link, sizeof link, "/proc/self/fd/%d", pair[0]);
		N("listxattr-by-the-link-of-a-pipe-has-no-user-names", user_names(listxattr(link, buf, sizeof buf), buf));
		close(fd);
		close(pair[0]);
		close(pair[1]);
	}

	tree(".");
	return 0;
}
