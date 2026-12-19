/* what a program sees of files it holds open, and of the calls that take a directory descriptor: what is true of a file after its names are gone, how its attributes are read and changed through the descriptor, and what the "at" calls do with a directory that is open, moved or removed */
#include <sys/file.h>

static void fst(const char *label, int fd) {
	struct stat s;
	describe(label, fstat(fd, &s), &s);
}

/* fstatat: the flags say whether a final link is followed (AT_SYMLINK_NOFOLLOW) and whether the descriptor is the file itself (AT_EMPTY_PATH) */
static void sat(const char *label, int dirfd, const char *path, int flags) {
	struct stat s;
	describe(label, fstatat(dirfd, path, &s, flags), &s);
}

static void fdtimes(const char *label, int fd) {
	struct stat s;
	if (fstat(fd, &s) < 0) {
		printf("%s: %s\n", label, errname(errno));
		return;
	}
	printf("%s: atime=%ld.%09ld mtime=%ld.%09ld\n", label, (long)s.st_atim.tv_sec, s.st_atim.tv_nsec, (long)s.st_mtim.tv_sec, s.st_mtim.tv_nsec);
}

int main(int argc, char **argv) {
	char buf[256];
	if (argc < 2) return 2;
	umask(022);
	mkdir(argv[1], 0755);
	if (chdir(argv[1]) < 0) {
		perror("chdir");
		return 2;
	}

	/* a file that has lost its names */
	int fd = open("f", O_CREAT | O_RDWR, 0644);
	N("write", write(fd, "hello world", 11));
	fst("fstat-open", fd);
	T("link-while-open", link("f", "f2"));
	fst("fstat-linked", fd);
	T("unlink-one-name", unlink("f"));
	fst("fstat-one-name-left", fd);
	sat("fstatat-empty-one-name-left", fd, "", AT_EMPTY_PATH);
	T("unlink-the-last-name", unlink("f2"));
	fst("fstat-no-names", fd);
	sat("fstatat-empty-no-names", fd, "", AT_EMPTY_PATH);
	N("write-without-names", pwrite(fd, "!", 1, 11));
	memset(buf, 0, sizeof buf);
	N("read-without-names", pread(fd, buf, 12, 0));
	printf("content-without-names: %s\n", buf);
	T("fchmod-without-names", fchmod(fd, 0600));
	fst("fstat-chmodded", fd);
	T("fchown-self", fchown(fd, getuid(), getgid()));
	T("fchown-other-user", fchown(fd, getuid() + 1, -1));
	T("ftruncate-without-names", ftruncate(fd, 4));
	fst("fstat-truncated", fd);
	T("fallocate", fallocate(fd, 0, 0, 100));
	fst("fstat-allocated", fd);
	T("fallocate-keep-size", fallocate(fd, FALLOC_FL_KEEP_SIZE, 0, 500));
	fst("fstat-allocated-keep-size", fd);
	{
		struct timespec ts[2] = {{1000000000, 1}, {1500000000, 2}};
		T("futimens", futimens(fd, ts));
		fdtimes("fstat-times", fd);
	}
	T("fsync", fsync(fd));
	T("flock", flock(fd, LOCK_EX | LOCK_NB));
	close(fd);

	/* a file that is moved, replaced and read while it is open */
	fd = open("g", O_CREAT | O_RDWR, 0640);
	N("write-g", write(fd, "old", 3));
	T("rename-while-open", rename("g", "h"));
	fst("fstat-renamed", fd);
	put("new", "new");
	T("rename-over-an-open-file", rename("new", "h"));
	memset(buf, 0, sizeof buf);
	N("read-replaced", pread(fd, buf, 8, 0));
	printf("content-replaced: %s\n", buf);
	fst("fstat-replaced", fd);
	show("name-replaced", "h");
	close(fd);

	/* a descriptor that only names a file */
	{
		int pfd = open("h", O_PATH);
		fst("fstat-opath", pfd);
		N("read-opath", read(pfd, buf, 1));
		T("fchmod-opath", fchmod(pfd, 0600));
		sat("fstatat-opath-empty", pfd, "", AT_EMPTY_PATH);
		snprintf(buf, sizeof buf, "/proc/self/fd/%d", pfd);
		T("linkat-opath-by-proc", linkat(AT_FDCWD, buf, AT_FDCWD, "h-linked", AT_SYMLINK_FOLLOW));
		st("h-linked", "h-linked");
		close(pfd);
	}

	/* the calls that take a directory */
	T("mkdir-dd", mkdir("dd", 0755));
	int dfd = open("dd", O_RDONLY | O_DIRECTORY);
	T("mkdirat", mkdirat(dfd, "sub", 0755));
	{
		int x = openat(dfd, "x", O_CREAT | O_WRONLY, 0644);
		T("openat-create", x);
		N("write-x", write(x, "xx", 2));
		close(x);
	}
	sat("fstatat", dfd, "x", 0);
	sat("fstatat-dir-empty-path", dfd, "", AT_EMPTY_PATH);
	T("symlinkat", symlinkat("x", dfd, "lx"));
	N("readlinkat", readlinkat(dfd, "lx", buf, sizeof buf));
	sat("fstatat-link-nofollow", dfd, "lx", AT_SYMLINK_NOFOLLOW);
	sat("fstatat-link-follow", dfd, "lx", 0);
	T("linkat-in-dir", linkat(dfd, "x", dfd, "x2", 0));
	T("linkat-to-cwd", linkat(dfd, "x", AT_FDCWD, "x-in-cwd", 0));
	st("x-in-cwd", "x-in-cwd");
	T("renameat-in-dir", renameat(dfd, "x2", dfd, "x3"));
	T("renameat-across", renameat(dfd, "x3", AT_FDCWD, "moved"));
	T("faccessat", faccessat(dfd, "lx", F_OK, AT_SYMLINK_NOFOLLOW));
	T("fchmodat", fchmodat(dfd, "x", 0600, 0));
	sat("fstatat-chmodded", dfd, "x", 0);
	T("fchownat-self", fchownat(dfd, "x", getuid(), getgid(), 0));
	T("fchownat-link", fchownat(dfd, "lx", getuid(), getgid(), AT_SYMLINK_NOFOLLOW));
	{
		struct timespec ts[2] = {{1100000000, 0}, {1200000000, 0}};
		T("utimensat-dirfd", utimensat(dfd, "x", ts, 0));
		struct stat s;
		fstatat(dfd, "x", &s, 0);
		printf("times-dirfd: atime=%ld mtime=%ld\n", (long)s.st_atim.tv_sec, (long)s.st_mtim.tv_sec);
	}
	T("unlinkat-directory-without-flag", unlinkat(dfd, "sub", 0));
	T("unlinkat-removedir-on-a-file", unlinkat(dfd, "x", AT_REMOVEDIR));
	T("unlinkat-removedir", unlinkat(dfd, "sub", AT_REMOVEDIR));
	T("unlinkat-bad-flag", unlinkat(dfd, "x", 1 << 20));
	T("unlinkat-file", unlinkat(dfd, "x", 0));
	T("unlinkat-link", unlinkat(dfd, "lx", 0));
	fst("fstat-dir-before-removal", dfd);
	T("rmdir-open-directory", rmdir("dd"));
	fst("fstat-dir-removed", dfd);
	{
		int y = openat(dfd, "y", O_CREAT | O_WRONLY, 0644);
		T("openat-create-in-removed-dir", y);
		T("mkdirat-in-removed-dir", mkdirat(dfd, "z", 0755));
		T("symlinkat-in-removed-dir", symlinkat("x", dfd, "l"));
		T("renameat-into-removed-dir", renameat(AT_FDCWD, "moved", dfd, "moved"));
		T("linkat-into-removed-dir", linkat(AT_FDCWD, "moved", dfd, "l", 0));
		DIR *d = fdopendir(dup(dfd));
		int n = 0;
		for (struct dirent *e; d && (e = readdir(d)); )
			if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) n++;
		printf("entries-of-removed-dir: %d\n", n);
		if (d) closedir(d);
	}
	close(dfd);

	/* a working directory that is gone */
	T("mkdir-cw", mkdir("cw", 0755));
	T("chdir-into", chdir("cw"));
	T("rmdir-the-working-directory", rmdir("../cw"));
	T("create-in-removed-cwd", creat("x", 0644));
	T("mkdir-in-removed-cwd", mkdir("x", 0755));
	N("getcwd-removed", (long)(getcwd(buf, sizeof buf) ? 0 : -1));
	T("chdir-out", chdir(".."));
	T("fchdir-badfd", fchdir(999));
	T("fchdir-file", (dfd = open("moved", O_RDONLY), fchdir(dfd)));
	close(dfd);

	/* descriptors that are not the right ones */
	T("fstat-badfd", fstat(999, &(struct stat){0}));
	T("openat-badfd", openat(999, "x", O_RDONLY));
	T("openat-file-as-dir", (dfd = open("moved", O_RDONLY), openat(dfd, "x", O_RDONLY)));
	close(dfd);
	T("openat-absolute-ignores-the-directory", openat(999, "/", O_RDONLY | O_DIRECTORY));
	T("mkdirat-badfd", mkdirat(999, "x", 0755));
	T("unlinkat-badfd", unlinkat(999, "x", 0));
	T("renameat-badfd", renameat(999, "x", AT_FDCWD, "y"));
	T("fchmod-badfd", fchmod(999, 0600));
	T("ftruncate-badfd", ftruncate(999, 0));
	T("ftruncate-readonly", (fd = open("moved", O_RDONLY), ftruncate(fd, 0)));
	close(fd);

	tree(".");
	return 0;
}
