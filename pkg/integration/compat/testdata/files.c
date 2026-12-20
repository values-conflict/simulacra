/* What a program sees of the files it makes, changes, links, moves and removes, by the name of each: what each call answered, and what the files and directories are afterwards.  Where the same program says something else on simulacra than on a real kernel, simulacra is the one that is wrong.  The helpers (T, N, st, sf, tree, ...) and the includes are in common.h, which the test puts before this. */
int main(int argc, char **argv) {
	char buf[512];
	if (argc < 2) return 2;
	umask(022);
	mkdir(argv[1], 0755);
	if (chdir(argv[1]) < 0) {
		perror("chdir");
		return 2;
	}

	/* regular files */
	opn("create", "a", O_CREAT | O_WRONLY, 0666);
	st("a", "a");
	opn("create-excl-exists", "a", O_CREAT | O_EXCL | O_WRONLY, 0600);
	opn("create-excl", "b", O_CREAT | O_EXCL | O_WRONLY, 0600);
	st("b", "b");
	opn("open-missing", "missing", O_RDONLY, 0);
	opn("open-dir-for-write", ".", O_WRONLY, 0);
	opn("open-dir", ".", O_RDONLY, 0);
	opn("open-file-as-dir", "a", O_RDONLY | O_DIRECTORY, 0);
	opn("open-opath-file-as-dir", "a", O_PATH | O_DIRECTORY, 0); /* which mv asks whether a name is a directory by */
	opn("open-opath-dir-as-dir", ".", O_PATH | O_DIRECTORY, 0);
	opn("open-through-file", "a/x", O_RDONLY, 0);
	opn("create-through-file", "a/x", O_CREAT | O_WRONLY, 0600);
	opn("create-in-missing-dir", "nodir/x", O_CREAT | O_WRONLY, 0600);
	opn("create-trailing-slash", "newf/", O_CREAT | O_WRONLY, 0600);
	opn("create-dot", ".", O_CREAT | O_WRONLY, 0600);
	opn("create-readonly-mode-open-for-write", "cr", O_CREAT | O_EXCL | O_RDWR, 0444); /* the mode is for the next open, not for this one (git makes its objects so) */
	st("cr", "cr");
	opn("reopen-readonly-mode-for-write", "cr", O_WRONLY, 0);
	opn("create-no-mode-open-for-read", "cn", O_CREAT | O_EXCL | O_RDONLY, 0);
	st("cn", "cn");
	memset(buf, 'x', 300);
	buf[300] = 0;
	opn("create-name-too-long", buf, O_CREAT | O_WRONLY, 0600);
	opn("create-empty-name", "", O_CREAT | O_WRONLY, 0600);

	/* data */
	{
		int fd = open("w", O_CREAT | O_RDWR | O_TRUNC, 0644);
		N("write", write(fd, "hello", 5));
		N("seek-end", lseek(fd, 0, SEEK_END));
		N("write-past-end", pwrite(fd, "x", 1, 100));
		st("w-after-hole", "w");
		memset(buf, 1, 8);
		N("read-hole", pread(fd, buf, 4, 50));
		printf("hole-bytes: %d%d%d%d\n", buf[0], buf[1], buf[2], buf[3]);
		N("seek-negative", lseek(fd, -1, SEEK_SET));
		T("ftruncate-negative", ftruncate(fd, -1));
		T("ftruncate-shrink", ftruncate(fd, 3));
		st("w-shrunk", "w");
		close(fd);
		fd = open("w", O_WRONLY | O_APPEND);
		N("seek-then-append", lseek(fd, 0, SEEK_SET));
		N("append", write(fd, "ZZ", 2));
		close(fd);
		show("w-appended", "w");
		fd = open("w", O_RDONLY);
		N("write-readonly", write(fd, "q", 1));
		close(fd);
		fd = open("w", O_WRONLY);
		N("read-writeonly", read(fd, buf, 1));
		close(fd);
	}
	T("truncate-grow", truncate("w", 200));
	st("w-grown", "w");
	T("truncate-dir", truncate(".", 0));
	T("truncate-missing", truncate("missing", 0));
	T("truncate-negative", truncate("w", -5));
	opn("open-trunc", "w", O_WRONLY | O_TRUNC, 0);
	st("w-truncated", "w");

	/* directories */
	T("mkdir", mkdir("d", 0755));
	T("mkdir-exists", mkdir("d", 0755));
	T("mkdir-file-exists", mkdir("a", 0755));
	T("mkdir-in-missing", mkdir("nodir/x", 0755));
	T("mkdir-in-file", mkdir("a/x", 0755));
	T("mkdir-trailing-slash", mkdir("e/", 0700));
	st("e", "e");
	T("mkdir-umask", mkdir("m", 0777));
	st("m", "m");
	st("d-empty", "d");
	T("mkdir-sub1", mkdir("d/s1", 0755));
	T("mkdir-sub2", mkdir("d/s2", 0755));
	st("d-with-two-subdirs", "d");
	put("d/f", "x");
	st("d-with-a-file", "d");
	T("rmdir-nonempty", rmdir("d"));
	T("rmdir-file", rmdir("a"));
	T("rmdir-dot", rmdir("."));
	T("rmdir-dotdot", rmdir("d/.."));
	T("rmdir-trailing-dot", rmdir("d/s2/."));
	T("rmdir-missing", rmdir("missing"));
	T("rmdir", rmdir("d/s2"));
	st("d-after-rmdir", "d");
	T("unlink-dir", unlink("d"));
	T("unlink-missing", unlink("missing"));
	T("unlink-file-slash", unlink("b/"));

	/* hard links */
	T("link", link("a", "h"));
	st("a-linked", "a");
	st("h", "h");
	T("link-exists", link("a", "h"));
	T("link-dir", link("d", "dl"));
	T("link-missing", link("missing", "x"));
	T("link-into-missing-dir", link("a", "nodir/x"));
	T("unlink-one-name", unlink("h"));
	st("a-unlinked", "a");
	put("lk1", "one");
	link("lk1", "lk2");
	chmod("lk2", 0600);
	st("lk1-mode-follows-lk2", "lk1");

	/* symbolic links */
	T("symlink", symlink("a", "s"));
	T("symlink-exists", symlink("a", "s"));
	T("symlink-dangling", symlink("nothing", "dang"));
	st("s", "s");
	sf("s-followed", "s");
	sf("dang-followed", "dang");
	opn("open-dangling", "dang", O_RDONLY, 0);
	opn("create-excl-through-dangling", "dang", O_CREAT | O_EXCL | O_WRONLY, 0600);
	opn("create-through-dangling", "dang", O_CREAT | O_WRONLY, 0600);
	st("nothing", "nothing");
	T("symlink-loop-1", symlink("loop2", "loop1"));
	T("symlink-loop-2", symlink("loop1", "loop2"));
	opn("open-loop", "loop1", O_RDONLY, 0);
	opn("open-nofollow", "s", O_RDONLY | O_NOFOLLOW, 0);
	N("readlink", readlink("s", buf, sizeof buf));
	N("readlink-not-a-link", readlink("a", buf, sizeof buf));
	N("readlink-missing", readlink("missing", buf, sizeof buf));
	N("readlink-short-buffer", readlink("s", buf, 0));
	T("symlink-dir", symlink("d", "sd"));
	opn("create-through-dir-link", "sd/g", O_CREAT | O_WRONLY, 0600);
	opn("open-dir-link-slash", "sd/", O_RDONLY, 0);
	sf("dir-link-slash", "sd/");
	st("dir-link-slash-lstat", "sd/");
	sf("file-slash", "a/");
	sf("dot-dot-in-file", "a/..");
	sf("dir-dot", "d/.");
	sf("dir-dotdot", "d/s1/..");
	T("symlink-empty-target", symlink("", "es"));
	T("symlink-long-target", symlink(buf, "ls"));

	/* rename */
	put("r1", "one");
	put("r2", "two");
	T("rename-replace", rename("r1", "r2"));
	st("r1-gone", "r1");
	show("r2-is-r1", "r2");
	T("mkdir-rd1", mkdir("rd1", 0755));
	T("mkdir-rd2", mkdir("rd2", 0755));
	put("rd2/x", "x");
	T("rename-dir-over-nonempty-dir", rename("rd1", "rd2"));
	T("mkdir-rd3", mkdir("rd3", 0755));
	T("rename-dir-over-empty-dir", rename("rd1", "rd3"));
	st("rd1-gone", "rd1");
	T("rename-file-over-dir", rename("r2", "rd3"));
	T("rename-dir-over-file", rename("rd3", "r2"));
	T("rename-dir-into-itself", rename("rd2", "rd2/sub"));
	T("rename-to-same-name", rename("r2", "r2"));
	T("rename-missing", rename("missing", "x"));
	T("rename-into-missing-dir", rename("r2", "nodir/x"));
	T("rename-dot", rename(".", "dotted"));
	T("rename-over-dot", rename("rd3", "."));
	T("rename-trailing-slash-file", rename("r2/", "r3"));
	T("rename-file-to-slash-name", rename("r2", "r3/"));
	/* a directory that holds what is moved is not one to move it over: ENOTEMPTY, whatever is moved and whatever the directory is */
	mkdir("anc", 0755);
	mkdir("anc/in", 0755);
	put("anc/x", "x");
	put("anc/in/y", "y");
	T("rename-file-over-its-directory", rename("anc/x", "anc"));
	T("rename-file-over-an-ancestor", rename("anc/in/y", "anc"));
	T("rename-dir-over-an-ancestor", rename("anc/in", "anc"));
	T("rename-exchange-with-an-ancestor", renameat2(AT_FDCWD, "anc/in/y", AT_FDCWD, "anc", RENAME_EXCHANGE));
	T("rename-noreplace-over-an-ancestor", renameat2(AT_FDCWD, "anc/in/y", AT_FDCWD, "anc", RENAME_NOREPLACE));
	link("a", "ha");
	T("rename-hard-links-of-one-file", rename("a", "ha"));
	st("a-still-there", "a");
	st("ha", "ha");
	T("rename-symlink", rename("s", "s2"));
	st("s2", "s2");
	put("x1", "first");
	put("x2", "second");
	T("rename-noreplace-exists", renameat2(AT_FDCWD, "x1", AT_FDCWD, "x2", RENAME_NOREPLACE));
	T("rename-noreplace", renameat2(AT_FDCWD, "x1", AT_FDCWD, "x3", RENAME_NOREPLACE));
	T("rename-exchange", renameat2(AT_FDCWD, "x2", AT_FDCWD, "x3", RENAME_EXCHANGE));
	show("x2-after-exchange", "x2");
	show("x3-after-exchange", "x3");
	T("rename-exchange-missing", renameat2(AT_FDCWD, "x2", AT_FDCWD, "missing", RENAME_EXCHANGE));
	T("rename-noreplace-and-exchange", renameat2(AT_FDCWD, "x2", AT_FDCWD, "x3", RENAME_NOREPLACE | RENAME_EXCHANGE));
	T("rename-bad-flag", renameat2(AT_FDCWD, "x2", AT_FDCWD, "x4", 1 << 20));

	/* mode and owner */
	T("chmod", chmod("a", 0600));
	st("a-0600", "a");
	T("chmod-missing", chmod("missing", 0600));
	T("chmod-high-bits", chmod("a", 0170644));
	st("a-high-bits", "a");
	T("chmod-sticky-dir", chmod("d", 01777));
	st("d-sticky", "d");
	T("chmod-setgid-dir", chmod("d", 02755));
	st("d-setgid", "d");
	T("chmod-setuid-file", chmod("a", 04755));
	st("a-setuid", "a");
	{
		int fd = open("a", O_WRONLY);
		N("write-to-setuid-file", write(fd, "z", 1));
		close(fd);
	}
	st("a-setuid-after-write", "a");
	chmod("a", 04755);
	T("chown-nothing", chown("a", -1, -1));
	st("a-setuid-after-chown", "a");
	T("chown-self", chown("a", getuid(), getgid()));
	T("chown-other-user", chown("a", getuid() + 1, -1));
	T("chown-root", chown("a", 0, 0));
	T("chown-own-group", chown("a", -1, getgid()));
	T("chown-missing", chown("missing", -1, -1));
	T("chown-symlink-no-follow", lchown("s2", getuid(), getgid()));
	T("fchmod-bad-descriptor", fchmod(-1, 0600));
	T("fchown-bad-descriptor", fchown(-1, -1, -1));
	{
		mode_t old = umask(077);
		put("um077", "x");
		T("mkdir-umask-077", mkdir("um077d", 0777));
		umask(old);
	}
	st("um077", "um077");
	st("um077d", "um077d");

	/* what the permission bits allow, to a user who owns the file */
	T("mkdir-ro", mkdir("ro", 0755));
	put("ro/f", "x");
	chmod("ro", 0500);
	opn("create-in-dir-without-write", "ro/x", O_CREAT | O_WRONLY, 0600);
	T("unlink-in-dir-without-write", unlink("ro/f"));
	T("mkdir-in-dir-without-write", mkdir("ro/x", 0755));
	T("rename-in-dir-without-write", rename("ro/f", "ro/g"));
	T("link-in-dir-without-write", link("a", "ro/l"));
	opn("open-in-dir-without-write", "ro/f", O_RDONLY, 0);
	chmod("ro", 0);
	opn("open-in-dir-without-search", "ro/f", O_RDONLY, 0);
	sf("stat-in-dir-without-search", "ro/f");
	T("access-in-dir-without-search", access("ro/f", F_OK));
	chmod("ro", 0700);
	put("nop", "x");
	chmod("nop", 0);
	opn("open-without-read", "nop", O_RDONLY, 0);
	opn("open-without-write", "nop", O_WRONLY, 0);
	T("access-read", access("nop", R_OK));
	T("access-exists", access("nop", F_OK));
	T("truncate-without-write", truncate("nop", 0));
	chmod("nop", 0200);
	opn("open-write-only-for-read", "nop", O_RDONLY, 0);
	opn("open-write-only-for-write", "nop", O_WRONLY, 0);
	T("access-write", access("nop", W_OK));
	T("access-exec", access("nop", X_OK));
	chmod("nop", 0644);
	T("access-exec-no-bit", access("nop", X_OK));
	T("access-bad-mode", access("nop", 8));

	/* times that were set */
	{
		struct timespec ts[2] = {{1000000000, 123456789}, {1500000000, 5}};
		T("utimensat", utimensat(AT_FDCWD, "a", ts, 0));
		times("a-times", "a");
		ts[0].tv_nsec = UTIME_OMIT;
		ts[1].tv_sec = 1600000000;
		ts[1].tv_nsec = 0;
		T("utimensat-omit-atime", utimensat(AT_FDCWD, "a", ts, 0));
		times("a-times-omit", "a");
		ts[0].tv_nsec = 1000000000;
		T("utimensat-bad-nsec", utimensat(AT_FDCWD, "a", ts, 0));
		T("utimensat-missing", utimensat(AT_FDCWD, "missing", ts, 0));
		struct timespec early[2] = {{0, 0}, {0, 0}};
		T("utimensat-epoch", utimensat(AT_FDCWD, "a", early, 0));
		times("a-times-epoch", "a");
		struct timespec pre[2] = {{-1, 0}, {-86400, 999999999}};
		T("utimensat-before-epoch", utimensat(AT_FDCWD, "a", pre, 0));
		times("a-times-before-epoch", "a");
	}

	/* special files */
	T("mkfifo", mkfifo("fifo", 0644));
	st("fifo", "fifo");
	T("mkfifo-exists", mkfifo("fifo", 0644));
	T("mknod-regular", mknod("nf", S_IFREG | 0644, 0));
	st("nf", "nf");
	T("mknod-char-device", mknod("cdev", S_IFCHR | 0600, makedev(1, 3)));
	T("mknod-socket", mknod("nsock", S_IFSOCK | 0600, 0));
	st("nsock", "nsock");
	T("mknod-bad-type", mknod("bad", S_IFDIR | 0755, 0));
	{
		struct sockaddr_un a = {.sun_family = AF_UNIX};
		strcpy(a.sun_path, "sock");
		int fd = socket(AF_UNIX, SOCK_STREAM, 0);
		T("bind-socket", bind(fd, (struct sockaddr *)&a, sizeof a));
		st("sock", "sock");
		int fd2 = socket(AF_UNIX, SOCK_STREAM, 0);
		T("bind-socket-again", bind(fd2, (struct sockaddr *)&a, sizeof a));
		T("unlink-socket", unlink("sock"));
		T("bind-socket-after-unlink", bind(fd2, (struct sockaddr *)&a, sizeof a));
		close(fd);
		close(fd2);
	}

	/* what is left */
	tree(".");
	return 0;
}
