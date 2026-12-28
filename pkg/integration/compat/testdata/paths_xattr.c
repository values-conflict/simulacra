/* What the calls that read and change extended attributes answer: the names of each namespace, the flags, a buffer with less room than the answer or none, a name that is empty or too long, a file that cannot be read or written, a descriptor in place of a name.  It runs over a tree of its own, since the host's files keep an attribute only as their filesystem does.  The helpers (T, N, st, sf, ...) and the includes are in common.h, which the test puts before this. */
#include <sys/syscall.h>
#include <sys/xattr.h>

/* a name of n letters */
static const char *name_of(int n) {
	static char name[4200];
	memset(name, 'n', n);
	name[n] = 0;
	return name;
}

/* the names of the user namespace that the list says, in order, which are the same on any filesystem: others (a security label of the host) are not the program's */
static int compare_names(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static void user_names(const char *label, ssize_t n, const char *list) {
	if (n < 0) {
		printf("%s: %s\n", label, errname(errno));
		return;
	}
	const char *names[32];
	int count = 0;
	for (const char *p = list; p < list + n && count < 32; p += strlen(p) + 1)
		if (!strncmp(p, "user.", 5)) names[count++] = p;
	qsort(names, count, sizeof *names, compare_names); /* the order is the filesystem's */
	char out[512] = "";
	for (int i = 0; i < count; i++) strcat(strcat(out, names[i]), " ");
	printf("%s: %s\n", label, out);
}

/* F says only whether the call failed, for what a filesystem answers in its own way (a name of a namespace that it has no handler for is ENODATA on one, and not supported on another) */
#define F(label, call) do { errno = 0; long r_ = (long)(call); printf("%s: %s\n", label, r_ < 0 ? "error" : "ok"); } while (0)

int main(int argc, char **argv) {
	char buf[1024];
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
	symlink("nothing", "dang");
	mkfifo("f", 0644);
	put("wo", "x");
	chmod("wo", 0200);
	put("ro", "x");
	chmod("ro", 0400);

	/* what is set can be read, listed and removed, by name, by link and by descriptor */
	T("setxattr-user", setxattr("a", "user.one", "1", 1, 0));
	N("getxattr-user", getxattr("a", "user.one", buf, sizeof buf));
	N("getxattr-size-query", getxattr("a", "user.one", NULL, 0));
	N("getxattr-no-room-for-the-value", getxattr("a", "user.one", buf, 0) < 0 ? -1 : getxattr("a", "user.one", buf, 0));
	T("setxattr-user-two", setxattr("a", "user.two", "22", 2, 0));
	T("setxattr-user-three", setxattr("a", "user.three", "333", 3, 0));
	N("getxattr-short-buffer", getxattr("a", "user.three", buf, 2));
	N("getxattr-exact-buffer", getxattr("a", "user.three", buf, 3));
	N("lgetxattr-through-a-link", lgetxattr("s", "user.one", buf, sizeof buf));
	N("getxattr-through-a-link", getxattr("s", "user.one", buf, sizeof buf));
	N("getxattr-missing-name", getxattr("a", "user.nothing", buf, sizeof buf));
	N("getxattr-missing-file", getxattr("missing", "user.one", buf, sizeof buf));
	N("getxattr-dangling-link", getxattr("dang", "user.one", buf, sizeof buf));
	N("getxattr-empty-name", getxattr("a", "", buf, sizeof buf));
	N("getxattr-name-over-the-limit", getxattr("a", name_of(256), buf, sizeof buf));
	F("getxattr-name-of-the-limit", getxattr("a", name_of(255), buf, sizeof buf));
	N("getxattr-name-over-a-page", getxattr("a", name_of(4100), buf, sizeof buf));
	F("getxattr-no-namespace", getxattr("a", "novalue", buf, sizeof buf));
	F("getxattr-unknown-namespace", getxattr("a", "weird.x", buf, sizeof buf));
	N("getxattr-trusted", getxattr("a", "trusted.x", buf, sizeof buf));
	N("getxattr-security", getxattr("a", "security.x", buf, sizeof buf));
	F("getxattr-system", getxattr("a", "system.x", buf, sizeof buf));
	N("listxattr-size-query-is-more-than-none", listxattr("a", NULL, 0) > 0 ? 1 : 0);
	N("listxattr-no-room", listxattr("a", buf, 1) < 0 ? -1 : 0);
	user_names("listxattr", listxattr("a", buf, sizeof buf), buf);
	user_names("listxattr-through-a-link", listxattr("s", buf, sizeof buf), buf);
	user_names("llistxattr-of-a-link", llistxattr("s", buf, sizeof buf), buf);
	user_names("listxattr-missing-file", listxattr("missing", buf, sizeof buf), buf);
	user_names("listxattr-a-directory", listxattr("d", buf, sizeof buf), buf);
	user_names("listxattr-a-fifo", listxattr("f", buf, sizeof buf), buf);

	/* what may not be set */
	T("setxattr-create-exists", setxattr("a", "user.one", "2", 1, XATTR_CREATE));
	T("setxattr-replace-missing", setxattr("a", "user.five", "2", 1, XATTR_REPLACE));
	T("setxattr-create-and-replace-exists", setxattr("a", "user.one", "2", 1, XATTR_CREATE | XATTR_REPLACE));
	T("setxattr-create-and-replace-missing", setxattr("a", "user.five", "2", 1, XATTR_CREATE | XATTR_REPLACE));
	T("setxattr-unknown-flag", setxattr("a", "user.five", "2", 1, 4));
	T("setxattr-replace", setxattr("a", "user.one", "11", 2, XATTR_REPLACE));
	N("getxattr-replaced", getxattr("a", "user.one", buf, sizeof buf));
	T("setxattr-empty-value", setxattr("a", "user.empty", "", 0, 0));
	N("getxattr-empty-value", getxattr("a", "user.empty", buf, sizeof buf));
	T("setxattr-empty-name", setxattr("a", "", "2", 1, 0));
	T("setxattr-name-over-the-limit", setxattr("a", name_of(256), "2", 1, 0));
	T("setxattr-name-over-a-page", setxattr("a", name_of(4100), "2", 1, 0));
	T("setxattr-name-over-the-limit-on-a-missing-file", setxattr("missing", name_of(256), "2", 1, 0));
	T("setxattr-no-namespace", setxattr("a", "novalue", "2", 1, 0));
	T("setxattr-unknown-namespace", setxattr("a", "weird.x", "2", 1, 0));
	T("setxattr-system", setxattr("a", "system.x", "2", 1, 0));
	T("setxattr-missing-file", setxattr("missing", "user.one", "2", 1, 0));
	T("setxattr-dangling-link", setxattr("dang", "user.one", "2", 1, 0));
	T("lsetxattr-on-a-link", lsetxattr("s", "user.l", "2", 1, 0));
	T("setxattr-value-at-no-address", setxattr("a", "user.p", (void *)1, 4, 0));
	T("setxattr-on-a-directory", setxattr("d", "user.d", "2", 1, 0));
	T("setxattr-on-a-fifo", setxattr("f", "user.d", "2", 1, 0));
	T("setxattr-without-write", setxattr("ro", "user.r", "2", 1, 0));
	T("setxattr-write-only", setxattr("wo", "user.w", "2", 1, 0));
	N("getxattr-write-only", getxattr("wo", "user.w", buf, sizeof buf));
	T("setxattr-read-only-name-of-a-file-that-is-read-only", getxattr("ro", "user.r", buf, sizeof buf) < 0 ? -1 : 0);
	if (getuid() != 0) { /* what the kernel keeps for a root that has the capability, which a container's root need not have */
		T("setxattr-trusted", setxattr("a", "trusted.x", "2", 1, 0));
		T("setxattr-security", setxattr("a", "security.x", "2", 1, 0));
		T("removexattr-trusted", removexattr("a", "trusted.x"));
		T("removexattr-security", removexattr("a", "security.x"));
	}

	/* what is removed */
	T("removexattr-user", removexattr("a", "user.five"));
	T("removexattr-user-exists", removexattr("a", "user.empty"));
	T("removexattr-user-again", removexattr("a", "user.empty"));
	T("removexattr-empty-name", removexattr("a", ""));
	T("removexattr-name-over-the-limit", removexattr("a", name_of(256)));
	T("removexattr-no-namespace", removexattr("a", "novalue"));
	T("removexattr-unknown-namespace", removexattr("a", "weird.x"));
	T("removexattr-missing-file", removexattr("missing", "user.one"));
	T("lremovexattr-on-a-link", lremovexattr("s", "user.one"));
	T("removexattr-without-write", removexattr("ro", "user.r"));
	T("removexattr-on-a-fifo", removexattr("f", "user.d"));

	/* a descriptor in place of a name */
	{
		int fd = open("a", O_RDONLY), rw = open("a", O_RDWR), path = open("a", O_PATH), dir = open("d", O_RDONLY | O_DIRECTORY), pair[2];
		if (pipe(pair) < 0) return 2;
		N("fgetxattr", fgetxattr(fd, "user.three", buf, sizeof buf));
		N("fgetxattr-short-buffer", fgetxattr(fd, "user.three", buf, 1));
		N("fgetxattr-size-query", fgetxattr(fd, "user.three", NULL, 0));
		N("fgetxattr-missing-name", fgetxattr(fd, "user.nothing", buf, sizeof buf));
		N("fgetxattr-empty-name", fgetxattr(fd, "", buf, sizeof buf));
		N("fgetxattr-name-over-the-limit", fgetxattr(fd, name_of(256), buf, sizeof buf));
		N("fgetxattr-trusted", fgetxattr(fd, "trusted.x", buf, sizeof buf));
		N("fgetxattr-bad-descriptor", fgetxattr(99, "user.three", buf, sizeof buf));
		N("fgetxattr-a-pipe", fgetxattr(pair[0], "user.three", buf, sizeof buf));
		N("fgetxattr-opath", fgetxattr(path, "user.three", buf, sizeof buf));
		N("fgetxattr-a-directory", fgetxattr(dir, "user.d", buf, sizeof buf));
		N("flistxattr-no-room", flistxattr(fd, buf, 1) < 0 ? -1 : 0);
		N("flistxattr-size-query-is-more-than-none", flistxattr(fd, NULL, 0) > 0 ? 1 : 0);
		user_names("flistxattr", flistxattr(fd, buf, sizeof buf), buf);
		user_names("flistxattr-a-pipe", flistxattr(pair[0], buf, sizeof buf), buf);
		user_names("flistxattr-bad-descriptor", flistxattr(99, buf, sizeof buf), buf);
		T("fsetxattr", fsetxattr(rw, "user.f", "ff", 2, 0));
		N("fgetxattr-set-by-descriptor", getxattr("a", "user.f", buf, sizeof buf));
		T("fsetxattr-name-over-the-limit", fsetxattr(rw, name_of(256), "ff", 2, 0));
		T("fsetxattr-empty-name", fsetxattr(rw, "", "ff", 2, 0));
		T("fsetxattr-unknown-namespace", fsetxattr(rw, "weird.x", "ff", 2, 0));
		T("fsetxattr-bad-descriptor", fsetxattr(99, "user.f", "ff", 2, 0));
		T("fsetxattr-opath", fsetxattr(path, "user.f", "ff", 2, 0));
		T("fremovexattr", fremovexattr(rw, "user.f"));
		T("fremovexattr-again", fremovexattr(rw, "user.f"));
		T("fremovexattr-name-over-the-limit", fremovexattr(rw, name_of(256)));
		T("fremovexattr-bad-descriptor", fremovexattr(99, "user.f"));
		/* a file that has lost its name is still the file that the descriptor holds */
		put("gone", "x");
		int lone = open("gone", O_RDWR);
		T("setxattr-before-the-name-is-lost", fsetxattr(lone, "user.gone", "g", 1, 0));
		T("unlink-the-file-that-is-held", unlink("gone"));
		N("fgetxattr-after-the-name-is-lost", fgetxattr(lone, "user.gone", buf, sizeof buf));
		user_names("flistxattr-after-the-name-is-lost", flistxattr(lone, buf, sizeof buf), buf);
		T("fsetxattr-after-the-name-is-lost", fsetxattr(lone, "user.gone2", "g", 1, 0));
		T("fremovexattr-after-the-name-is-lost", fremovexattr(lone, "user.gone"));
		close(lone);
		close(fd);
		close(rw);
		close(path);
		close(dir);
		close(pair[0]);
		close(pair[1]);
	}
	user_names("listxattr-at-the-end", listxattr("a", buf, sizeof buf), buf);
	return 0;
}
