/* what a program does to the extended attributes, the mode and the owner of a file that it holds open, by name and by the descriptor, while the file has a name, another name, and none, and of a descriptor that is not of a file of the tree */
#include <sys/mman.h>
#include <sys/xattr.h>

static void attr(const char *label, int fd, const char *name) {
	char buf[32] = {0};
	ssize_t n = fgetxattr(fd, name, buf, sizeof buf - 1);
	if (n < 0) printf("%s: %s\n", label, errname(errno));
	else printf("%s: %zd \"%s\"\n", label, n, buf);
}

static int by_name(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

/* the user.* names that the file has, in name order: the order of the list is the file system's own (a tmpfs gives the newest first, others the order they were made in) */
static void names(const char *label, int fd) {
	char buf[1024];
	ssize_t n = flistxattr(fd, buf, sizeof buf);
	if (n < 0) {
		printf("%s: %s\n", label, errname(errno));
		return;
	}
	char *list[64];
	int count = 0;
	for (char *p = buf; p < buf + n && count < 64; p += strlen(p) + 1)
		if (!strncmp(p, "user.", 5)) list[count++] = p;
	qsort(list, count, sizeof list[0], by_name);
	printf("%s: [", label);
	for (int i = 0; i < count; i++) printf(" %s", list[i]);
	printf(" ]\n");
}

/* whether the call failed, which is all that is asked of a call that is refused for a reason that is not the program's to tell */
#define F(label, call) do { errno = 0; long r_ = (long)(call); printf("%s: %s\n", label, r_ < 0 ? "failed" : "ok"); } while (0)

static void fst(const char *label, int fd) {
	struct stat s;
	describe(label, fstat(fd, &s), &s);
}

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	umask(022);
	mkdir(argv[1], 0755);
	if (chdir(argv[1]) < 0) {
		perror("chdir");
		return 2;
	}

	int fd = open("f", O_CREAT | O_RDWR, 0644);
	T("setxattr-by-name", setxattr("f", "user.a", "1", 1, 0));
	T("fsetxattr-with-a-name", fsetxattr(fd, "user.b", "22", 2, 0));
	attr("fgetxattr-a-with-a-name", fd, "user.a");
	attr("fgetxattr-b-with-a-name", fd, "user.b");
	names("flistxattr-with-a-name", fd);

	T("rename-while-open", rename("f", "g"));
	T("fsetxattr-with-another-name", fsetxattr(fd, "user.c", "333", 3, 0));
	{
		char buf[32] = {0};
		N("getxattr-by-the-other-name", getxattr("g", "user.c", buf, sizeof buf));
	}

	T("unlink-the-last-name", unlink("g"));
	/* what these calls answer of a file with no name depends on whether the guest's own kernel may open a descriptor of the supervisor's through /proc (a process that has the capability to trace the supervisor may, and no other), so what is told of them is what the file has after */
	(void)fsetxattr(fd, "user.d", "4444", 4, 0);
	attr("fgetxattr-a-with-no-name", fd, "user.a");
	attr("fgetxattr-d-with-no-name", fd, "user.d");
	names("flistxattr-with-no-name", fd);
	(void)fremovexattr(fd, "user.a");
	attr("fgetxattr-a-removed", fd, "user.a");
	(void)fsetxattr(fd, "user.b", "x", 1, XATTR_CREATE);
	(void)fsetxattr(fd, "user.zz", "x", 1, XATTR_REPLACE);
	T("fchmod-with-no-name", fchmod(fd, 0600));
	T("fchown-with-no-name", fchown(fd, getuid(), getgid()));
	fst("fstat-with-no-name", fd);
	attr("fgetxattr-b-after-the-changes", fd, "user.b");

	/* what is not a file of the tree: a pipe, which has no attributes, and which one kernel refuses as EPERM and a supervisor that cannot give its own kernel the descriptor as EACCES */
	int p[2];
	if (pipe(p) == 0) {
		F("fsetxattr-pipe", fsetxattr(p[0], "user.a", "1", 1, 0));
		F("fremovexattr-pipe", fremovexattr(p[0], "user.a"));
	}
	T("fsetxattr-bad-descriptor", fsetxattr(999, "user.a", "1", 1, 0));
	T("fremovexattr-bad-descriptor", fremovexattr(999, "user.a"));
	return 0;
}
