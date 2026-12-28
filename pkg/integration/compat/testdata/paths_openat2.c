/* What openat2 answers: the size of its structure (too small, larger with nothing in the added part, larger with something in it), the flags and resolve flags that it refuses, and each restriction of where a name may lead (below the directory, in the root, no links, no links of /proc, no other filesystem).  The helpers (T, N, st, sf, ...) and the includes are in common.h, which the test puts before this. */
#include <stdint.h>
/* a name of n letters */
static const char *name_of(int n) {
	static char name[4200];
	memset(name, 'n', n);
	name[n] = 0;
	return name;
}

#include <sys/syscall.h>

#ifndef SYS_openat2
#define SYS_openat2 437
#endif

/* the struct open_how of the kernel, and the flags of its resolve field */
struct how {
	uint64_t flags, mode, resolve;
};
#define R_NO_XDEV 0x01
#define R_NO_MAGICLINKS 0x02
#define R_NO_SYMLINKS 0x04
#define R_BENEATH 0x08
#define R_IN_ROOT 0x10

static void oa2(const char *label, long dfd, const char *path, uint64_t flags, uint64_t mode, uint64_t resolve) {
	struct how h = {flags, mode, resolve};
	errno = 0;
	long fd = syscall(SYS_openat2, dfd, path, &h, sizeof h);
	if (fd < 0) {
		printf("%s: %s\n", label, errname(errno));
		return;
	}
	printf("%s: ok\n", label);
	close(fd);
}

/* the structure is of the size given, with the added bytes as given */
static void oa2_sized(const char *label, size_t size, int tail, int pointer_is_null) {
	static char area[8192];
	struct how h = {O_RDONLY, 0, 0};
	memset(area, 0, sizeof area);
	memcpy(area, &h, sizeof h);
	if (tail) area[size - 1] = 1;
	errno = 0;
	long fd = syscall(SYS_openat2, AT_FDCWD, "a", pointer_is_null ? NULL : area, size);
	if (fd < 0) {
		printf("%s: %s\n", label, errname(errno));
		return;
	}
	printf("%s: ok\n", label);
	close(fd);
}

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	umask(022);
	mkdir(argv[1], 0755);
	if (chdir(argv[1]) < 0) {
		perror("chdir");
		return 2;
	}
	put("a", "x");
	mkdir("d", 0755);
	mkdir("d/sub", 0755);
	put("d/f", "f");
	put("d/sub/g", "g");
	symlink("f", "d/in");
	symlink("..", "d/up");
	symlink("../a", "d/out");
	symlink("/d/f", "d/abs");
	symlink("d/f", "lnk");
	int cwd = open(".", O_PATH | O_DIRECTORY), dir = open("d", O_PATH | O_DIRECTORY), file = open("a", O_RDONLY);
	char link[64];

	/* the size of the structure */
	oa2_sized("size-0", 0, 0, 0);
	oa2_sized("size-23", 23, 0, 0);
	oa2_sized("size-24", 24, 0, 0);
	oa2_sized("size-32", 32, 0, 0);
	oa2_sized("size-32-with-something-in-the-added-part", 32, 1, 0);
	oa2_sized("size-4096", 4096, 0, 0);
	oa2_sized("size-4096-with-something-in-the-added-part", 4096, 1, 0);
	oa2_sized("size-4097", 4097, 0, 0);
	oa2_sized("structure-at-no-address", 24, 0, 1);

	/* what it refuses in the flags */
	oa2("plain", AT_FDCWD, "a", O_RDONLY, 0, 0);
	oa2("unknown-flag", AT_FDCWD, "a", O_RDONLY | (1ULL << 40), 0, 0);
	oa2("mode-without-create", AT_FDCWD, "a", O_RDONLY, 0644, 0);
	oa2("mode-with-high-bits", AT_FDCWD, "o0", O_WRONLY | O_CREAT, 0x10000, 0);
	oa2("unknown-resolve-flag", AT_FDCWD, "a", O_RDONLY, 0, 0x100);
	oa2("beneath-and-in-root", cwd, "a", O_RDONLY, 0, R_BENEATH | R_IN_ROOT);
	oa2("opath-with-write", AT_FDCWD, "a", O_PATH | O_RDWR, 0, 0);
	oa2("opath-with-create", AT_FDCWD, "a", O_PATH | O_CREAT, 0644, 0);
	oa2("opath-directory", AT_FDCWD, "d", O_PATH | O_DIRECTORY, 0, 0);
	oa2("opath-nofollow", AT_FDCWD, "lnk", O_PATH | O_NOFOLLOW, 0, 0);

	/* the name and the directory it is read from */
	oa2("empty-name", AT_FDCWD, "", O_RDONLY, 0, 0);
	oa2("name-at-no-address", AT_FDCWD, NULL, O_RDONLY, 0, 0);
	oa2("name-over-the-limit", AT_FDCWD, name_of(300), O_RDONLY, 0, 0);
	oa2("missing", AT_FDCWD, "missing", O_RDONLY, 0, 0);
	oa2("relative-to-a-directory", dir, "f", O_RDONLY, 0, 0);
	oa2("relative-to-a-file", file, "x", O_RDONLY, 0, 0);
	oa2("relative-to-a-closed-descriptor", 99, "a", O_RDONLY, 0, 0);
	oa2("absolute-with-a-closed-descriptor", 99, "/", O_RDONLY | O_DIRECTORY, 0, 0);
	oa2("absolute-with-a-file", file, "/", O_RDONLY | O_DIRECTORY, 0, 0);

	/* what is made */
	oa2("create", AT_FDCWD, "o1", O_WRONLY | O_CREAT, 0640, 0);
	st("o1", "o1");
	oa2("create-excl", AT_FDCWD, "o2", O_WRONLY | O_CREAT | O_EXCL, 0600, 0);
	st("o2", "o2");
	oa2("create-excl-exists", AT_FDCWD, "o2", O_WRONLY | O_CREAT | O_EXCL, 0600, 0);
	oa2("create-in-a-directory", dir, "o3", O_WRONLY | O_CREAT | O_EXCL, 0644, 0);
	st("d/o3", "d/o3");
	oa2("create-through-a-link", AT_FDCWD, "d/in2", O_WRONLY | O_CREAT, 0600, R_NO_SYMLINKS);
	oa2("create-beneath", dir, "o4", O_WRONLY | O_CREAT | O_EXCL, 0600, R_BENEATH);
	st("d/o4", "d/o4");
	oa2("create-in-root", dir, "/o5", O_WRONLY | O_CREAT | O_EXCL, 0600, R_IN_ROOT);
	st("d/o5", "d/o5");
	oa2("truncate", AT_FDCWD, "o1", O_WRONLY | O_TRUNC, 0, 0);

	/* where a name may lead */
	oa2("beneath", dir, "f", O_RDONLY, 0, R_BENEATH);
	oa2("beneath-down", dir, "sub/g", O_RDONLY, 0, R_BENEATH);
	oa2("beneath-down-and-back", dir, "sub/../f", O_RDONLY, 0, R_BENEATH);
	oa2("beneath-dotdot", dir, "../a", O_RDONLY, 0, R_BENEATH);
	oa2("beneath-dotdot-and-back", dir, "../d/f", O_RDONLY, 0, R_BENEATH);
	oa2("beneath-absolute", dir, "/d/f", O_RDONLY, 0, R_BENEATH);
	oa2("beneath-link-inside", dir, "in", O_RDONLY, 0, R_BENEATH);
	oa2("beneath-link-up", dir, "up/a", O_RDONLY, 0, R_BENEATH);
	oa2("beneath-link-out", dir, "out", O_RDONLY, 0, R_BENEATH);
	oa2("beneath-link-absolute", dir, "abs", O_RDONLY, 0, R_BENEATH);
	oa2("in-root", dir, "f", O_RDONLY, 0, R_IN_ROOT);
	oa2("in-root-absolute", cwd, "/d/f", O_RDONLY, 0, R_IN_ROOT);
	oa2("in-root-dotdot", dir, "../f", O_RDONLY, 0, R_IN_ROOT);
	oa2("in-root-dotdot-past-the-root", dir, "../../../f", O_RDONLY, 0, R_IN_ROOT);
	oa2("in-root-link-up", dir, "up/f", O_RDONLY, 0, R_IN_ROOT);
	oa2("in-root-link-out", dir, "out", O_RDONLY, 0, R_IN_ROOT);
	oa2("in-root-link-absolute", cwd, "d/abs", O_RDONLY, 0, R_IN_ROOT);
	oa2("in-root-link-absolute-from-below", dir, "abs", O_RDONLY, 0, R_IN_ROOT);
	oa2("in-root-only-slashes", dir, "/", O_RDONLY | O_DIRECTORY, 0, R_IN_ROOT);
	oa2("no-symlinks-plain", cwd, "d/f", O_RDONLY, 0, R_NO_SYMLINKS);
	oa2("no-symlinks-last", cwd, "lnk", O_RDONLY, 0, R_NO_SYMLINKS);
	oa2("no-symlinks-middle", cwd, "d/up/a", O_RDONLY, 0, R_NO_SYMLINKS);
	oa2("no-symlinks-nofollow-last", cwd, "lnk", O_PATH | O_NOFOLLOW, 0, R_NO_SYMLINKS);
	snprintf(link, sizeof link, "/proc/self/fd/%d", file);
	oa2("magic-link", AT_FDCWD, link, O_RDONLY, 0, 0);
	oa2("no-magiclinks", AT_FDCWD, link, O_RDONLY, 0, R_NO_MAGICLINKS);
	oa2("no-magiclinks-plain", AT_FDCWD, "d/f", O_RDONLY, 0, R_NO_MAGICLINKS);
	oa2("no-magiclinks-cwd", AT_FDCWD, "/proc/self/cwd", O_RDONLY | O_DIRECTORY, 0, R_NO_MAGICLINKS);
	oa2("no-xdev-plain", AT_FDCWD, "d/f", O_RDONLY, 0, R_NO_XDEV);
	oa2("no-xdev-into-proc", AT_FDCWD, "/proc/self/status", O_RDONLY, 0, R_NO_XDEV);
	oa2("no-xdev-into-dev", AT_FDCWD, "/dev/null", O_RDONLY, 0, R_NO_XDEV);
	oa2("no-xdev-proc-root", AT_FDCWD, "/proc", O_RDONLY | O_DIRECTORY, 0, R_NO_XDEV);
	oa2("no-xdev-proc-root-without", AT_FDCWD, "/proc", O_RDONLY | O_DIRECTORY, 0, 0);
	close(cwd);
	close(dir);
	close(file);
	tree(".");
	return 0;
}
