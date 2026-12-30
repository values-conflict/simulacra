/* What linkat answers when the file it makes a name for is given by a descriptor: by the empty name and AT_EMPTY_PATH, which the kernel allows only a caller that can read any file, or by the link of the descriptor in /proc with AT_SYMLINK_FOLLOW, which is how a file made with no name is given one.  The helpers (T, N, st, sf, ...) and the includes are in common.h, which the test puts before this. */
#include <sys/syscall.h>

/* a name of n letters */
static const char *name_of(int n) {
	static char name[4200];
	memset(name, 'n', n);
	name[n] = 0;
	return name;
}

int main(int argc, char **argv) {
	char link[64], other[64];
	if (argc < 2) return 2;
	umask(022);
	mkdir(argv[1], 0755);
	if (chdir(argv[1]) < 0) {
		perror("chdir");
		return 2;
	}
	put("a", "x");
	mkdir("ro", 0755);
	mkdir("d", 0755);
	symlink("a", "s");
	symlink("nothing", "dang");
	int fd = open("a", O_RDWR);
	snprintf(link, sizeof link, "/proc/self/fd/%d", fd);

	/* AT_EMPTY_PATH: a name that is not empty is a name, and an empty one is the descriptor's own file, */
	T("linkat-empty-path-with-a-name", linkat(fd, "a", AT_FDCWD, "e1", AT_EMPTY_PATH));
	T("linkat-empty-path-bad-name-address", syscall(SYS_linkat, fd, (void *)1, AT_FDCWD, "e2", AT_EMPTY_PATH));

	/* AT_SYMLINK_FOLLOW: the file that a link leads to, or the one that a descriptor is */
	T("linkat-follow-empty-name", linkat(AT_FDCWD, "", AT_FDCWD, "f1", AT_SYMLINK_FOLLOW));
	T("linkat-follow-a-name", linkat(AT_FDCWD, "s", AT_FDCWD, "f2", AT_SYMLINK_FOLLOW));
	st("f2", "f2");
	T("linkat-no-follow-a-name", linkat(AT_FDCWD, "s", AT_FDCWD, "f2b", 0));
	st("f2b", "f2b");
	T("linkat-follow-missing", linkat(AT_FDCWD, "missing", AT_FDCWD, "f3", AT_SYMLINK_FOLLOW));
	T("linkat-follow-dangling", linkat(AT_FDCWD, "dang", AT_FDCWD, "f3b", AT_SYMLINK_FOLLOW));
	T("linkat-follow-bad-name-address", syscall(SYS_linkat, AT_FDCWD, (void *)1, AT_FDCWD, "f3c", AT_SYMLINK_FOLLOW));
	T("linkat-follow-the-working-directory", linkat(AT_FDCWD, "/proc/self/cwd", AT_FDCWD, "f4", AT_SYMLINK_FOLLOW));
	/* the root is a directory, which is refused: with EXDEV where the name is on another mount than the root (a runner that keeps its scratch directory on one of its own), where the kernel looks at the mounts first, and with EPERM where it is not */
	errno = 0;
	long root_link = linkat(AT_FDCWD, "/proc/self/root", AT_FDCWD, "f4b", AT_SYMLINK_FOLLOW);
	if (root_link < 0 && (errno == EPERM || errno == EXDEV)) printf("linkat-follow-the-root-of-the-process: refused\n");
	else printf("linkat-follow-the-root-of-the-process: %s\n", root_link < 0 ? errname(errno) : "ok");
	T("linkat-follow-a-namespace", linkat(AT_FDCWD, "/proc/self/ns/mnt", AT_FDCWD, "f4c", AT_SYMLINK_FOLLOW));

	/* the link of a descriptor, to a name that may not be made */
	T("linkat-descriptor", linkat(AT_FDCWD, link, AT_FDCWD, "f5", AT_SYMLINK_FOLLOW));
	st("f5", "f5");
	T("linkat-descriptor-name-exists", linkat(AT_FDCWD, link, AT_FDCWD, "f5", AT_SYMLINK_FOLLOW));
	T("linkat-descriptor-into-a-missing-directory", linkat(AT_FDCWD, link, AT_FDCWD, "nodir/x", AT_SYMLINK_FOLLOW));
	T("linkat-descriptor-into-a-file", linkat(AT_FDCWD, link, AT_FDCWD, "a/x", AT_SYMLINK_FOLLOW));
	T("linkat-descriptor-trailing-slash", linkat(AT_FDCWD, link, AT_FDCWD, "f6/", AT_SYMLINK_FOLLOW));
	chmod("ro", 0500);
	T("linkat-descriptor-into-a-directory-without-write", linkat(AT_FDCWD, link, AT_FDCWD, "ro/x", AT_SYMLINK_FOLLOW));
	chmod("ro", 0755);
	T("linkat-descriptor-into-a-directory-of-another-filesystem", linkat(AT_FDCWD, link, AT_FDCWD, "/dev/shm/simulacra-compat-link", AT_SYMLINK_FOLLOW));
	unlink("/dev/shm/simulacra-compat-link");
	T("linkat-descriptor-name-over-the-limit", linkat(AT_FDCWD, link, AT_FDCWD, name_of(300), AT_SYMLINK_FOLLOW));

	/* the descriptor is not a file that can be given a name */
	{
		int dir = open("d", O_RDONLY | O_DIRECTORY), path = open("a", O_PATH), pair[2], gone = open("a", O_RDONLY);
		if (pipe(pair) < 0) return 2;
		snprintf(other, sizeof other, "/proc/self/fd/%d", dir);
		T("linkat-descriptor-of-a-directory", linkat(AT_FDCWD, other, AT_FDCWD, "g1", AT_SYMLINK_FOLLOW));
		snprintf(other, sizeof other, "/proc/self/fd/%d", path);
		T("linkat-descriptor-opath", linkat(AT_FDCWD, other, AT_FDCWD, "g2", AT_SYMLINK_FOLLOW));
		st("g2", "g2");
		snprintf(other, sizeof other, "/proc/self/fd/%d", pair[0]);
		T("linkat-descriptor-of-a-pipe", linkat(AT_FDCWD, other, AT_FDCWD, "g3", AT_SYMLINK_FOLLOW));
		snprintf(other, sizeof other, "/proc/self/fd/%d", gone);
		close(gone);
		T("linkat-descriptor-closed", linkat(AT_FDCWD, other, AT_FDCWD, "g4", AT_SYMLINK_FOLLOW));
		close(dir);
		close(path);
		close(pair[0]);
		close(pair[1]);
	}
	/* a file that has lost its names keeps the one that it is given */
	{
		int lone = open("lone", O_CREAT | O_RDWR, 0644);
		snprintf(other, sizeof other, "/proc/self/fd/%d", lone);
		T("write-to-a-file-that-is-to-be-unlinked", write(lone, "kept", 4));
		T("unlink-an-open-file", unlink("lone"));
		T("linkat-descriptor-of-an-unlinked-file", linkat(AT_FDCWD, other, AT_FDCWD, "lone-again", AT_SYMLINK_FOLLOW));
		show("lone-again-content", "lone-again");
		close(lone);
	}
	close(fd);
	tree(".");
	return 0;
}
