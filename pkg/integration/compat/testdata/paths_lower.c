/* What a program sees when it changes a file of the layer below that the user may not read (a tree given to it as the root, with its changes going to a layer over it), and what a listing of a directory is when it holds names of both layers and the program moves along it.  The same program is run on a copy of the tree on a real kernel.  The helpers are in common.h. */
#include <sys/syscall.h>
#include <sys/xattr.h>

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	umask(022);
	if (chdir(argv[1]) < 0) {
		perror("chdir");
		return 2;
	}

	/* a file of the layer below that may not be read is not one to copy, which everything that changes more than its mode needs */
	{
		struct timespec ts[2] = {{1000000000, 5}, {1500000000, 7}};
		T("chown-unreadable", chown("mode0", getuid(), getgid()));
		T("utimensat-unreadable", utimensat(AT_FDCWD, "mode1", ts, 0));
		T("truncate-write-only", truncate("wo", 0));
		T("setxattr-write-only", setxattr("wo", "user.x", "1", 1, 0));
		T("removexattr-write-only", removexattr("wo", "user.x"));
		T("link-unreadable", link("mode0", "mode0-link"));
		T("rename-unreadable", rename("mode1", "mode1-moved"));
	}

	/* a name of the layer below exchanged with one of the layer over it */
	put("u", "upper");
	T("rename-exchange-lower-with-new", renameat2(AT_FDCWD, "f1", AT_FDCWD, "u", RENAME_EXCHANGE));
	show("u-after-exchange", "u");
	show("f1-after-exchange", "f1");

	/* a directory that holds names of the layer below and of the layer over it, which is listed by the supervisor, and moved along */
	put("d/new", "x");
	{
		int fd = open("d", O_RDONLY | O_DIRECTORY);
		N("seek-dir-bad-whence", lseek(fd, 0, 99));
		N("seek-dir-negative-offset", lseek(fd, -1, SEEK_SET));
		N("seek-dir-start", lseek(fd, 0, SEEK_SET));
#ifdef SYS_lseek
		N("seek-dir-raw-bad-whence", syscall(SYS_lseek, fd, 0, 99));
		N("seek-dir-raw-negative-offset", syscall(SYS_lseek, fd, -1L, SEEK_SET));
		N("seek-dir-raw-start", syscall(SYS_lseek, fd, 0, SEEK_SET));
#endif
#ifdef SYS__llseek
		{
			long long result = 0;
			N("llseek-dir-bad-whence", syscall(SYS__llseek, fd, 0, 0, &result, 99));
			N("llseek-dir-start", syscall(SYS__llseek, fd, 0, 0, &result, SEEK_SET));
		}
#endif
		close(fd);
	}
	return 0;
}
