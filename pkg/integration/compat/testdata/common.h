/* What the programs that are run on each kernel have in common: they say what they saw as a list, one line for each thing, by label and then what it was (what a call answered by name, the fields of a stat that do not vary from one run or one filesystem to another), which the test compares line by line.  Nothing is printed that varies (inode numbers, devices, the size of a directory, times that were not set). */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

static const char *errname(int e) {
	switch (e) {
#define E(x) case x: return #x;
	E(EPERM) E(ENOENT) E(EIO) E(ENXIO) E(EBADF) E(EAGAIN) E(ENOMEM) E(EACCES) E(EFAULT) E(EBUSY) E(EEXIST) E(EXDEV) E(ENODEV)
	E(ENOTDIR) E(EISDIR) E(EINVAL) E(ENFILE) E(EMFILE) E(ENOTTY) E(ETXTBSY) E(EFBIG) E(ENOSPC) E(ESPIPE) E(EROFS) E(EMLINK)
	E(EPIPE) E(ENAMETOOLONG) E(ENOSYS) E(ENOTEMPTY) E(ELOOP) E(EOVERFLOW) E(EOPNOTSUPP) E(EADDRINUSE) E(ECONNREFUSED)
#undef E
	}
	static char buf[16];
	snprintf(buf, sizeof buf, "errno%d", e);
	return buf;
}

/* T says whether the call worked, N what number it gave, and both name the error it gave if it failed */
#define T(label, call) do { errno = 0; long r_ = (long)(call); if (r_ < 0) printf("%s: %s\n", label, errname(errno)); else printf("%s: ok\n", label); } while (0)
#define N(label, call) do { errno = 0; long r_ = (long)(call); if (r_ < 0) printf("%s: %s\n", label, errname(errno)); else printf("%s: %ld\n", label, r_); } while (0)

static void opn(const char *label, const char *path, int flags, int mode) {
	errno = 0;
	int fd = open(path, flags, mode);
	if (fd < 0) {
		printf("%s: %s\n", label, errname(errno));
		return;
	}
	printf("%s: ok\n", label);
	close(fd);
}

static void put(const char *path, const char *data) {
	int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	if (fd >= 0) {
		if (write(fd, data, strlen(data)) < 0) perror("put");
		close(fd);
	}
}

static void show(const char *label, const char *path) {
	char buf[32] = {0};
	int fd = open(path, O_RDONLY);
	if (fd < 0) {
		printf("%s: %s\n", label, errname(errno));
		return;
	}
	ssize_t n = read(fd, buf, sizeof buf - 1);
	close(fd);
	printf("%s: %zd \"", label, n);
	for (ssize_t i = 0; i < n; i++) {
		if (buf[i] == '\n') printf("\\n");
		else putchar(buf[i]);
	}
	printf("\"\n");
}

static char kind(mode_t m) {
	return S_ISREG(m) ? 'f' : S_ISDIR(m) ? 'd' : S_ISLNK(m) ? 'l' : S_ISFIFO(m) ? 'p' : S_ISSOCK(m) ? 's' : S_ISCHR(m) ? 'c' : S_ISBLK(m) ? 'b' : '?';
}

static void describe(const char *label, int r, struct stat *s) {
	if (r < 0) {
		printf("%s: %s\n", label, errname(errno));
		return;
	}
	printf("%s: %c %04o nlink=%lu size=%ld uid=%u gid=%u\n", label, kind(s->st_mode), (unsigned)(s->st_mode & 07777), (unsigned long)s->st_nlink, S_ISDIR(s->st_mode) ? -1L : (long)s->st_size, s->st_uid, s->st_gid);
}

/* st does not follow a final symbolic link, sf does */
static void st(const char *label, const char *path) {
	struct stat s;
	describe(label, lstat(path, &s), &s);
}

static void sf(const char *label, const char *path) {
	struct stat s;
	describe(label, stat(path, &s), &s);
}

static void times(const char *label, const char *path) {
	struct stat s;
	if (stat(path, &s) < 0) {
		printf("%s: %s\n", label, errname(errno));
		return;
	}
	printf("%s: atime=%ld.%09ld mtime=%ld.%09ld\n", label, (long)s.st_atim.tv_sec, s.st_atim.tv_nsec, (long)s.st_mtim.tv_sec, s.st_mtim.tv_nsec);
}

static int byname(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

/* every name below dir, sorted, with its kind and mode */
static void tree(const char *dir) {
	DIR *d = opendir(dir);
	if (!d) return;
	char *names[256];
	int n = 0;
	for (struct dirent *e; (e = readdir(d)) && n < 256; )
		if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) names[n++] = strdup(e->d_name);
	closedir(d);
	qsort(names, n, sizeof *names, byname);
	for (int i = 0; i < n; i++) {
		char path[512];
		snprintf(path, sizeof path, "%s/%s", dir, names[i]);
		struct stat s;
		if (lstat(path, &s) < 0) {
			printf("tree %s: %s\n", path, errname(errno));
		} else {
			printf("tree %s: %c %04o nlink=%lu\n", path, kind(s.st_mode), (unsigned)(s.st_mode & 07777), (unsigned long)s.st_nlink);
			if (S_ISDIR(s.st_mode)) tree(path);
		}
		free(names[i]);
	}
}

