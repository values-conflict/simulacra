/* What a program sees of files it did not make: the tree below each directory it is given, with the type, mode, link count, owner, size and time of every entry, and where each link leads, in the order of the names.  The same program is run on a real kernel and on simulacra, and the lists are compared: the host's files are the same to both, so every difference is one that simulacra makes. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <unistd.h>

static int byname(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static char kind(mode_t m) {
	return S_ISREG(m) ? 'f' : S_ISDIR(m) ? 'd' : S_ISLNK(m) ? 'l' : S_ISFIFO(m) ? 'p' : S_ISSOCK(m) ? 's' : S_ISCHR(m) ? 'c' : S_ISBLK(m) ? 'b' : '?';
}

static void walk(const char *dir, int depth) {
	DIR *d = opendir(dir);
	if (!d) {
		printf("%s [opendir]: %s\n", dir, strerror(errno));
		return;
	}
	char **names = NULL;
	size_t n = 0, cap = 0;
	for (struct dirent *e; (e = readdir(d)); ) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
		if (n == cap) names = realloc(names, (cap = cap ? 2 * cap : 64) * sizeof *names);
		names[n++] = strdup(e->d_name);
	}
	closedir(d);
	qsort(names, n, sizeof *names, byname);
	for (size_t i = 0; i < n; i++) {
		char path[4096];
		snprintf(path, sizeof path, "%s/%s", dir, names[i]);
		struct stat s;
		if (lstat(path, &s) < 0) {
			printf("%s [lstat]: %s\n", path, strerror(errno));
			free(names[i]);
			continue;
		}
		printf("%s: %c %04o nlink=%lu uid=%u gid=%u size=%ld mtime=%ld", path, kind(s.st_mode), (unsigned)(s.st_mode & 07777), (unsigned long)s.st_nlink, s.st_uid, s.st_gid, S_ISDIR(s.st_mode) ? -1L : (long)s.st_size, (long)s.st_mtim.tv_sec);
		if (S_ISCHR(s.st_mode) || S_ISBLK(s.st_mode)) printf(" rdev=%u:%u", major(s.st_rdev), minor(s.st_rdev));
		if (S_ISLNK(s.st_mode)) {
			char target[4096];
			ssize_t len = readlink(path, target, sizeof target - 1);
			if (len >= 0) {
				target[len] = 0;
				printf(" -> %s", target);
			}
			struct stat t;
			printf(" (%s)", stat(path, &t) == 0 ? (S_ISDIR(t.st_mode) ? "to a directory" : "to a file") : "dangling");
		}
		printf("\n");
		if (S_ISDIR(s.st_mode) && depth > 0) walk(path, depth - 1);
		free(names[i]);
	}
	free(names);
}

int main(int argc, char **argv) {
	for (int i = 2; i < argc; i++) walk(argv[i], 8);
	return 0;
}
