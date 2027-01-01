/* what a program sees when the files that it changes are those of a layer below, which it may not write to itself (a tree given to it as the root, with its changes going to a layer over it): a file that is written, truncated, changed or moved is copied first, a name that is removed is hidden, and a directory that is made again where one was removed has none of what the removed one had.  The same program is run on a copy of the tree on a real kernel, where the names are all there is.  The helpers are in common.h. */

static void treep(const char *prefix, const char *dir) {
	DIR *d = opendir(dir);
	if (!d) return;
	char *names[256];
	int n = 0;
	for (struct dirent *e; (e = readdir(d)) && n < 256; )
		if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..") && strcmp(e->d_name, "prog") && strcmp(e->d_name, "dev") && strcmp(e->d_name, "proc")) names[n++] = strdup(e->d_name);
	closedir(d);
	qsort(names, n, sizeof *names, byname);
	for (int i = 0; i < n; i++) {
		char path[512];
		snprintf(path, sizeof path, "%s/%s", dir, names[i]);
		struct stat s;
		if (lstat(path, &s) < 0) {
			printf("%s %s: %s\n", prefix, path, errname(errno));
		} else {
			printf("%s %s: %c %04o nlink=%lu size=%ld\n", prefix, path, kind(s.st_mode), (unsigned)(s.st_mode & 07777), (unsigned long)s.st_nlink, S_ISDIR(s.st_mode) ? -1L : (long)s.st_size);
			if (S_ISDIR(s.st_mode)) treep(prefix, path);
		}
		free(names[i]);
	}
}

static void append(const char *label, const char *path, const char *data) {
	int fd = open(path, O_WRONLY | O_APPEND);
	if (fd < 0) {
		printf("%s: %s\n", label, errname(errno));
		return;
	}
	N(label, write(fd, data, strlen(data)));
	close(fd);
}

int main(int argc, char **argv) {
	char buf[256];
	if (argc < 2) return 2;
	umask(022);
	if (chdir(argv[1]) < 0) {
		perror("chdir");
		return 2;
	}
	treep("before", ".");

	/* a file of the layer below that is written */
	append("append-lower", "f1", "more\n");
	show("f1-after-append", "f1");
	st("f1-after-append-stat", "f1");
	T("open-trunc-lower", open("f2", O_WRONLY | O_TRUNC) >= 0 ? 0 : -1);
	st("f2-after-trunc", "f2");
	T("truncate-lower", truncate("d/a", 1));
	show("d-a-truncated", "d/a");
	T("write-lower-without-write-permission", open("ro", O_WRONLY) >= 0 ? 0 : -1);

	/* two names of one file of the layer below, one of which is written */
	append("append-hl1", "hl1", "x");
	show("hl1-after-write-to-hl1", "hl1");
	show("hl2-after-write-to-hl1", "hl2");
	st("hl1-after-write", "hl1");
	st("hl2-after-write", "hl2");

	/* what changes a file but not its data */
	T("chmod-lower", chmod("ro", 0600));
	st("ro-after-chmod", "ro");
	T("write-lower-after-chmod", open("ro", O_WRONLY) >= 0 ? 0 : -1);
	{
		struct timespec ts[2] = {{1000000000, 5}, {1500000000, 7}};
		T("utimens-lower", utimensat(AT_FDCWD, "x/y/z", ts, 0));
		times("x-y-z-times", "x/y/z");
	}
	T("chmod-lower-no-access", chmod("mode0", 0600));
	opn("open-after-chmod", "mode0", O_RDWR, 0);
	opn("open-no-access", "mode1", O_RDONLY, 0);
	T("chown-lower-self", chown("d/b", getuid(), getgid()));
	T("chown-lower-other", chown("d/b", getuid() + 1, -1));

	/* names that are removed, and made again */
	T("unlink-lower", unlink("d/b"));
	st("d-b-gone", "d/b");
	opn("open-removed", "d/b", O_RDONLY, 0);
	opn("create-over-removed", "d/b", O_CREAT | O_EXCL | O_WRONLY, 0600);
	st("d-b-new", "d/b");
	T("unlink-link-lower", unlink("ln1"));
	T("unlink-dangling-lower", unlink("dangle"));
	T("unlink-missing", unlink("ln1"));
	T("rmdir-lower-nonempty", rmdir("d"));
	T("rmdir-lower-empty", rmdir("e"));
	st("e-gone", "e");
	T("mkdir-over-removed", mkdir("e", 0700));
	st("e-again", "e");
	T("create-in-new-dir", creat("e/n", 0644) >= 0 ? 0 : -1);
	T("unlink-d-sub-c", unlink("d/sub/c"));
	T("rmdir-d-sub", rmdir("d/sub"));
	T("mkdir-d-sub-again", mkdir("d/sub", 0755));
	T("rmdir-x-y-z-parent", rmdir("x/y"));
	T("unlink-x-y-z", unlink("x/y/z"));
	T("rmdir-x-y", rmdir("x/y"));
	T("rmdir-x", rmdir("x"));

	/* names that are moved */
	T("rename-lower-file", rename("f2", "f2-moved"));
	st("f2-moved-from", "f2");
	st("f2-moved-to", "f2-moved");
	T("rename-lower-file-over-lower", rename("f1", "d/a"));
	show("d-a-replaced", "d/a");
	st("f1-gone", "f1");
	T("rename-lower-file-over-removed", rename("f2-moved", "d/b"));
	T("rename-new-over-lower", rename("d/b", "mode1"));
	T("rename-lower-dir", rename("d/sub", "d/sub2"));
	T("rename-lower-dir-with-contents", rename("g", "g2"));
	T("link-lower-file", link("d/a", "d/a-link"));
	st("d-a-after-link", "d/a");
	T("link-lower-file-to-removed-name", link("d/a", "b-removed"));
	T("link-lower-file-needing-no-copy", link("mode1", "mode1-link"));
	T("symlink-over-removed", symlink("target", "ln1"));
	N("readlink-new-over-removed", readlink("ln1", buf, sizeof buf));

	/* special files of the layer below */
	opn("open-fifo", "fifo", O_RDONLY | O_NONBLOCK, 0);
	st("fifo", "fifo");
	N("readlink-lower-link", readlink("ln2", buf, sizeof buf));
	sf("lower-link-followed", "ln2");

	treep("after", ".");
	return 0;
}
