//go:build linux && !posix_trap

package vfs_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// pathsGuest runs with an overlay holding /only-in-overlay and /subdir/inner, neither of which exists on the host.
const pathsGuest = `
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <utime.h>

#define FILE_ "/only-in-overlay"
#define WANT(call, err) do { errno = 0; long got = (long)(call); \
	if ((err) ? (got != -1 || errno != (err)) : got < 0) { fprintf(stderr, "line %d: %s = %ld (%s), want %s\n", __LINE__, #call, got, strerror(errno), (err) ? strerror(err) : "success"); return 1; } } while (0)
/* A change to a file that is not of the tree is made by the guest's own kernel opening /proc/SUPERVISOR/fd/N, which a non-dumpable supervisor forbids, so it fails EACCES until descriptors are injected (Phase 8; PHASES.md, Phase 2 gaps).  What it must never fail with is EROFS, the answer for a file of the tree. */
#define PINNED(call) do { errno = 0; long got = (long)(call); \
	if (got < 0 && errno != EACCES) { fprintf(stderr, "line %d: %s = %ld (%s), want success or EACCES\n", __LINE__, #call, got, strerror(errno)); return 1; } } while (0)

int main(void) {
	/* relative paths start only from directories the VFS knows, however the descriptor was made */
	int dir = open("/subdir", O_RDONLY | O_DIRECTORY);
	WANT(dir, 0);
	WANT(openat(dir, "inner", O_RDONLY), 0);
	WANT(openat(fcntl(dir, F_DUPFD, 20), "inner", O_RDONLY), 0);
	WANT(openat(dup2(dir, 30), "inner", O_RDONLY), 0);
	WANT(openat(999, "inner", O_RDONLY), EBADF);
	WANT(openat(999, FILE_, O_RDONLY), 0); /* an absolute path ignores it */
	close(30);
	WANT(openat(30, "inner", O_RDONLY), EBADF);
	WANT(openat(dir, "", O_RDONLY), ENOENT);
	WANT(stat("", &(struct stat){0}), ENOENT);

	/* O_PATH ignores creation flags, and must not take that as a reason to skip the VFS */
	WANT(open(FILE_, O_PATH | O_CREAT, 0600), 0);

	/* syscalls that only read are answered for the guest's file */
	struct statfs fs;
	char names[256];
	WANT(statfs(FILE_, &fs), 0);
	WANT(listxattr(FILE_, names, sizeof names), 0);
	struct stat st;
	int fd = open(FILE_, O_RDONLY);
	WANT(fstatat(fd, "", &st, AT_EMPTY_PATH), 0);
	if (st.st_size != 8) { fprintf(stderr, "size %ld\n", (long)st.st_size); return 1; }
	struct statx stx;
	WANT(statx(AT_FDCWD, FILE_, 0, STATX_BASIC_STATS, &stx), 0);
	if (stx.stx_size != 8 || stx.stx_nlink != 1 || !S_ISREG(stx.stx_mode)) { fprintf(stderr, "statx %llu %u %o\n", (unsigned long long)stx.stx_size, stx.stx_nlink, stx.stx_mode); return 1; }

	/* access checks the mode it was given */
	WANT(access(FILE_, F_OK), 0);
	WANT(access(FILE_, R_OK), 0);
	WANT(access(FILE_, W_OK), EROFS);
	WANT(access(FILE_, X_OK), EACCES); /* even for root */
	WANT(syscall(SYS_faccessat2, AT_FDCWD, FILE_, R_OK, AT_EACCESS), 0);
	WANT(syscall(SYS_faccessat2, fd, "", X_OK, AT_EMPTY_PATH), EACCES);

	/* nothing changes the tree, and failures are the ones a read-only mount gives */
	WANT(mkdir("/subdir", 0700), EEXIST);
	WANT(mkdir("/subdir/new", 0700), EROFS);
	WANT(unlink("/no-such-file"), ENOENT);
	WANT(unlink(FILE_), EROFS);
	WANT(chmod(FILE_, 0777), EROFS);
	WANT(syscall(452 /* fchmodat2 */, AT_FDCWD, FILE_, 0777, 0), EROFS);
	WANT(setxattr(FILE_, "user.x", "y", 1, 0), EROFS);
	WANT(utime(FILE_, 0), EROFS);
	WANT(ftruncate(fd, 0), EROFS);
	WANT(fchmod(fd, 0777), EROFS);
	WANT(futimens(fd, 0), EROFS);
	WANT(open(FILE_, O_WRONLY), EROFS);
	WANT(open(FILE_, O_RDONLY | O_TRUNC), EROFS);
	WANT(open(FILE_, O_RDONLY | O_CREAT | O_EXCL, 0600), EEXIST);
	WANT(creat("/new", 0600), EROFS);

	/* what is not the tree stays writable */
	int mem = memfd_create("m", 0);
	WANT(ftruncate(mem, 10), 0);
	PINNED(fchmod(mem, 0700));
	int null = open("/dev/null", O_WRONLY | O_CREAT | O_TRUNC, 0666);
	WANT(null, 0);
	WANT(write(null, "x", 1), 0);
	WANT(creat("/dev/null", 0666), 0);
	WANT(access("/dev/null", W_OK), 0);
	int out[2];
	WANT(pipe(out), 0);
	WANT(dup2(out[1], 1), 0);
	PINNED(open("/dev/stdout", O_WRONLY));

	/* a child closing its copy of a merged directory leaves the parent's listing alone */
	DIR *root = opendir("/");
	if (!root) { fprintf(stderr, "opendir: %s\n", strerror(errno)); return 1; }
	pid_t child = fork();
	if (child == 0) { closedir(root); _exit(0); }
	waitpid(child, 0, 0);
	int seen = 0;
	for (struct dirent *e; (e = readdir(root));) seen |= !strcmp(e->d_name, "only-in-overlay");
	if (!seen) { fprintf(stderr, "the listing is gone\n"); return 1; }

	/* a merged listing behaves like any directory: dot entries, types, and rewinding */
	for (int pass = 0; pass < 2; pass++) {
		rewinddir(root);
		int dots = 0, types = 0;
		for (struct dirent *e; (e = readdir(root));) {
			if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) dots += e->d_type == DT_DIR;
			if (!strcmp(e->d_name, "subdir")) types += e->d_type == DT_DIR;
			if (!strcmp(e->d_name, "only-in-overlay")) types += e->d_type == DT_REG;
			if (!strcmp(e->d_name, "gone") || !strcmp(e->d_name, ".simulacra-residual.json")) { fprintf(stderr, "listed %s\n", e->d_name); return 1; }
		}
		if (dots != 2 || types != 2) { fprintf(stderr, "pass %d: dots %d types %d\n", pass, dots, types); return 1; }
	}
	char tiny[8];
	WANT(syscall(SYS_getdents64, open("/", O_RDONLY), tiny, sizeof tiny), EINVAL);

	/* a single layer with a whiteout and a Residual file is still listed as the guest sees it */
	DIR *only = opendir("/subdir/inside");
	if (!only) { fprintf(stderr, "opendir: %s\n", strerror(errno)); return 1; }
	for (struct dirent *e; (e = readdir(only));)
		if (!strcmp(e->d_name, "gone")) { fprintf(stderr, "listed a whiteout\n"); return 1; }
	WANT(open("/subdir/inside/gone", O_RDONLY), ENOENT);

	/* ".." applies to where a symlink leads, and a trailing slash asks for a directory */
	WANT(open("/subdir/to-inside/../inner", O_RDONLY), 0);
	WANT(open(FILE_ "/", O_RDONLY), ENOTDIR);
	WANT(open(FILE_ "/../only-in-overlay", O_RDONLY), ENOTDIR);
	WANT(open("/dev/shm/null", O_RDONLY), ENOENT);
	return 0;
}
`

func TestPathSyscalls(t *testing.T) {
	overlay := t.TempDir()
	if err := os.MkdirAll(filepath.Join(overlay, "subdir/inside"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"only-in-overlay":          "overlay\n",
		"subdir/inner":             "overlay\n",
		"subdir/inside/gone":       "whited out\n",
		".simulacra-residual.json": `{"version":1,"/subdir/inside/gone":{"whiteout":true}}`,
	} {
		if err := os.WriteFile(filepath.Join(overlay, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/subdir/inside", filepath.Join(overlay, "subdir/to-inside")); err != nil {
		t.Fatal(err)
	}
	runCGuest(t, simulation.Config{Mounts: []simulation.MountSpec{simulation.BindMount(overlay, "/").AsOverlay().RO()}}, pathsGuest)
}
