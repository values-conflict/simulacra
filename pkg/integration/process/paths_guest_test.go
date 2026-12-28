//go:build linux && !posix_trap

package process_test

import "testing"

// pathsTmpfsGuest makes tmpfs mounts of limits that bear on what a name that is made is given: too few inodes for the FIFOs that are made in one (a real FIFO is made for each, and is taken away again when the tree has no room for its name), and a size that no structure of a 32-bit ABI has room for.
const pathsTmpfsGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

int main(void) {
	struct statfs sf;
	char name[32];
	int made = 0;
	CHECK(1, mkdir("/mnt/few", 0755) == 0 && mkdir("/mnt/big", 0755) == 0);

	/* a tree with room for a few names is full of FIFOs, and then says so */
	CHECK(10, mount("tmpfs", "/mnt/few", "tmpfs", 0, "nr_inodes=4") == 0);
	for (int i = 0; i < 8; i++) {
		snprintf(name, sizeof name, "/mnt/few/f%d", i);
		if (mkfifo(name, 0600) == 0) {
			made++;
			continue;
		}
		CHECK(11, errno == ENOSPC);
		break;
	}
	CHECK(12, made >= 1 && made < 8);
	snprintf(name, sizeof name, "/mnt/few/f%d", made);
	CHECK(13, mkfifo(name, 0600) == -1 && errno == ENOSPC && mknod(name, S_IFREG | 0600, 0) == -1 && errno == ENOSPC);
	CHECK(14, unlink("/mnt/few/f0") == 0 && mkfifo(name, 0600) == 0);

	/* a tree of more blocks than the structure of a 32-bit ABI has room for in a word: a 64-bit ABI says so, and the old structure of a 32-bit one cannot */
	CHECK(20, mount("tmpfs", "/mnt/big", "tmpfs", 0, "size=32t") == 0);
	long raw = syscall(SYS_statfs, "/mnt/big", &sf);
#if defined(__i386__) || defined(__arm__)
	CHECK(21, raw == -1 && errno == EOVERFLOW);
#else
	CHECK(21, raw == 0 && sf.f_blocks == (1ULL << 33));
#endif
	return 0;
}
`

func TestPathsTmpfsWithFewInodesAndMoreBlocksThanAWordHolds(t *testing.T) {
	runCGuestIn(t, tmpfsConfig(), pathsTmpfsGuest)
}
