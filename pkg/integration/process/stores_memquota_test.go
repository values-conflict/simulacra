//go:build linux && !posix_trap

package process_test

import (
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// storesQuotaGuest writes to a tmpfs that holds 100 bytes by the calls that give the offset with the vector of what is written (pwritev, and pwritev2 by its number, which not every C library has), and by writev at the offset the descriptor has, which are judged by the room that is left as a write is: one at the end of a full file is ENOSPC, one inside it needs no room, and one that crosses the end is short.
const storesQuotaGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define FAILS(n, call, want) CHECK(n, (call) < 0 && errno == (want))

/* pwritev2 with no flags, by its number: the position is the two longs that the call has, which are all of an offset on a 64-bit machine and its two halves on a 32-bit one */
static ssize_t pwritev2_at(int fd, const struct iovec *v, int n, long long off) {
	return syscall(SYS_pwritev2, fd, v, n, (long)(off & 0xffffffffL), (long)((unsigned long long)off >> 32), 0);
}

int main(void) {
	char block[200];
	memset(block, 'x', sizeof block);
	struct iovec v[2] = {{block, 6}, {block, 4}};
	struct stat st;

	int fd = open("/small/a", O_CREAT | O_RDWR, 0644);
	CHECK(10, fd >= 0);
	CHECK(11, pwrite(fd, block, 100, 0) == 100);

	/* the file is full: a vector at its end has no room, and one inside it needs none */
	FAILS(20, pwritev(fd, v, 2, 100), ENOSPC);
	FAILS(21, pwritev2_at(fd, v, 2, 100), ENOSPC);
	CHECK(22, pwritev(fd, v, 2, 10) == 10);
	CHECK(23, pwritev2_at(fd, v, 2, 40) == 10);
	CHECK(24, fstat(fd, &st) == 0 && st.st_size == 100);

	/* half the room is given back: a vector at the end of the file is written */
	CHECK(30, ftruncate(fd, 50) == 0);
	CHECK(31, pwritev(fd, v, 2, 50) == 10);
	CHECK(32, pwritev2_at(fd, v, 2, 60) == 10);
	CHECK(33, fstat(fd, &st) == 0 && st.st_size == 70);

	/* a vector written at the offset of the descriptor: where it goes is the descriptor's, which the tree is not told */
	CHECK(40, lseek(fd, 0, SEEK_END) == 70);
	CHECK(41, writev(fd, v, 2) == 10);
	CHECK(42, fstat(fd, &st) == 0 && st.st_size == 80);
	CHECK(43, pwrite(fd, block, 20, 80) == 20);
	CHECK(44, writev(fd, v, 2) == 10); /* the descriptor is at 80, inside the file */
	CHECK(45, lseek(fd, 0, SEEK_END) == 100);
	FAILS(46, writev(fd, v, 2), ENOSPC);
	FAILS(47, pwritev(fd, v, 2, 100), ENOSPC);
	return 0;
}
`

func TestStoresMemSizeLimitOfVectors(t *testing.T) {
	cfg := simulation.Config{TmpfsBackend: simulation.TmpfsBackendBuiltin, Mounts: []simulation.MountSpec{simulation.TmpfsMount("/small").WithSize(100)}}
	runCGuestIn(t, cfg, storesQuotaGuest)
}
