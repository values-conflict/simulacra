//go:build linux && !posix_trap

package process_test

import (
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// closeRangeGuest closes a descriptor of a directory of the tree with close_range(2), as the C library's closefrom does, and has the number taken by a pipe: what the supervisor says of a descriptor by its table, which close_range changes without a close, must not outlive it.
const closeRangeGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SYS_close_range
#define SYS_close_range 436
#endif
#define CLOSE_RANGE_UNSHARE 2
#define CLOSE_RANGE_CLOEXEC 4

static int fail(const char *what, long got) { fprintf(stderr, "%s: %ld (%s)\n", what, got, strerror(errno)); return 1; }

int main(void) {
	struct stat st;
	if (mkdir("/mnt/d", 0755)) return fail("mkdir", -1);
	int d = open("/mnt/d", O_RDONLY | O_DIRECTORY);
	if (d < 0) return fail("open", d);
	if (fstat(d, &st) || !S_ISDIR(st.st_mode)) return fail("fstat of the directory", st.st_mode);

	/* close-on-exec only marks them: the descriptor is still open, and still the directory */
	if (syscall(SYS_close_range, d, d, CLOSE_RANGE_CLOEXEC)) return fail("close_range with CLOEXEC", -1);
	if (fstat(d, &st) || !S_ISDIR(st.st_mode)) return fail("fstat after CLOEXEC", st.st_mode);

	/* a range the wrong way round, and flags that are none, are the kernel's to refuse, and close nothing */
	errno = 0;
	if (syscall(SYS_close_range, d + 1, d, 0) != -1 || errno != EINVAL) return fail("close_range reversed", errno);
	errno = 0;
	if (syscall(SYS_close_range, d, d, 1 << 8) != -1 || errno != EINVAL) return fail("close_range with a flag that is none", errno);
	if (fstat(d, &st) || !S_ISDIR(st.st_mode)) return fail("fstat after what was refused", st.st_mode);

	/* closed: the next descriptor made takes its number, and is a pipe, whatever the table said of the number before */
	if (syscall(SYS_close_range, d, d, 0)) return fail("close_range", -1);
	int fds[2];
	if (pipe(fds)) return fail("pipe", -1);
	if (fds[0] != d) return fail("the number of the pipe", fds[0]);
	if (fstat(d, &st) || !S_ISFIFO(st.st_mode)) return fail("fstat of the pipe that took the number of a directory", st.st_mode);

	/* with the table made the process's own first, which is what a program does that has shared it with a thread that is gone */
	if (syscall(SYS_close_range, fds[0], fds[1], CLOSE_RANGE_UNSHARE)) return fail("close_range with UNSHARE", -1);
	errno = 0;
	if (fstat(fds[0], &st) != -1 || errno != EBADF) return fail("fstat of a descriptor that is closed", errno);
	return 0;
}
`

func TestCloseRangeDropsWhatTheSupervisorKnowsOfADescriptor(t *testing.T) {
	runCGuestIn(t, simulation.Config{Mounts: []simulation.MountSpec{simulation.TmpfsMount("/mnt")}}, closeRangeGuest)
}
