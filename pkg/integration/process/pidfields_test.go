//go:build linux && !posix_trap

package process_test

import "testing"

// pidFieldsGuest covers task IDs that are not plain syscall arguments.
const pidFieldsGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int fail(const char *what, long got) { fprintf(stderr, "%s: %ld (%s)\n", what, got, strerror(errno)); return 1; }

int main(void) {
	pid_t self = getpid();
	struct __user_cap_data_struct data[2];
	struct __user_cap_header_struct header = { _LINUX_CAPABILITY_VERSION_3, self };
	if (syscall(SYS_capget, &header, data)) return fail("capget of itself", -1);
	if (header.pid != self) return fail("capget left the header rewritten", header.pid);
	if (syscall(SYS_capset, &header, data)) return fail("capset of itself", -1);
	header.pid = 99999;
	if (!syscall(SYS_capget, &header, data) || errno != ESRCH) return fail("capget of no process", 0);

	int fds[2];
	if (pipe(fds)) return fail("pipe", -1);
	if (fcntl(fds[0], F_SETOWN, self)) return fail("F_SETOWN", -1);
	if (fcntl(fds[0], F_GETOWN) != self) return fail("F_GETOWN", fcntl(fds[0], F_GETOWN));
	struct f_owner_ex owner = { F_OWNER_TID, self }, got = { 0 };
	if (fcntl(fds[0], F_SETOWN_EX, &owner) || owner.pid != self) return fail("F_SETOWN_EX", owner.pid);
	if (fcntl(fds[0], F_GETOWN_EX, &got) || got.pid != self) return fail("F_GETOWN_EX", got.pid);
	if (!fcntl(fds[0], F_SETOWN, -self) || errno != EPERM) return fail("process group owner", 0);
	if (!fcntl(fds[0], F_SETOWN, 99999) || errno != ESRCH) return fail("owner that is no process", 0);
	/* an owner that is none is the kernel's to take (the caller), and a structure that runs off the end of the memory is its to refuse */
	struct f_owner_ex nobody = { F_OWNER_TID, 0 };
	if (fcntl(fds[0], F_SETOWN_EX, &nobody)) return fail("F_SETOWN_EX with no owner", -1);
	long page = sysconf(_SC_PAGESIZE);
	char *map = mmap(0, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (map == MAP_FAILED || munmap(map + page, page)) return fail("mmap", -1);
	*(int *)(map + page - 4) = F_OWNER_TID;
	if (!fcntl(fds[0], F_SETOWN_EX, map + page - 4) || errno != EFAULT) return fail("F_SETOWN_EX at the edge of the memory", 0);

	/* a lock holder is reported by its virtual PID */
	int file = memfd_create("locked", 0); /* lockable without a writable filesystem */
	if (file < 0) return fail("memfd_create", -1);
	struct flock lock = { .l_type = F_WRLCK };
	if (fcntl(file, F_SETLK, &lock)) return fail("F_SETLK", -1);
	pid_t child = fork();
	if (child == 0) {
		if (fcntl(file, F_GETLK, &lock)) _exit(fail("F_GETLK", -1));
		_exit(lock.l_pid == self ? 0 : fail("lock holder", lock.l_pid));
	}
	int status;
	if (waitpid(child, &status, 0) != child || status) return fail("child", status);
	return 0;
}
`

func TestPIDFields(t *testing.T) { runCGuest(t, pidFieldsGuest) }
