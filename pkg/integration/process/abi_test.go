//go:build linux && !posix_trap

package process_test

import (
	"runtime"
	"testing"
)

// abiCGuest tries the ways of making a syscall that the supervisor could take for another.
const abiCGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static long int80(long nr) {
	long r;
	__asm__ volatile("int $0x80" : "=a"(r) : "a"(nr), "b"(0L), "c"(0L), "d"(0L) : "memory", "r8", "r9", "r10", "r11");
	return r;
}

#define HIGH(nr) ((1L << 32) | (nr))

int main(void) {
	/* the guest is virtual PID 1, however it asks */
	if (getpid() != 1) { fprintf(stderr, "getpid %d\n", getpid()); return 1; }

	/* the 32-bit entry numbers its calls differently, and the supervisor reads what enters by it through its own table: 20 is getpid there, which is answered as the guest's own, and 88 (reboot there, symlink on x86-64) is refused as reboot is, with EPERM, where x86-64's table would have let a symlink through, and 135 (sysfs there) is a call it has no row for, which is refused ENOSYS */
	long r = int80(20 /* getpid */);
	if (r != 1) { fprintf(stderr, "int 0x80 getpid = %ld\n", r); return 1; }
	if ((r = int80(88 /* reboot */)) != -EPERM) { fprintf(stderr, "int 0x80 reboot = %ld\n", r); return 1; }
	if ((r = int80(135 /* sysfs */)) != -ENOSYS) { fprintf(stderr, "int 0x80 sysfs = %ld\n", r); return 1; }
	if ((r = syscall(0x40000000 | SYS_getpid)) != -1 || errno != ENOSYS) { fprintf(stderr, "x32 getpid = %ld (%s)\n", r, strerror(errno)); return 1; }

	/* the kernel dispatches on the low half of the number, and so does the supervisor */
	if ((r = syscall(HIGH(SYS_getpid))) != 1) { fprintf(stderr, "getpid with high bits = %ld\n", r); return 1; }

	/* I/O the supervisor would never see */
	char params[256] = {0};
	if ((r = syscall(SYS_io_uring_setup, 4, params)) != -1 || errno != ENOSYS) { fprintf(stderr, "io_uring_setup = %ld (%s)\n", r, strerror(errno)); return 1; }
	return 0;
}
`

func TestSyscallABIs(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("its guest enters the kernel through the 32-bit and x32 entry points of x86-64; a 64-bit arm64 task has no other ABI to enter by")
	}
	runCGuest(t, abiCGuest)
}
