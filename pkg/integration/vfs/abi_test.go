//go:build linux && !posix_trap

package vfs_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// abiGuest tries the ways of making a syscall that could be taken for another.  HOSTFILE is a file outside its root.
const abiGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static long int80(long nr, long a, long b, long c) {
	long r;
	__asm__ volatile("int $0x80" : "=a"(r) : "a"(nr), "b"(a), "c"(b), "d"(c) : "memory", "r8", "r9", "r10", "r11");
	return r;
}

/* not position independent, so these are below 4 GiB, as the 32-bit entry requires */
static char hostfile[] = HOSTFILE;

#define HIGH(nr) ((1L << 32) | (nr))
#define WANT(call, err) do { errno = 0; long got = (long)(call); \
	if ((err) ? (got != -1 || errno != (err)) : got < 0) { fprintf(stderr, "line %d: %s = %ld (%s), want %s\n", __LINE__, #call, got, strerror(errno), (err) ? strerror(err) : "success"); return 1; } } while (0)

int main(void) {
	WANT(open(hostfile, O_RDONLY), ENOENT);

	/* the 32-bit entry numbers its calls differently, and what enters by it is read through the i386 table: open (5 there) is served by the same VFS as the 64-bit one, so the host file is as out of reach, where a read of the number as x86-64's would have made it some other call; getpid is answered as the guest's own, and mount (21 there, access on x86-64) has no row and is refused */
	long r = int80(5 /* open */, (long)hostfile, O_RDONLY, 0);
	if (r != -ENOENT) { fprintf(stderr, "int 0x80 open = %ld\n", r); return 1; }
	r = int80(110 /* iopl: a call with no row */, 0, 0, 0);
	if (r != -ENOSYS) { fprintf(stderr, "int 0x80 iopl = %ld\n", r); return 1; }
	/* what acts on the host as a whole is refused, by the same row in either ABI: these three read their argument before they ask for the privilege, so a kernel that was asked answers EFAULT to a program that has none */
	WANT(syscall(SYS_adjtimex, 0), EPERM);
	WANT(syscall(SYS_clock_adjtime, 0, 0), EPERM);
	WANT(syscall(SYS_clock_settime, 0, 0), EPERM);
	r = int80(124 /* adjtimex */, 0, 0, 0);
	if (r != -EPERM) { fprintf(stderr, "int 0x80 adjtimex = %ld\n", r); return 1; }
	r = int80(264 /* clock_settime */, 0, 0, 0);
	if (r != -EPERM) { fprintf(stderr, "int 0x80 clock_settime = %ld\n", r); return 1; }
	r = int80(343 /* clock_adjtime */, 0, 0, 0);
	if (r != -EPERM) { fprintf(stderr, "int 0x80 clock_adjtime = %ld\n", r); return 1; }
	r = int80(20 /* getpid */, 0, 0, 0);
	if (r != 1) { fprintf(stderr, "int 0x80 getpid = %ld\n", r); return 1; }
	WANT(syscall(0x40000000 | SYS_getpid), ENOSYS); /* x32 */

	/* the kernel dispatches on the low half of the number, and so does the supervisor */
	WANT(syscall(HIGH(SYS_open), hostfile, O_RDONLY), ENOENT);
	if (syscall(HIGH(SYS_getpid)) != 1 || getpid() != 1) { fprintf(stderr, "getpid %ld %d\n", syscall(HIGH(SYS_getpid)), getpid()); return 1; }

	/* I/O the supervisor would never see */
	char params[256] = {0};
	WANT(syscall(SYS_io_uring_setup, 4, params), ENOSYS);
	return 0;
}
`

func TestSyscallABIs(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("its guest enters the kernel through the 32-bit and x32 entry points of x86-64; a 64-bit arm64 task has no other ABI to enter by")
	}
	hostFile := filepath.Join(t.TempDir(), "host-only")
	if err := os.WriteFile(hostFile, []byte("host\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	compileC(t, t.TempDir(), filepath.Join(root, "guest"), abiGuest, "-static", "-no-pie", `-DHOSTFILE="`+hostFile+`"`)
	runGuestProgram(t, privateRoot(root), "/guest")
}
