//go:build linux && !posix_trap

package process_test

import (
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// capChecksHelpers add to the helpers of the capability guests what the guests that act on files need: every capability as one number, and a call that sets the effective set to what it is given and leaves the others as they are.
const capChecksHelpers = `
#include <fcntl.h>
#include <sys/stat.h>
#define ALL ((1ULL << 41) - 1)

static int set_effective(unsigned long long e) {
	header_t h = { _LINUX_CAPABILITY_VERSION_3, 0 };
	data_t d[2];
	if (capget_(&h, d)) return -1;
	d[0].effective = (unsigned)e;
	d[1].effective = (unsigned)(e >> 32);
	return capset_(&h, d);
}
`

// What the mode bits of a file or directory of another user refuse is overridden by the capabilities that the guest has effective and by no others: CAP_DAC_OVERRIDE writes and reads, CAP_DAC_READ_SEARCH only reads and searches, and a guest that has neither is refused as any user is, which a root that was given no capability would be too.
func TestCapabilitiesDecideWhatTheModeBitsRefuse(t *testing.T) {
	runCGuestIn(t, simulation.Config{InMemory: true}, capHelpers+capChecksHelpers+`
int main(void) {
	int fd;
	struct stat st;
	CHECK(1, (fd = open("/tmp/secret", O_CREAT | O_WRONLY, 0600)) >= 0 && close(fd) == 0);
	CHECK(2, chown("/tmp/secret", 1000, 1000) == 0);
	CHECK(3, mkdir("/tmp/vault", 0700) == 0 && (fd = open("/tmp/vault/f", O_CREAT | O_WRONLY, 0644)) >= 0 && close(fd) == 0);
	CHECK(4, chown("/tmp/vault", 1000, 1000) == 0);
	CHECK(5, (fd = open("/tmp/secret", O_RDWR)) >= 0 && close(fd) == 0);

	/* without the capability that writes, the one that reads and searches still does, and only that */
	CHECK(10, set_effective(ALL & ~(1ULL << CAP_DAC_OVERRIDE)) == 0);
	FAILS(11, open("/tmp/secret", O_WRONLY), EACCES);
	FAILS(12, open("/tmp/secret", O_RDWR), EACCES);
	CHECK(13, (fd = open("/tmp/secret", O_RDONLY)) >= 0 && close(fd) == 0);
	CHECK(14, stat("/tmp/vault/f", &st) == 0);
	FAILS(15, creat("/tmp/vault/g", 0644), EACCES);

	/* with neither, the mode bits are all that there is */
	CHECK(20, set_effective(ALL & ~(1ULL << CAP_DAC_OVERRIDE) & ~(1ULL << CAP_DAC_READ_SEARCH)) == 0);
	FAILS(21, open("/tmp/secret", O_RDONLY), EACCES);
	FAILS(22, stat("/tmp/vault/f", &st), EACCES);

	/* and a capability that is permitted can be made effective again */
	CHECK(30, set_effective(ALL) == 0);
	CHECK(31, (fd = open("/tmp/secret", O_RDWR)) >= 0 && close(fd) == 0);
	CHECK(32, (fd = creat("/tmp/vault/g", 0644)) >= 0 && close(fd) == 0);

	/* the capabilities for the other rules: giving a file away is CAP_CHOWN's, and making a device CAP_MKNOD's */
	CHECK(40, set_effective(ALL & ~(1ULL << CAP_CHOWN)) == 0);
	FAILS(41, chown("/tmp/secret", 0, 0), EPERM);
	CHECK(42, set_effective(ALL & ~(1ULL << CAP_MKNOD)) == 0);
	FAILS(43, mknod("/tmp/null", S_IFCHR | 0666, (1 << 8) | 3), EPERM); /* the device that is /dev/null */
	CHECK(44, set_effective(ALL & ~(1ULL << CAP_SYS_CHROOT)) == 0);
	FAILS(45, chroot("/tmp"), EPERM);
	CHECK(46, set_effective(ALL & ~(1ULL << CAP_SYS_ADMIN)) == 0);
	FAILS(47, sethostname("x", 1), EPERM);
	return 0;
}
`)
}

// Leaving root takes the capabilities away and coming back brings the permitted ones back, as the kernel does it; and a program that the identity of its file makes root's, which a user runs, has every capability.
func TestCapabilitiesFollowTheUserIDsAndTheExec(t *testing.T) {
	runCGuestIn(t, simulation.Config{InMemory: true}, capHelpers+capChecksHelpers+`
int main(int argc, char **argv) {
	unsigned long long e, p, i;
	if (argc > 1) { /* the image that the set-user-ID file is */
		if (sets(&e, &p, &i)) return 1;
		return e == ALL && p == ALL && geteuid() == 0 && getuid() == 1000 ? 0 : 2;
	}
	int fd;
	CHECK(1, (fd = open("/tmp/secret", O_CREAT | O_WRONLY, 0600)) >= 0 && close(fd) == 0);

	/* the effective ID alone leaves, and the permitted set is the way back */
	CHECK(2, setresuid(-1, 1000, -1) == 0);
	CHECK(3, sets(&e, &p, &i) == 0 && e == 0 && p == ALL);
	FAILS(4, open("/tmp/secret", O_RDONLY), EACCES);
	FAILS(5, chown("/tmp/secret", 1000, 1000), EPERM);
	CHECK(6, setresuid(-1, 0, -1) == 0);
	CHECK(7, sets(&e, &p, &i) == 0 && e == ALL && p == ALL);
	CHECK(8, (fd = open("/tmp/secret", O_RDONLY)) >= 0 && close(fd) == 0);

	/* a program whose file is root's and set-user-ID is root's, for the user that runs it */
	int in, out;
	char buf[65536];
	ssize_t n;
	CHECK(10, (in = open("/proc/self/exe", O_RDONLY)) >= 0 && (out = open("/tmp/suid", O_CREAT | O_WRONLY, 0755)) >= 0);
	while ((n = read(in, buf, sizeof buf)) > 0) CHECK(11, write(out, buf, n) == n);
	CHECK(12, close(in) == 0 && close(out) == 0 && chown("/tmp/suid", 0, 0) == 0 && chmod("/tmp/suid", 04755) == 0);
	pid_t child = fork();
	if (child == 0) {
		if (setresuid(1000, 1000, 1000)) _exit(20);
		if (sets(&e, &p, &i) || e || p) _exit(21); /* no capability is left of a root that is none any more */
		if (setuid(0) == 0) _exit(22);
		execl("/tmp/suid", "suid", "x", (char *)0);
		_exit(23);
	}
	int status;
	CHECK(13, waitpid(child, &status, 0) == child && WIFEXITED(status));
	if (WEXITSTATUS(status)) { fprintf(stderr, "the child exited %d\n", WEXITSTATUS(status)); return 14; }
	return 0;
}
`)
}
