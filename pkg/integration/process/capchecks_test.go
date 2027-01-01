//go:build linux && !posix_trap

package process_test

import (
	"os"
	"strings"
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

// The bit that keeps the capabilities across a change of the user IDs, the securebits that lock it, and the ambient set, as the kernel has them: a root that keeps them has its permitted set as a user (and no effective one), an exec clears the bit, and a user who made a capability ambient has it effective after an exec, where one that did not has none.
func TestKeepCapabilitiesSecurebitsAndTheAmbientSet(t *testing.T) {
	runCGuestIn(t, simulation.Config{VirtualUID: 1000, VirtualGID: 1000, CapAdd: []string{"NET_RAW"}}, capHelpers+capChecksHelpers+`
#include <sys/wait.h>
#define RAW (1ULL << CAP_NET_RAW)
#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#define PR_CAP_AMBIENT_IS_SET 1
#define PR_CAP_AMBIENT_RAISE 2
#define PR_CAP_AMBIENT_LOWER 3
#define PR_CAP_AMBIENT_CLEAR_ALL 4
#endif

static int self(char *path) { ssize_t n = readlink("/proc/self/exe", path, 4095); if (n < 0) return -1; path[n] = 0; return 0; }

int main(int argc, char **argv) {
	unsigned long long e, p, i;
	if (argc > 1) { /* the image after an exec: the argument says what it is to have */
		if (sets(&e, &p, &i)) return 1;
		int ambient = prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_NET_RAW, 0, 0);
		if (argv[1][0] == 'a') return e == RAW && p == RAW && ambient == 1 ? 0 : 2;
		return e == 0 && p == 0 && ambient == 0 ? 0 : 3;
	}
	char path[4096];
	CHECK(1, self(path) == 0);
	CHECK(2, sets(&e, &p, &i) == 0 && e == RAW && p == RAW && i == RAW);

	/* what is neither permitted nor inheritable is not raised, and what is, is, and is given up */
	FAILS(3, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_KILL, 0, 0), EPERM);
	FAILS(4, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, 41, 0, 0), EINVAL);
	CHECK(5, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_NET_RAW, 0, 0) == 0);
	CHECK(6, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_RAW, 0, 0) == 0);
	CHECK(7, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_NET_RAW, 0, 0) == 1);

	pid_t child = fork();
	if (child == 0) { execl(path, "guest", "ambient", (char *)0); _exit(10); }
	int status;
	CHECK(8, waitpid(child, &status, 0) == child && WIFEXITED(status));
	if (WEXITSTATUS(status)) { fprintf(stderr, "the exec with an ambient capability exited %d\n", WEXITSTATUS(status)); return 9; }

	CHECK(11, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, CAP_NET_RAW, 0, 0) == 0);
	child = fork();
	if (child == 0) { execl(path, "guest", "none", (char *)0); _exit(10); }
	CHECK(12, waitpid(child, &status, 0) == child && WIFEXITED(status));
	if (WEXITSTATUS(status)) { fprintf(stderr, "the exec without one exited %d\n", WEXITSTATUS(status)); return 13; }

	/* the bit and its lock: a process has CAP_SETPCAP for the lock, and a user has not, whatever it asks */
	CHECK(20, prctl(PR_GET_KEEPCAPS) == 0);
	CHECK(21, prctl(PR_SET_KEEPCAPS, 1) == 0 && prctl(PR_GET_KEEPCAPS) == 1);
	FAILS(22, prctl(PR_SET_KEEPCAPS, 2), EINVAL);
	FAILS(23, prctl(PR_SET_SECUREBITS, 1 << 6), EPERM);
	CHECK(24, prctl(PR_GET_SECUREBITS) == (1 << 4));
	return 0;
}
`)
}

// A root that sets the bit to keep its capabilities, and then gives itself to a user, has the permitted set still, as a user and with no effective one, and can make them effective again and take root back; and where it locks the bit, the bit is locked.
func TestARootThatKeepsItsCapabilities(t *testing.T) {
	runCGuestIn(t, simulation.Config{}, capHelpers+capChecksHelpers+`
int main(void) {
	unsigned long long e, p, i;
	CHECK(1, prctl(PR_SET_KEEPCAPS, 1) == 0);
	CHECK(2, setresuid(1000, 1000, 1000) == 0);
	CHECK(3, sets(&e, &p, &i) == 0 && e == 0 && p == ALL);
	FAILS(4, setresuid(-1, 0, -1), EPERM); /* no capability is effective, and no ID of the three is 0 */
	CHECK(5, set_effective(ALL) == 0 && setresuid(-1, 0, -1) == 0 && sets(&e, &p, &i) == 0 && e == ALL && p == ALL);
	CHECK(6, prctl(PR_SET_SECUREBITS, (1 << 4) | (1 << 5)) == 0);
	FAILS(7, prctl(PR_SET_KEEPCAPS, 0), EPERM);
	FAILS(8, prctl(PR_SET_SECUREBITS, 0), EPERM);
	return 0;
}
`)
}

// A guest that may not be given more by an exec is not given it: the file that is root's and set-user-ID is the user's own, and the flag is the guest's to set, and inherited, and read back as one.
func TestNoNewPrivileges(t *testing.T) {
	program := capHelpers + capChecksHelpers + `
int main(int argc, char **argv) {
	unsigned long long e, p, i;
	if (argc > 1) { /* the image of the set-user-ID file */
		if (sets(&e, &p, &i)) return 1;
		return geteuid() == 1000 && e == 0 && p == 0 ? 0 : 2;
	}
	CHECK(1, prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == WANT);
	FAILS(10, prctl(PR_GET_NO_NEW_PRIVS, 1, 0, 0, 0), EINVAL); /* the kernel takes no argument of it */
	if (!WANT) {
		FAILS(2, prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0), EINVAL);
		CHECK(3, prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);
	}
	int in, out;
	char buf[65536];
	ssize_t n;
	CHECK(4, (in = open("/proc/self/exe", O_RDONLY)) >= 0 && (out = open("/tmp/suid", O_CREAT | O_WRONLY, 0755)) >= 0);
	while ((n = read(in, buf, sizeof buf)) > 0) CHECK(5, write(out, buf, n) == n);
	CHECK(6, close(in) == 0 && close(out) == 0 && chown("/tmp/suid", 0, 0) == 0 && chmod("/tmp/suid", 04755) == 0);
	pid_t child = fork();
	if (child == 0) {
		if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) _exit(20); /* a child has it */
		if (setresuid(1000, 1000, 1000)) _exit(21);
		execl("/tmp/suid", "suid", "x", (char *)0);
		_exit(22);
	}
	int status;
	CHECK(7, waitpid(child, &status, 0) == child && WIFEXITED(status));
	if (WEXITSTATUS(status)) { fprintf(stderr, "the child exited %d\n", WEXITSTATUS(status)); return 8; }
	return 0;
}
`
	t.Run("by the flag", func(t *testing.T) {
		runCGuestIn(t, simulation.Config{InMemory: true, NoNewPrivileges: true}, strings.ReplaceAll(program, "WANT", "1"))
	})
	t.Run("by the guest", func(t *testing.T) {
		runCGuestIn(t, simulation.Config{InMemory: true}, strings.ReplaceAll(program, "WANT", "0"))
	})
}

// The flag of the command line is the kernel's too: the initial process has the kernel's own flag set, which /proc/self/status says of a process as the kernel has it (and which the host's is not, in a run that is asked nothing).  Where the tests themselves have it already, as a container that is told so does for every process in it, the run cannot show that it was set.
func TestNoNewPrivilegesIsTheKernelsToo(t *testing.T) {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Skip("no /proc/self/status to read")
	}
	if strings.Contains(string(status), "NoNewPrivs:\t1") {
		t.Skip("the flag is the kernel's already in this process, and in every process that it runs")
	}
	program := capHelpers + capChecksHelpers + `
int main(void) {
	char text[8192];
	int fd = open("/proc/self/status", O_RDONLY);
	ssize_t n = fd < 0 ? -1 : read(fd, text, sizeof text - 1);
	CHECK(1, n > 0);
	text[n] = 0;
	CHECK(2, strstr(text, "NoNewPrivs:\t" WANT "\n") != NULL);
	return 0;
}
`
	t.Run("with the flag", func(t *testing.T) {
		runCGuestIn(t, simulation.Config{NoNewPrivileges: true}, strings.ReplaceAll(program, "WANT", `"1"`))
	})
	t.Run("without it", func(t *testing.T) {
		runCGuestIn(t, simulation.Config{}, strings.ReplaceAll(program, "WANT", `"0"`))
	})
}

// A header that is valid for its version and runs off the end of the guest's memory is a fault, for the task that it names as for the call, and the capabilities of another task are that task's own, as the kernel reads them: a child that has lowered its own set is not the parent that has not.
func TestCapgetOfAnotherTaskAndAHeaderAtTheEdge(t *testing.T) {
	runCGuestIn(t, simulation.Config{}, capHelpers+capChecksHelpers+`
#include <sys/mman.h>

int main(void) {
	/* a header whose version is at the end of a page, and whose task is in the page that is not there */
	long page = sysconf(_SC_PAGESIZE);
	char *map = mmap(0, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(1, map != MAP_FAILED && munmap(map + page, page) == 0);
	*(unsigned *)(map + page - 4) = _LINUX_CAPABILITY_VERSION_3;
	data_t d[2];
	FAILS(2, capget_((header_t *)(map + page - 4), d), EFAULT);
	FAILS(3, capset_((header_t *)(map + page - 4), d), EFAULT);

	/* a child that has lowered its own set, asked for by its number */
	int ready[2], done[2];
	CHECK(4, pipe(ready) == 0 && pipe(done) == 0);
	pid_t child = fork();
	if (child == 0) {
		if (set_effective(ALL & ~(1ULL << CAP_KILL)) != 0) _exit(10);
		if (write(ready[1], "x", 1) != 1) _exit(11);
		char c;
		_exit(read(done[0], &c, 1) == 1 ? 0 : 12);
	}
	char c;
	CHECK(5, read(ready[0], &c, 1) == 1);
	header_t h = { _LINUX_CAPABILITY_VERSION_3, child };
	CHECK(6, capget_(&h, d) == 0 && !(d[0].effective & (1u << CAP_KILL)) && (d[0].permitted & (1u << CAP_KILL)));
	header_t self = { _LINUX_CAPABILITY_VERSION_3, 0 };
	CHECK(7, capget_(&self, d) == 0 && (d[0].effective & (1u << CAP_KILL)));
	CHECK(8, write(done[1], "x", 1) == 1);
	int status;
	CHECK(9, waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	return 0;
}
`)
}

// Under the host's own IDs the task that the header names may be outside the simulation, and the kernel answers for it.
func TestCapgetOfATaskOutsideTheSimulation(t *testing.T) {
	runCGuestIn(t, simulation.Config{PIDHost: true}, capHelpers+`
int main(void) {
	header_t h = { _LINUX_CAPABILITY_VERSION_3, getppid() };
	data_t d[2];
	CHECK(1, capget_(&h, d) == 0);
	h.pid = getpid();
	CHECK(2, capget_(&h, d) == 0);
	return 0;
}
`)
}

// The attributes that carry file capabilities, and those of the kind for root, need the capabilities that the kernel gives them: CAP_SETFCAP for the first and CAP_SYS_ADMIN for the others.
func TestCapabilitiesOfTheExtendedAttributesThatAreRoots(t *testing.T) {
	runCGuestIn(t, simulation.Config{InMemory: true}, capHelpers+capChecksHelpers+`
#include <sys/xattr.h>

int main(void) {
	int fd;
	CHECK(1, (fd = open("/tmp/f", O_CREAT | O_WRONLY, 0644)) >= 0 && close(fd) == 0);
	CHECK(2, setxattr("/tmp/f", "security.capability", "x", 1, 0) == 0);
	CHECK(3, setxattr("/tmp/f", "trusted.name", "x", 1, 0) == 0);
	CHECK(4, set_effective(ALL & ~(1ULL << CAP_SETFCAP)) == 0);
	FAILS(5, setxattr("/tmp/f", "security.capability", "x", 1, 0), EPERM);
	CHECK(6, setxattr("/tmp/f", "trusted.other", "x", 1, 0) == 0);
	CHECK(7, set_effective(ALL & ~(1ULL << CAP_SYS_ADMIN)) == 0);
	FAILS(8, setxattr("/tmp/f", "trusted.third", "x", 1, 0), EPERM);
	FAILS(9, setxattr("/tmp/f", "security.other", "x", 1, 0), EPERM);
	return 0;
}
`)
}
