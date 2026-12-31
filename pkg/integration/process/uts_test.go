//go:build linux && !posix_trap

package process_test

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// utsHelpers are what the C guests of the UTS namespace share: a check that names itself and its number when it fails, a call that has to fail as it is told, and the host name as the guest sees it.
const utsHelpers = `
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d: %s (errno %d)\n", n, #cond, errno); return n; } } while (0)
#define FAILS(n, call, want) do { errno = 0; if ((call) != -1 || errno != (want)) { fprintf(stderr, "check %d: %s: errno %d, want %d\n", n, #call, errno, (int)(want)); return n; } } while (0)

static int named(const char *want) { char b[100]; return gethostname(b, sizeof b) == 0 && !strcmp(b, want); }

/* the exit status of a child, or -1 if it did not exit */
static int reaped(pid_t child) { int st; return waitpid(child, &st, 0) == child && WIFEXITED(st) ? WEXITSTATUS(st) : -1; }
`

// hostFacts is what the host says of itself, which a simulation that is told nothing leaves to the guest.
func hostFacts(t *testing.T) (hostname, machine string) {
	t.Helper()
	hostname, err := os.Hostname()
	if err != nil {
		t.Skip("the host has no name to compare with:", err)
	}
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		t.Fatal(err)
	}
	return hostname, unix.ByteSliceToString(u.Machine[:])
}

// A guest sees the names that the simulation was given in what uname answers, in the host name and the domain name that the C library reads from it, and the kernel's own answer for the rest.
func TestUnameShowsTheNamesOfTheSimulation(t *testing.T) {
	runCGuestIn(t, simulation.Config{Hostname: "spoon", Domainname: "matrix", UnameMachine: "aarch64"}, utsHelpers+`
int main(void) {
	struct utsname u;
	CHECK(1, uname(&u) == 0);
	CHECK(2, !strcmp(u.sysname, "Linux"));
	CHECK(3, !strcmp(u.nodename, "spoon"));
	CHECK(4, !strcmp(u.domainname, "matrix"));
	CHECK(5, !strcmp(u.machine, "aarch64"));
	CHECK(6, named("spoon"));
	CHECK(7, u.release[0] && u.version[0]);
	FAILS(8, uname((struct utsname *)1), EFAULT);
	return 0;
}
`)
}

// A simulation that is told no names leaves the host's: its name as it is, the machine that the kernel reports to this program, and a domain name that is none, which is not the host's.
func TestUnameDefaultsToTheHostsNames(t *testing.T) {
	hostname, machine := hostFacts(t)
	program := strings.NewReplacer("HOSTNAME", `"`+hostname+`"`, "MACHINE", `"`+machine+`"`).Replace(utsHelpers + `
int main(void) {
	struct utsname u;
	CHECK(1, uname(&u) == 0);
	CHECK(2, !strcmp(u.nodename, HOSTNAME));
	CHECK(3, !strcmp(u.domainname, "(none)"));
	CHECK(4, !strcmp(u.machine, MACHINE));
	return 0;
}
`)
	runCGuestIn(t, simulation.Config{}, program)
}

// sethostname and setdomainname change the simulation's names and never the host's, answer in the kernel's order (not allowed, then invalid, then a fault), keep the bytes that they are given, and give the host's name back for the empty one.
func TestSethostnameIsVirtual(t *testing.T) {
	hostname, _ := hostFacts(t)
	program := strings.NewReplacer("HOSTNAME", `"`+hostname+`"`).Replace(utsHelpers + `
int main(void) {
	char long_name[80];
	struct utsname u;
	memset(long_name, 'a', sizeof long_name);

	CHECK(1, sethostname("renamed", 7) == 0 && named("renamed"));
	CHECK(2, setdomainname("nis", 3) == 0 && uname(&u) == 0 && !strcmp(u.domainname, "nis") && !strcmp(u.nodename, "renamed"));
	FAILS(3, sethostname(long_name, 65), EINVAL);
	FAILS(4, sethostname("x", -1), EINVAL);
	FAILS(5, sethostname((char *)1, 3), EFAULT);
	FAILS(6, setdomainname(long_name, 65), EINVAL);
	FAILS(7, setdomainname((char *)1, 3), EFAULT);
	CHECK(8, named("renamed"));

	CHECK(9, sethostname(long_name, 64) == 0 && uname(&u) == 0 && !memcmp(u.nodename, long_name, 64) && u.nodename[64] == 0);
	CHECK(10, sethostname("ab\0cd", 5) == 0 && uname(&u) == 0 && !memcmp(u.nodename, "ab\0cd\0", 6));
	CHECK(11, sethostname("", 0) == 0 && named(HOSTNAME));
	CHECK(12, setdomainname("", 0) == 0 && uname(&u) == 0 && !strcmp(u.domainname, "(none)"));
	return 0;
}
`)
	runCGuestIn(t, simulation.Config{VirtualUID: 0, VirtualGID: 0}, program)
	if now, err := os.Hostname(); err != nil || now != hostname {
		t.Errorf("the host's name is %q, %v after the run, want %q: the guest's sethostname reached the host", now, err, hostname)
	}
}

// A guest that is not root may change no name and make no UTS namespace, as the kernel says of a program without CAP_SYS_ADMIN, whatever it asks of the length or the address; and what uname answers it is the same.
func TestUnprivilegedGuestMayNotChangeTheNames(t *testing.T) {
	runCGuestIn(t, simulation.Config{VirtualUID: 1000, VirtualGID: 1000, Hostname: "spoon"}, utsHelpers+`
static int child(void *arg) { return 0; }

int main(void) {
	char long_name[80];
	char *stack = malloc(65536);
	memset(long_name, 'a', sizeof long_name);

	FAILS(1, sethostname("x", 1), EPERM);
	FAILS(2, sethostname(long_name, 65), EPERM);
	FAILS(3, setdomainname("x", 1), EPERM);
	FAILS(4, setdomainname((char *)1, 3), EPERM);
	FAILS(5, unshare(CLONE_NEWUTS), EPERM);
	FAILS(6, clone(child, stack + 65536, CLONE_NEWUTS | SIGCHLD, 0), EPERM);
	CHECK(7, named("spoon"));
	return 0;
}
`)
}

// unshare and clone with CLONE_NEWUTS make a namespace for the task that asked, and for the tasks it makes after: what is set in it is not seen outside, and what is set outside is not seen in it once it has a name of its own.  A thread that unshares leaves the others where they were.
func TestUTSNamespaceOfUnshareAndClone(t *testing.T) {
	runCGuestIn(t, simulation.Config{VirtualUID: 0, VirtualGID: 0, Hostname: "spoon"}, utsHelpers+`
static void *unsharer(void *arg) {
	if (unshare(CLONE_NEWUTS) != 0) return (void *)1;
	if (sethostname("thread", 6) != 0) return (void *)2;
	return (void *)(long)(named("thread") ? 0 : 3);
}

static int cloned(void *arg) { return named("spoon") && sethostname("viaclone", 8) == 0 && named("viaclone") ? 0 : 1; }

int main(void) {
	pid_t kid = fork();
	if (kid == 0) {
		if (unshare(CLONE_NEWUTS) != 0) _exit(10);
		if (!named("spoon")) _exit(11);
		if (sethostname("inner", 5) != 0 || !named("inner")) _exit(12);
		pid_t grandchild = fork();
		if (grandchild == 0) _exit(named("inner") ? 0 : 13);
		_exit(reaped(grandchild) == 0 ? 0 : 14);
	}
	int status = reaped(kid);
	if (status != 0) { fprintf(stderr, "the unshared child exited %d\n", status); return 1; }
	CHECK(2, named("spoon"));

	pthread_t thread;
	void *result;
	CHECK(3, pthread_create(&thread, 0, unsharer, 0) == 0 && pthread_join(thread, &result) == 0);
	CHECK(4, result == 0);
	CHECK(5, named("spoon"));

	char *stack = malloc(65536);
	pid_t made = clone(cloned, stack + 65536, CLONE_NEWUTS | SIGCHLD, 0);
	CHECK(6, made > 0);
	CHECK(7, reaped(made) == 0);
	CHECK(8, named("spoon"));

	/* no other namespace is made yet, with or without this one */
	FAILS(9, clone(cloned, stack + 65536, CLONE_NEWNET | SIGCHLD, 0), ENOSYS);
	FAILS(10, clone(cloned, stack + 65536, CLONE_NEWUTS | CLONE_NEWNET | SIGCHLD, 0), ENOSYS);
	FAILS(11, unshare(CLONE_NEWUTS | CLONE_NEWNET), ENOSYS);
	CHECK(12, named("spoon"));

	/* with another flag that the kernel does serve, the namespace is made when it has done the rest: a host that refuses any unshare, as a default profile of Docker's does, leaves the task where it was */
	int ready[2];
	CHECK(13, pipe(ready) == 0);
	pid_t sibling = fork();
	if (sibling == 0) { char c; read(ready[0], &c, 1); _exit(named("mixed") ? 20 : 21); }
	int moved = unshare(CLONE_NEWUTS | CLONE_FS);
	CHECK(14, moved == 0 || errno == EPERM);
	CHECK(15, sethostname("mixed", 5) == 0 && write(ready[1], "x", 1) == 1);
	status = reaped(sibling);
	if (status != (moved == 0 ? 21 : 20)) { fprintf(stderr, "the sibling saw the name %s, with the unshare at %d\n", status == 20 ? "of the task that unshared" : "of its own", moved); return 16; }
	return 0;
}
`)
}
