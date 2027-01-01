//go:build linux && !posix_trap

package process_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// capHelpers are what the C guests of the capabilities share: the two calls by their numbers (the C library has no wrapper for them), a check that names itself and its number when it fails, and the three sets and the bounding set of the caller as one number each.
const capHelpers = `
#define _GNU_SOURCE
#include <errno.h>
#include <linux/capability.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d: %s (errno %d)\n", n, #cond, errno); return n; } } while (0)
#define FAILS(n, call, want) do { errno = 0; if ((call) != -1 || errno != (want)) { fprintf(stderr, "check %d: %s: errno %d, want %d\n", n, #call, errno, (int)(want)); return n; } } while (0)

typedef struct __user_cap_header_struct header_t;
typedef struct __user_cap_data_struct data_t;

static long capget_(header_t *h, data_t *d) { return syscall(SYS_capget, h, d); }
static long capset_(header_t *h, data_t *d) { return syscall(SYS_capset, h, d); }

/* the sets of the caller, each as one number */
static int sets(unsigned long long *e, unsigned long long *p, unsigned long long *i) {
	header_t h = { _LINUX_CAPABILITY_VERSION_3, 0 };
	data_t d[2];
	if (capget_(&h, d)) return -1;
	*e = d[0].effective | (unsigned long long)d[1].effective << 32;
	*p = d[0].permitted | (unsigned long long)d[1].permitted << 32;
	*i = d[0].inheritable | (unsigned long long)d[1].inheritable << 32;
	return 0;
}

static unsigned long long bounding(void) {
	unsigned long long set = 0;
	for (int c = 0; c <= 40; c++) if (prctl(PR_CAPBSET_READ, c, 0, 0, 0) == 1) set |= 1ULL << c;
	return set;
}
`

// The capabilities that the initial process starts with are the flags' and the identity's: every capability for a root, none for any other user with a full bounding set, and what the flags add and drop of the four sets.  The ambient set is empty, and the guest reads the sets as the kernel would write them.
func TestInitialCapabilities(t *testing.T) {
	const all = uint64(1)<<41 - 1
	const net, chroot, raw = uint64(1) << 12, uint64(1) << 18, uint64(1) << 13
	for name, tt := range map[string]struct {
		cfg                         simulation.Config
		effective, permitted, inher uint64
		bounding                    uint64
	}{
		"root":                          {simulation.Config{}, all, all, 0, all},
		"another user":                  {simulation.Config{VirtualUID: 1000, VirtualGID: 1000}, 0, 0, 0, all},
		"root without all":              {simulation.Config{CapDrop: []string{"ALL"}}, 0, 0, 0, 0},
		"root without one":              {simulation.Config{CapDrop: []string{"net_raw"}}, all &^ raw, all &^ raw, 0, all &^ raw},
		"another user with two":         {simulation.Config{VirtualUID: 1000, VirtualGID: 1000, CapAdd: []string{"net_admin", "CAP_SYS_CHROOT"}}, net | chroot, net | chroot, net | chroot, all},
		"root with all dropped and one": {simulation.Config{CapDrop: []string{"all"}, CapAdd: []string{"NET_RAW"}}, raw, raw, raw, raw},
	} {
		t.Run(name, func(t *testing.T) {
			// a replacer and not a format: the helpers are full of the C library's own
			program := strings.NewReplacer(
				"WANT_E", fmt.Sprintf("%#xULL", tt.effective), "WANT_P", fmt.Sprintf("%#xULL", tt.permitted),
				"WANT_I", fmt.Sprintf("%#xULL", tt.inher), "WANT_B", fmt.Sprintf("%#xULL", tt.bounding),
			).Replace(capHelpers + `
int main(void) {
	unsigned long long e, p, i;
	CHECK(1, sets(&e, &p, &i) == 0);
	if (e != WANT_E || p != WANT_P || i != WANT_I || bounding() != WANT_B) {
		fprintf(stderr, "effective %#llx, permitted %#llx, inheritable %#llx, bounding %#llx\n", e, p, i, bounding());
		return 2;
	}
	return 0;
}
`)
			runCGuestIn(t, tt.cfg, program)
		})
	}
}

// capget and capset answer as the kernel does: the versions and the sizes of the data they have, a header that names another task, a version that is none, and memory that is not the guest's; and what capset changes is what capget then reads, in the order of the kernel's rules.
func TestCapgetAndCapset(t *testing.T) {
	runCGuestIn(t, simulation.Config{}, capHelpers+`
int main(void) {
	header_t h = { _LINUX_CAPABILITY_VERSION_3, 0 };
	data_t d[2], e[2];

	CHECK(1, capget_(&h, d) == 0);
	CHECK(2, d[0].effective == 0xffffffffu && d[1].effective == 0x1ff && d[0].permitted == 0xffffffffu && d[1].permitted == 0x1ff);
	CHECK(3, d[0].inheritable == 0 && d[1].inheritable == 0 && h.version == _LINUX_CAPABILITY_VERSION_3 && h.pid == 0);

	/* the first version has one word of each set, and leaves the rest of the data as it was */
	header_t one = { _LINUX_CAPABILITY_VERSION_1, 0 };
	data_t first[2];
	memset(first, 0x55, sizeof first);
	CHECK(4, capget_(&one, first) == 0 && first[0].effective == 0xffffffffu && first[1].effective == 0x55555555u);

	/* a version that is none is told the kernel's, and a call that only asks which it is, is not refused */
	header_t bad = { 0x12345678, 0 };
	FAILS(5, capget_(&bad, d), EINVAL);
	CHECK(6, bad.version == _LINUX_CAPABILITY_VERSION_3);
	bad.version = 0;
	CHECK(7, capget_(&bad, NULL) == 0 && bad.version == _LINUX_CAPABILITY_VERSION_3);

	/* the task that the header names: none, a number that is no task, the caller's own, and a child's */
	header_t other = { _LINUX_CAPABILITY_VERSION_3, 99999 };
	FAILS(8, capget_(&other, d), ESRCH);
	other.pid = -1;
	FAILS(9, capget_(&other, d), EINVAL);
	other.pid = getpid();
	CHECK(10, capget_(&other, e) == 0 && e[0].effective == d[0].effective);
	FAILS(11, capget_(&h, (void *)1), EFAULT);
	FAILS(12, capget_((header_t *)1, d), EFAULT);

	/* capset: what is lowered is read back as lowered, and what was lowered is not raised again */
	d[0].effective &= ~(1u << CAP_NET_RAW);
	d[0].permitted &= ~(1u << CAP_NET_RAW);
	CHECK(20, capset_(&h, d) == 0);
	CHECK(21, capget_(&h, e) == 0 && !(e[0].effective & (1u << CAP_NET_RAW)) && (e[0].effective & (1u << CAP_NET_ADMIN)));
	d[0].permitted |= 1u << CAP_NET_RAW;
	FAILS(22, capset_(&h, d), EPERM);
	d[0].permitted &= ~(1u << CAP_NET_RAW);
	d[0].effective |= 1u << CAP_NET_RAW;
	FAILS(23, capset_(&h, d), EPERM);
	d[0].effective &= ~(1u << CAP_NET_RAW);

	/* only the caller's own is the caller's to set, whatever number the other has */
	header_t them = { _LINUX_CAPABILITY_VERSION_3, 99999 };
	FAILS(24, capset_(&them, d), EPERM);
	them.pid = getpid();
	CHECK(25, capset_(&them, d) == 0);
	FAILS(26, capset_(&h, (data_t *)1), EFAULT);
	header_t unknown = { 0x12345678, 0 };
	FAILS(27, capset_(&unknown, d), EINVAL);
	CHECK(28, unknown.version == _LINUX_CAPABILITY_VERSION_3);

	/* the inheritable set may be raised to what is permitted, and with a version of one word, the second is none */
	d[0].inheritable = 1u << CAP_NET_ADMIN;
	CHECK(30, capset_(&h, d) == 0 && capget_(&h, e) == 0 && e[0].inheritable == (1u << CAP_NET_ADMIN));
	header_t narrow = { _LINUX_CAPABILITY_VERSION_1, 0 };
	data_t word[1] = { { d[0].effective, d[0].permitted, d[0].inheritable } };
	CHECK(31, capset_(&narrow, word) == 0 && capget_(&h, e) == 0 && e[1].effective == 0 && e[1].permitted == 0);

	/* with the high words gone, what was permitted there is not to be got back */
	d[1].permitted = 0x1ff;
	FAILS(32, capset_(&h, d), EPERM);
	return 0;
}
`)
}

// The bounding set is read for every capability and cut by a drop, which takes CAP_SETPCAP and is for good; one that is dropped is no capability for a child to have either, and the child's drop is its own.
func TestCapabilityBoundingSet(t *testing.T) {
	runCGuestIn(t, simulation.Config{}, capHelpers+`
int main(void) {
	for (int c = 0; c <= 40; c++) CHECK(100 + c, prctl(PR_CAPBSET_READ, c, 0, 0, 0) == 1);
	FAILS(1, prctl(PR_CAPBSET_READ, 41, 0, 0, 0), EINVAL);
	FAILS(2, prctl(PR_CAPBSET_READ, -1, 0, 0, 0), EINVAL);
	FAILS(3, prctl(PR_CAPBSET_DROP, 41, 0, 0, 0), EINVAL);

	CHECK(4, prctl(PR_CAPBSET_DROP, CAP_NET_RAW, 0, 0, 0) == 0);
	CHECK(5, prctl(PR_CAPBSET_READ, CAP_NET_RAW, 0, 0, 0) == 0);
	CHECK(6, prctl(PR_CAPBSET_DROP, CAP_NET_RAW, 0, 0, 0) == 0);

	pid_t child = fork();
	if (child == 0) {
		if (prctl(PR_CAPBSET_READ, CAP_NET_RAW, 0, 0, 0) != 0) _exit(10);
		if (prctl(PR_CAPBSET_DROP, CAP_CHOWN, 0, 0, 0) != 0) _exit(11);
		_exit(0);
	}
	int status;
	CHECK(7, waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	CHECK(8, prctl(PR_CAPBSET_READ, CAP_CHOWN, 0, 0, 0) == 1);

	/* a process that cannot raise one cannot drop one either */
	header_t h = { _LINUX_CAPABILITY_VERSION_3, 0 };
	data_t d[2];
	CHECK(9, capget_(&h, d) == 0);
	d[0].effective &= ~(1u << CAP_SETPCAP);
	CHECK(10, capset_(&h, d) == 0);
	FAILS(11, prctl(PR_CAPBSET_DROP, CAP_KILL, 0, 0, 0), EPERM);
	CHECK(12, prctl(PR_CAPBSET_READ, CAP_KILL, 0, 0, 0) == 1);
	return 0;
}
`)
}

// A user who is not root has no capability and a full bounding set, and may neither raise one nor drop one of the set; the sets that a child has are its parent's, and one that a thread of the process sets is the process's, as the libraries that make a change in every thread leave it.
func TestCapabilitiesOfAUserAThreadAndAChild(t *testing.T) {
	runCGuestIn(t, simulation.Config{VirtualUID: 1000, VirtualGID: 1000, CapAdd: []string{"CHOWN", "KILL"}}, capHelpers+`
static void *lowers(void *arg) {
	header_t h = { _LINUX_CAPABILITY_VERSION_3, 0 };
	data_t d[2];
	if (capget_(&h, d)) return (void *)1;
	d[0].effective &= ~(1u << CAP_KILL);
	d[0].permitted &= ~(1u << CAP_KILL);
	return (void *)(long)(capset_(&h, d) ? 2 : 0);
}

int main(void) {
	unsigned long long e, p, i;
	CHECK(1, sets(&e, &p, &i) == 0 && e == ((1ULL << CAP_CHOWN) | (1ULL << CAP_KILL)) && p == e && i == e);
	CHECK(2, bounding() == (1ULL << 41) - 1);
	FAILS(3, prctl(PR_CAPBSET_DROP, CAP_NET_RAW, 0, 0, 0), EPERM);

	pid_t child = fork();
	if (child == 0) {
		unsigned long long ce, cp, ci;
		_exit(sets(&ce, &cp, &ci) == 0 && ce == e && cp == p && ci == i ? 0 : 1);
	}
	int status;
	CHECK(4, waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);

	pthread_t thread;
	void *result;
	CHECK(5, pthread_create(&thread, 0, lowers, 0) == 0 && pthread_join(thread, &result) == 0 && result == 0);
	CHECK(6, sets(&e, &p, &i) == 0 && e == (1ULL << CAP_CHOWN) && p == e);

	/* nothing that is not permitted can be made so, by a process that has none to spare */
	header_t h = { _LINUX_CAPABILITY_VERSION_3, 0 };
	data_t d[2];
	CHECK(7, capget_(&h, d) == 0);
	d[0].permitted |= 1u << CAP_NET_RAW;
	d[0].effective |= 1u << CAP_NET_RAW;
	FAILS(8, capset_(&h, d), EPERM);
	return 0;
}
`)
}
