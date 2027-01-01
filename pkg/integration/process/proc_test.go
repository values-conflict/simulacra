//go:build linux && !posix_trap

package process_test

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// procHelpers are what the C guests of /proc share: a check that names itself and its number when it fails, a file read whole, and the value of a line of a `status`.
const procHelpers = `
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d: %s (errno %d)\n", n, #cond, errno); return n; } } while (0)
#define FAILS(n, call, want) do { errno = 0; if ((call) != -1 || errno != (want)) { fprintf(stderr, "check %d: %s: errno %d, want %d\n", n, #call, errno, (int)(want)); return n; } } while (0)

/* the whole of a file, or -1 */
static int slurp(const char *path, char *buf, size_t n) {
	int fd = open(path, O_RDONLY);
	if (fd < 0) return -1;
	size_t len = 0;
	ssize_t r;
	while (len < n - 1 && (r = read(fd, buf + len, n - 1 - len)) > 0) len += r;
	close(fd);
	buf[len] = 0;
	return (int)len;
}

/* the text after "key:" and the white space that follows it, on the line that starts with it */
static int value(const char *text, const char *key, char *out, size_t n) {
	size_t k = strlen(key);
	const char *line = text;
	while (line && *line) {
		if (!strncmp(line, key, k) && line[k] == ':') {
			const char *v = line + k + 1;
			while (*v == '\t' || *v == ' ') v++;
			size_t len = strcspn(v, "\n");
			if (len >= n) len = n - 1;
			memcpy(out, v, len);
			out[len] = 0;
			return 1;
		}
		line = strchr(line, '\n');
		if (line) line++;
	}
	return 0;
}

static long number(const char *text, const char *key) {
	char v[128];
	return value(text, key, v, sizeof v) ? atol(v) : -1;
}

/* the status of the task that a name of /proc leads to, as a string of the field asked for */
static long field_of(const char *path, const char *key) {
	static char text[8192];
	return slurp(path, text, sizeof text) > 0 ? number(text, key) : -2;
}

static int names(const char *dir, const char *want) {
	DIR *d = opendir(dir);
	struct dirent *e;
	int found = 0;
	while (d && (e = readdir(d))) if (!strcmp(e->d_name, want)) found = 1;
	if (d) closedir(d);
	return found;
}
`

// What a task's `status` and `stat` say of it is the guest's: its IDs in its PID namespace, its identity, its capabilities, and that it runs; what /proc/self and the listing of /proc lead to and list is the guest's own; and the file is made when it is opened, so that it says what the guest is then.
func TestProcStatusIsTheGuests(t *testing.T) {
	program := strings.NewReplacer("SUPERVISOR", fmt.Sprint(os.Getpid())).Replace(procHelpers + `
int main(void) {
	static char st[8192];
	char v[256], link[64];
	struct stat sb;

	CHECK(1, getpid() == 1);
	CHECK(2, slurp("/proc/self/status", st, sizeof st) > 0);
	CHECK(3, number(st, "Pid") == getpid() && number(st, "Tgid") == getpid());
	CHECK(4, number(st, "PPid") == getppid() && number(st, "TracerPid") == 0);
	CHECK(5, value(st, "Uid", v, sizeof v) && !strcmp(v, "0\t0\t0\t0"));
	CHECK(6, value(st, "Gid", v, sizeof v) && !strcmp(v, "0\t0\t0\t0"));
	CHECK(7, number(st, "NSpid") == getpid() && number(st, "NStgid") == getpid());
	CHECK(8, number(st, "NSpgid") == getpgrp() && number(st, "NSsid") == getsid(0));
	CHECK(9, value(st, "State", v, sizeof v) && v[0] == 'R');
	CHECK(10, number(st, "NoNewPrivs") == 0);

	/* the capability sets are what capget says */
	struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
	struct __user_cap_data_struct data[2];
	CHECK(11, syscall(SYS_capget, &header, data) == 0);
	unsigned long long eff = 0, prm = 0, inh = 0;
	CHECK(12, value(st, "CapEff", v, sizeof v) && sscanf(v, "%llx", &eff) == 1);
	CHECK(13, value(st, "CapPrm", v, sizeof v) && sscanf(v, "%llx", &prm) == 1);
	CHECK(14, value(st, "CapInh", v, sizeof v) && sscanf(v, "%llx", &inh) == 1);
	CHECK(15, eff == ((unsigned long long)data[1].effective << 32 | data[0].effective) && eff != 0);
	CHECK(16, prm == ((unsigned long long)data[1].permitted << 32 | data[0].permitted));
	CHECK(17, inh == ((unsigned long long)data[1].inheritable << 32 | data[0].inheritable));

	/* stat: the ID, the parent, the group and the session are the guest's, and there is no terminal of the guest's */
	long pid, ppid, pgrp, sid, tty, tpgid;
	char state;
	CHECK(20, slurp("/proc/self/stat", st, sizeof st) > 0);
	CHECK(21, sscanf(st, "%ld (%*[^)]) %c %ld %ld %ld %ld %ld", &pid, &state, &ppid, &pgrp, &sid, &tty, &tpgid) == 7);
	CHECK(22, pid == getpid() && state == 'R' && ppid == getppid() && pgrp == getpgrp() && sid == getsid(0));
	CHECK(23, tty == 0 && tpgid == -1);

	/* what the names of /proc lead to */
	ssize_t n = readlink("/proc/self", link, sizeof link - 1);
	CHECK(30, n > 0 && (link[n] = 0, !strcmp(link, "1")));
	n = readlink("/proc/thread-self", link, sizeof link - 1);
	CHECK(31, n > 0 && (link[n] = 0, !strcmp(link, "1/task/1")));
	CHECK(32, field_of("/proc/1/status", "Pid") == 1 && field_of("/proc/thread-self/status", "Pid") == 1);
	CHECK(33, field_of("/proc/self/task/1/status", "Pid") == 1);
	CHECK(34, names("/proc", "1") && names("/proc", "self") && names("/proc", "uptime"));
	CHECK(35, names("/proc/self/task", "1") && names("/proc/1", "status") && names("/proc/1", "task"));
	FAILS(36, open("/proc/2/status", O_RDONLY), ENOENT);
	FAILS(37, open("/proc/SUPERVISOR/status", O_RDONLY), ENOENT);
	FAILS(38, open("/proc/01/status", O_RDONLY), ENOENT);
	FAILS(39, open("/proc/1/task/2/status", O_RDONLY), ENOENT);
	FAILS(40, open("/proc/SUPERVISOR", O_RDONLY | O_DIRECTORY), ENOENT);

	/* the groups of the host are no groups of the guest's: it is at the root of the only hierarchy */
	CHECK(47, slurp("/proc/self/cgroup", st, sizeof st) > 0 && !strcmp(st, "0::/\n"));
	CHECK(48, slurp("/proc/1/task/1/cgroup", st, sizeof st) > 0 && !strcmp(st, "0::/\n"));

	/* owned by the task's effective identity, read-only */
	CHECK(41, stat("/proc/1", &sb) == 0 && S_ISDIR(sb.st_mode) && sb.st_uid == geteuid() && sb.st_gid == getegid());
	CHECK(42, stat("/proc/self/status", &sb) == 0 && S_ISREG(sb.st_mode) && (sb.st_mode & 0777) == 0444 && sb.st_uid == geteuid());
	CHECK(67, lstat("/proc/self/exe", &sb) == 0 && S_ISLNK(sb.st_mode) && sb.st_uid == geteuid() && sb.st_gid == getegid()); /* the links of a task are its own as well, and not the supervisor's user's */
	CHECK(68, lstat("/proc/self/cwd", &sb) == 0 && S_ISLNK(sb.st_mode) && sb.st_uid == geteuid() && sb.st_gid == getegid());
	CHECK(69, lstat("/proc/self/ns/uts", &sb) == 0 && S_ISLNK(sb.st_mode) && sb.st_uid == geteuid() && sb.st_gid == getegid());
	FAILS(43, open("/proc/self/status", O_WRONLY), EACCES);
	FAILS(44, open("/proc/self/status", O_RDWR), EACCES);
	FAILS(45, open("/proc/self/status", O_RDONLY | O_CREAT | O_EXCL, 0644), EEXIST);
	FAILS(46, open("/proc/self/status", O_RDONLY | O_TRUNC | O_CREAT | O_EXCL, 0644), EEXIST);

	/* read in parts, more than once, through a duplicate, and from a descriptor's own offset */
	int fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
	CHECK(50, fd >= 0);
	char head[16], rest[8192];
	CHECK(51, read(fd, head, sizeof head) == sizeof head && !memcmp(head, "Name:", 5));
	int copy = dup(fd);
	ssize_t got = read(copy, rest, sizeof rest);
	CHECK(52, got > 0 && memmem(rest, got, "Pid:\t1\n", 7));
	CHECK(53, lseek(fd, 0, SEEK_SET) == 0 && read(fd, head, 5) == 5 && !memcmp(head, "Name:", 5));
	CHECK(54, fcntl(fd, F_GETFD) == FD_CLOEXEC);
	CHECK(55, fstat(fd, &sb) == 0 && S_ISREG(sb.st_mode) && (sb.st_mode & 0777) == 0444 && sb.st_size == 0 && sb.st_uid == geteuid()); /* what the name says of it: the kernel's file has no size */
	CHECK(56, fstatat(fd, "", &sb, AT_EMPTY_PATH) == 0 && (sb.st_mode & 0777) == 0444 && sb.st_size == 0);
	FAILS(57, openat(fd, "x", O_RDONLY), ENOTDIR);
	close(fd);
	close(copy);

	/* it is made as the guest is when it is opened: a guest that is no root has no capability, and is the IDs it now is */
	CHECK(60, setresuid(5, 6, 7) == 0);
	CHECK(61, slurp("/proc/self/status", st, sizeof st) > 0);
	CHECK(62, value(st, "Uid", v, sizeof v) && !strcmp(v, "5\t6\t7\t6"));
	CHECK(63, value(st, "CapEff", v, sizeof v) && !strcmp(v, "0000000000000000"));
	CHECK(64, value(st, "CapPrm", v, sizeof v) && !strcmp(v, "0000000000000000"));
	CHECK(65, stat("/proc/self/status", &sb) == 0 && sb.st_uid == 6);
	CHECK(58, lstat("/proc/self/exe", &sb) == 0 && sb.st_uid == 6); /* a link follows the identity that the task has now */
	CHECK(66, prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && field_of("/proc/self/status", "NoNewPrivs") == 1);
	return 0;
}
`)
	runCGuestIn(t, simulation.Config{VirtualUID: 0, VirtualGID: 0}, program)
}

// Another task's directory is named by the ID that the guest has for it, and what its `status` says is that task's: its own ID, its parent, its group, and that it is asleep where it waits.  The thread of a process is a task of it, listed below the process's "task" directory and not in /proc itself, and /proc/self is the process and /proc/thread-self the thread.  A task that is gone is not there.
func TestProcHasTheTasksOfTheGuest(t *testing.T) {
	runCGuestIn(t, simulation.Config{VirtualUID: 0, VirtualGID: 0}, procHelpers+`
static volatile int ready, release;
static volatile long tid, thread_failed;

static void *thread(void *arg) {
	tid = syscall(SYS_gettid);
	static char st[8192];
	char link[64];
	/* /proc/self is the process and /proc/thread-self this thread, whose ID is its own */
	if (field_of("/proc/self/status", "Pid") != getpid() || field_of("/proc/self/status", "Tgid") != getpid()) thread_failed = 1;
	if (field_of("/proc/thread-self/status", "Pid") != tid || field_of("/proc/thread-self/status", "Tgid") != getpid()) thread_failed = 2;
	ssize_t n = readlink("/proc/thread-self", link, sizeof link - 1);
	char want[64];
	snprintf(want, sizeof want, "%d/task/%ld", getpid(), tid);
	if (n <= 0 || (link[n] = 0, strcmp(link, want))) thread_failed = 3;
	if (slurp("/proc/thread-self/status", st, sizeof st) <= 0 || st[0] != 'N') thread_failed = 4;
	ready = 1;
	while (!release) usleep(1000);
	return NULL;
}

int main(void) {
	char path[64], text[8192], v[128];
	int pipes[2], hold[2];

	/* a child, asleep in a read */
	CHECK(1, pipe(pipes) == 0 && pipe(hold) == 0);
	pid_t child = fork();
	if (child == 0) {
		char b;
		close(hold[1]); /* the guest's own end is the one whose close lets this read end */
		write(pipes[1], "x", 1);
		read(hold[0], &b, 1);
		_exit(0);
	}
	CHECK(2, child > 1);
	char b;
	CHECK(3, read(pipes[0], &b, 1) == 1);
	snprintf(path, sizeof path, "/proc/%d/status", child);
	int read_status = 0;
	for (int i = 0; i < 400; i++) { /* it is asleep once it is in its read, which takes as long as the machine takes to get it there; the file that says so is the one that is looked at, since a task that is traced is asleep as it stops at each call, and awake as it goes on to the next */
		read_status = slurp(path, text, sizeof text) > 0;
		if (read_status && value(text, "State", v, sizeof v) && v[0] == 'S') break;
		usleep(5000);
	}
	CHECK(4, read_status);
	CHECK(5, number(text, "Pid") == child && number(text, "Tgid") == child && number(text, "PPid") == getpid());
	CHECK(6, number(text, "NSpid") == child && number(text, "NSpgid") == getpgrp() && number(text, "NSsid") == getsid(0));
	CHECK(7, value(text, "State", v, sizeof v) && v[0] == 'S');
	snprintf(path, sizeof path, "/proc/%d/stat", child);
	long pid = 0, ppid = 0, pgrp = 0;
	char state = 0;
	int read_stat = 0;
	for (int i = 0; i < 400; i++) { /* as for the status above: the stat that says asleep is the one that is looked at */
		read_stat = slurp(path, text, sizeof text) > 0;
		if (read_stat && sscanf(text, "%ld (%*[^)]) %c %ld %ld", &pid, &state, &ppid, &pgrp) == 4 && state == 'S') break;
		usleep(5000);
	}
	CHECK(8, read_stat);
	CHECK(9, pid == child && state == 'S' && ppid == getpid() && pgrp == getpgrp());
	snprintf(path, sizeof path, "/proc/%d", child);
	char dirname[16];
	snprintf(dirname, sizeof dirname, "%d", child);
	CHECK(10, names("/proc", dirname));

	/* a thread of this process, while it lives */
	pthread_t th;
	CHECK(11, pthread_create(&th, NULL, thread, NULL) == 0);
	while (!ready) usleep(1000);
	CHECK(12, thread_failed == 0);
	CHECK(13, tid > getpid() && tid != child);
	char tidname[16];
	snprintf(tidname, sizeof tidname, "%ld", tid);
	CHECK(14, names("/proc/self/task", tidname) && names("/proc/self/task", "1") && !names("/proc", tidname));
	snprintf(path, sizeof path, "/proc/self/task/%ld/status", tid);
	CHECK(15, field_of(path, "Pid") == tid && field_of(path, "Tgid") == getpid());
	snprintf(path, sizeof path, "/proc/%ld/status", tid); /* a thread may be named directly: it is just not listed */
	CHECK(16, field_of(path, "Pid") == tid && field_of(path, "Tgid") == getpid());
	snprintf(path, sizeof path, "/proc/%d/task/%ld/status", child, tid); /* a thread of another group is not of the child's */
	FAILS(17, open(path, O_RDONLY), ENOENT);
	snprintf(path, sizeof path, "/proc/%ld/task/%ld/status", tid, tid);
	CHECK(18, field_of(path, "Pid") == tid);
	release = 1;
	CHECK(19, pthread_join(th, NULL) == 0);
	CHECK(20, thread_failed == 0);
	snprintf(path, sizeof path, "/proc/self/task/%ld/status", tid);
	FAILS(21, open(path, O_RDONLY), ENOENT); /* the thread has ended: its joiner is woken after the supervisor has seen its end */
	CHECK(22, !names("/proc/self/task", tidname));

	/* the child's view of the guest: its parent is the guest, and its own ID is 2 */
	pid_t second = fork();
	if (second == 0) {
		char p[64];
		snprintf(p, sizeof p, "/proc/%d/status", getppid());
		int ok = field_of("/proc/self/status", "Pid") == getpid() && field_of("/proc/self/status", "PPid") == getppid() && field_of(p, "Pid") == getppid() && getppid() == 1;
		/* a group of its own is its own ID in the guest's numbers, as getpgrp says, and not the host's */
		ok = ok && setpgid(0, 0) == 0 && field_of("/proc/self/status", "NSpgid") == getpid() && getpgrp() == getpid();
		char stat[512];
		long pid, pgrp;
		ok = ok && slurp("/proc/self/stat", stat, sizeof stat) > 0 && sscanf(stat, "%ld (%*[^)]) %*c %*d %ld", &pid, &pgrp) == 2 && pgrp == getpid();
		_exit(ok ? 0 : 1);
	}
	int status;
	CHECK(23, waitpid(second, &status, 0) == second && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	snprintf(path, sizeof path, "/proc/%d/status", second);
	FAILS(24, open(path, O_RDONLY), ENOENT); /* reaped */

	/* a child that has ended stays until it is waited for, as a task that is no longer running: the listing of /proc does not have it, as the kernel's does not list one that is gone */
	close(hold[1]);
	CHECK(25, waitpid(child, &status, 0) == child && WIFEXITED(status));
	snprintf(path, sizeof path, "/proc/%d/status", child);
	FAILS(26, open(path, O_RDONLY), ENOENT);
	CHECK(27, !names("/proc", dirname));
	return 0;
}
`)
}

// A guest that is given the host's IDs (--pid=host) has the host's /proc as it is: the numbers are the same in both, and the files are the kernel's.
func TestProcUnderPIDHostIsTheHosts(t *testing.T) {
	runCGuestIn(t, simulation.Config{PIDHost: true}, procHelpers+`
int main(void) {
	char path[64], link[64];
	CHECK(1, field_of("/proc/self/status", "Pid") == getpid());
	snprintf(path, sizeof path, "/proc/%d/status", getpid());
	CHECK(2, field_of(path, "Pid") == getpid());
	ssize_t n = readlink("/proc/self", link, sizeof link - 1);
	char want[32];
	snprintf(want, sizeof want, "%d", getpid());
	CHECK(3, n > 0 && (link[n] = 0, !strcmp(link, want)));
	CHECK(4, names("/proc", want) && names("/proc", "1"));
	return 0;
}
`)
}

// The files of /proc that say what the system is say what the guest is: the host names of its UTS namespace (its own after it makes one, and as it sets them), and the command line and file system types that do not give away the host's.  A write to them is refused as to a read-only mount, and what else is in /proc/sys is the host's.
func TestProcSystemFilesAreTheGuests(t *testing.T) {
	program := procHelpers + `
#include <sched.h>
#include <sys/utsname.h>

static int is(const char *path, const char *want) {
	char text[1024];
	return slurp(path, text, sizeof text) >= 0 && !strcmp(text, want);
}

int main(void) {
	char text[4096];
	struct utsname u;

	CHECK(1, is("/proc/cmdline", "BOOT_IMAGE=/vmlinuz\n"));
	CHECK(2, slurp("/proc/filesystems", text, sizeof text) > 0 && strstr(text, "nodev\ttmpfs\n") && strstr(text, "\text4\n"));
	CHECK(3, is("/proc/sys/kernel/hostname", "spoon\n") && is("/proc/sys/kernel/domainname", "matrix\n"));

	/* what the guest sets is what it reads, and the calls agree */
	CHECK(4, sethostname("renamed", 7) == 0 && is("/proc/sys/kernel/hostname", "renamed\n"));
	CHECK(5, setdomainname("nis", 3) == 0 && is("/proc/sys/kernel/domainname", "nis\n"));
	CHECK(6, uname(&u) == 0 && !strcmp(u.nodename, "renamed") && !strcmp(u.domainname, "nis"));

	/* a namespace of its own is its own names, and the parent's are as they were */
	pid_t child = fork();
	if (child == 0) {
		if (unshare(CLONE_NEWUTS) != 0) _exit(10);
		if (!is("/proc/sys/kernel/hostname", "renamed\n")) _exit(11); /* it starts with the names of the namespace it left */
		if (sethostname("inner", 5) != 0 || !is("/proc/sys/kernel/hostname", "inner\n")) _exit(12);
		_exit(0);
	}
	int status;
	CHECK(7, waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	CHECK(8, is("/proc/sys/kernel/hostname", "renamed\n"));

	/* a read-only mount, to a guest that may write the file, and permission's own answer to one that may not */
	FAILS(9, open("/proc/sys/kernel/hostname", O_WRONLY), EROFS);
	FAILS(10, open("/proc/sys/kernel/hostname", O_RDONLY | O_TRUNC), EROFS);
	FAILS(11, open("/proc/cmdline", O_WRONLY), EACCES);
	struct stat sb;
	CHECK(12, stat("/proc/sys/kernel/hostname", &sb) == 0 && S_ISREG(sb.st_mode) && (sb.st_mode & 0777) == 0644);
	CHECK(13, stat("/proc/cmdline", &sb) == 0 && S_ISREG(sb.st_mode) && (sb.st_mode & 0777) == 0444);

	/* the rest of /proc/sys is the host's, which is what uname says as well */
	CHECK(14, slurp("/proc/sys/kernel/osrelease", text, sizeof text) > 0 && uname(&u) == 0 && !strncmp(text, u.release, strlen(u.release)));
	return 0;
}
`
	runCGuestIn(t, simulation.Config{VirtualUID: 0, VirtualGID: 0, Hostname: "spoon", Domainname: "matrix"}, program)

	// a guest that is not root has no write permission on them, which is what it is told first
	runCGuestIn(t, simulation.Config{VirtualUID: 1000, VirtualGID: 1000, Hostname: "spoon"}, procHelpers+`
int main(void) {
	FAILS(1, open("/proc/sys/kernel/hostname", O_WRONLY), EACCES);
	CHECK(2, field_of("/proc/self/status", "Pid") == getpid());
	return 0;
}
`)
}

// What /proc says of the system is the guest's under --pid=host as well: the host's IDs are the guest's there, and the names are not.
func TestProcSystemFilesUnderPIDHost(t *testing.T) {
	runCGuestIn(t, simulation.Config{PIDHost: true, Hostname: "spoon"}, procHelpers+`
int main(void) {
	char text[256];
	CHECK(1, slurp("/proc/sys/kernel/hostname", text, sizeof text) > 0 && !strcmp(text, "spoon\n"));
	CHECK(2, slurp("/proc/cmdline", text, sizeof text) > 0 && !strcmp(text, "BOOT_IMAGE=/vmlinuz\n"));
	return 0;
}
`)
}

// A guest does not set what the host's kernel is, and does not see what a container's runtime covers: /proc/sys and the directories below it are read-only, whatever the supervisor's own user may write; the kernel's memory, its keys, the file that reboots the host and the like are not there; and what is the guest's own to set (the name of its task, its score for the kernel's memory killer) it still sets.
func TestProcIsReadOnlyAndMasked(t *testing.T) {
	// the test guests are made read-only, and /proc is asked to be written, as a run that changes things is
	runCGuestIn(t, simulation.Config{VirtualUID: 0, VirtualGID: 0, Mounts: []simulation.MountSpec{simulation.BindMount("/proc", "/proc").RW()}}, procHelpers+`
int main(void) {
	char text[256];
	struct stat sb;

	FAILS(1, open("/proc/sys/kernel/hostname", O_WRONLY), EROFS);
	FAILS(2, open("/proc/sys/kernel/osrelease", O_WRONLY | O_TRUNC), EROFS);
	FAILS(3, mkdir("/proc/sys/kernel/x", 0755), EROFS);
	FAILS(4, chmod("/proc/sys/kernel/osrelease", 0600), EROFS);
	FAILS(5, unlink("/proc/sys/kernel/osrelease"), EROFS);
	FAILS(6, rename("/proc/sys/kernel/osrelease", "/proc/sys/kernel/x"), EROFS);
	CHECK(7, slurp("/proc/sys/kernel/osrelease", text, sizeof text) > 0);

	const char *masked[] = {"kcore", "keys", "sysrq-trigger", "timer_list", "sched_debug", "latency_stats", "acpi", "scsi", "asound", "timer_stats"};
	for (int i = 0; i < (int)(sizeof masked / sizeof *masked); i++) {
		char path[64];
		snprintf(path, sizeof path, "/proc/%s", masked[i]);
		FAILS(10 + i, open(path, O_RDONLY), ENOENT);
		FAILS(30 + i, stat(path, &sb), ENOENT);
		CHECK(50 + i, !names("/proc", masked[i]));
	}
	CHECK(70, names("/proc", "sys") && names("/proc", "self") && names("/proc", "uptime"));

	/* what is of the guest's own to set, it sets: the name of the task, and its score for the memory killer */
	int fd = open("/proc/self/comm", O_WRONLY);
	CHECK(71, fd >= 0 && write(fd, "renamed", 7) == 7);
	close(fd);
	CHECK(72, slurp("/proc/self/comm", text, sizeof text) > 0 && !strcmp(text, "renamed\n"));
	fd = open("/proc/self/oom_score_adj", O_WRONLY);
	CHECK(73, fd >= 0 && write(fd, "100", 3) == 3);
	close(fd);
	CHECK(74, slurp("/proc/self/oom_score_adj", text, sizeof text) > 0 && !strcmp(text, "100\n"));
	return 0;
}
`)
}

// The mounts that a guest reads are the simulation's: its root and the ones it was given, the synthetic /dev and /proc with the read-only directories below it, each on the mount that it is on, and the host's own (its /sys, its /run) are not there; and a tmpfs that the guest mounts is listed while it is mounted, on the mount it is made on, and is gone from the lists when it is not.
func TestProcMountsAreTheSimulations(t *testing.T) {
	runCGuestIn(t, simulation.Config{VirtualUID: 0, VirtualGID: 0, Mounts: []simulation.MountSpec{simulation.TmpfsMount("/mnt")}}, procHelpers+`
#include <sys/mount.h>

/* the line of mountinfo whose mount point is point, and its fields: id, parent, and the type that follows the separator */
static int entry(const char *file, const char *point, int *id, int *parent, char *type, char *options) {
	FILE *f = fopen(file, "r");
	char line[1024];
	int found = 0;
	while (f && fgets(line, sizeof line, f)) {
		char dev[32], root[256], at[256], opts[128], sep[8], fs[64];
		int i, p;
		if (sscanf(line, "%d %d %31s %255s %255s %127s %7s %63s", &i, &p, dev, root, at, opts, sep, fs) == 8 && !strcmp(sep, "-") && !strcmp(at, point)) {
			*id = i; *parent = p; strcpy(type, fs); strcpy(options, opts);
			found = 1;
		}
	}
	if (f) fclose(f);
	return found;
}

int main(void) {
	int id, parent, mnt;
	char type[64], options[128], text[8192];

	CHECK(1, entry("/proc/self/mountinfo", "/", &id, &parent, type, options) && parent == 0);
	CHECK(2, entry("/proc/self/mountinfo", "/proc", &id, &parent, type, options) && !strcmp(type, "proc"));
	CHECK(3, entry("/proc/self/mountinfo", "/proc/sys", &id, &parent, type, options) && !strcmp(type, "proc") && !strncmp(options, "ro,", 3) && strstr(options, "nosuid,nodev,noexec"));
	int proc_id = id;
	CHECK(4, entry("/proc/self/mountinfo", "/proc/sys", &id, &parent, type, options) && parent != 0);
	CHECK(5, entry("/proc/self/mountinfo", "/dev", &id, &parent, type, options) && !strcmp(type, "devtmpfs") && !strncmp(options, "rw,", 3));
	int dev_id = id;
	CHECK(6, entry("/proc/self/mountinfo", "/dev/shm", &id, &parent, type, options) && !strcmp(type, "tmpfs") && parent == dev_id);
	CHECK(7, entry("/proc/self/mountinfo", "/mnt", &mnt, &parent, type, options) && !strcmp(type, "tmpfs"));
	CHECK(8, !entry("/proc/self/mountinfo", "/sys", &id, &parent, type, options) && !entry("/proc/self/mountinfo", "/run", &id, &parent, type, options));
	(void)proc_id;

	/* a tmpfs that the guest mounts is on the mount it is made in, is listed as it is mounted, and goes when it is unmounted */
	CHECK(10, mkdir("/mnt/x", 0755) == 0 && mount("none", "/mnt/x", "tmpfs", MS_NOSUID, "size=1m") == 0);
	CHECK(11, entry("/proc/self/mountinfo", "/mnt/x", &id, &parent, type, options) && !strcmp(type, "tmpfs") && parent == mnt && strstr(options, "nosuid"));
	CHECK(12, slurp("/proc/self/mounts", text, sizeof text) > 0 && strstr(text, " /mnt/x tmpfs rw,nosuid,"));
	CHECK(13, slurp("/proc/mounts", text, sizeof text) > 0 && strstr(text, " /mnt/x tmpfs "));
	CHECK(14, umount("/mnt/x") == 0);
	CHECK(15, !entry("/proc/self/mountinfo", "/mnt/x", &id, &parent, type, options));
	CHECK(16, slurp("/proc/self/mounts", text, sizeof text) > 0 && !strstr(text, " /mnt/x "));

	/* a file of the task, read by another as it is the other's: the same mounts */
	struct stat sb;
	CHECK(17, stat("/proc/self/mountinfo", &sb) == 0 && S_ISREG(sb.st_mode) && (sb.st_mode & 0777) == 0444);
	CHECK(18, entry("/proc/1/mountinfo", "/dev/shm", &id, &parent, type, options));
	return 0;
}
`)
}

// The links of a task are where the guest sees them lead, for any task and not only the reader: its working directory (a directory of a tmpfs, which the host has no name for), its root, the program it runs, and the descriptors that it holds by the names they were opened by; a pipe is the kernel's name for it, and a link that is followed (opened, or listed) is the guest's own file.
func TestProcLinksAreTheGuests(t *testing.T) {
	runCGuestIn(t, simulation.Config{VirtualUID: 0, VirtualGID: 0, Mounts: []simulation.MountSpec{simulation.TmpfsMount("/mnt")}}, procHelpers+`
static ssize_t link_of(const char *path, char *out, size_t n) {
	ssize_t r = readlink(path, out, n - 1);
	if (r >= 0) out[r] = 0;
	return r;
}

int main(void) {
	char link[512], path[96], self_exe[512];
	int ready[2], hold[2];

	int fd = open("/mnt/f", O_CREAT | O_RDWR, 0644);
	CHECK(1, fd >= 0);
	snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
	CHECK(2, link_of(path, link, sizeof link) > 0 && !strcmp(link, "/mnt/f"));
	CHECK(3, pipe(ready) == 0 && pipe(hold) == 0);
	snprintf(path, sizeof path, "/proc/self/fd/%d", ready[0]);
	CHECK(4, link_of(path, link, sizeof link) > 0 && !strncmp(link, "pipe:[", 6));
	CHECK(5, link_of("/proc/self/exe", self_exe, sizeof self_exe) > 0);

	pid_t child = fork();
	if (child == 0) {
		char b;
		close(hold[1]);
		if (chdir("/mnt") != 0) _exit(10);
		write(ready[1], "x", 1);
		read(hold[0], &b, 1);
		_exit(0);
	}
	char b;
	CHECK(6, read(ready[0], &b, 1) == 1);

	/* what the child holds and where it is, as it sees them */
	snprintf(path, sizeof path, "/proc/%d/cwd", child);
	CHECK(10, link_of(path, link, sizeof link) > 0 && !strcmp(link, "/mnt"));
	snprintf(path, sizeof path, "/proc/%d/root", child);
	CHECK(11, link_of(path, link, sizeof link) > 0 && !strcmp(link, "/"));
	snprintf(path, sizeof path, "/proc/%d/exe", child);
	CHECK(12, link_of(path, link, sizeof link) > 0 && !strcmp(link, self_exe));
	snprintf(path, sizeof path, "/proc/%d/fd/%d", child, fd);
	CHECK(13, link_of(path, link, sizeof link) > 0 && !strcmp(link, "/mnt/f"));
	snprintf(path, sizeof path, "/proc/%d/fd/%d", child, ready[1]);
	CHECK(14, link_of(path, link, sizeof link) > 0 && !strncmp(link, "pipe:[", 6));
	snprintf(path, sizeof path, "/proc/%d/task/%d/cwd", child, child);
	CHECK(15, link_of(path, link, sizeof link) > 0 && !strcmp(link, "/mnt"));

	/* followed, they are the guest's own: the directory it is in, and the file it holds */
	snprintf(path, sizeof path, "/proc/%d/cwd", child);
	DIR *d = opendir(path);
	int listed = 0;
	struct dirent *e;
	while (d && (e = readdir(d))) if (!strcmp(e->d_name, "f")) listed = 1;
	CHECK(16, d && listed);
	if (d) closedir(d);
	struct stat sb, want;
	CHECK(17, stat(path, &sb) == 0 && stat("/mnt", &want) == 0 && S_ISDIR(sb.st_mode) && sb.st_ino == want.st_ino);
	snprintf(path, sizeof path, "/proc/%d/fd/%d", child, fd);
	CHECK(18, write(fd, "hello", 5) == 5);
	int again = open(path, O_RDONLY);
	char text[16] = "";
	CHECK(19, again >= 0 && pread(again, text, 5, 0) == 5 && !memcmp(text, "hello", 5));
	close(again);

	close(hold[1]);
	int status;
	CHECK(20, waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	return 0;
}
`)
}

// The namespaces of a task are the guest's: the number that its link of ns/uts says is its UTS namespace's (which a stat says as well), one that another task made is not the same, the others are the host's, and a guest that is root joins another's UTS namespace by a descriptor of the link, as nsenter does, and one that is not root does not.
func TestProcNamespaceLinksAndSetns(t *testing.T) {
	program := procHelpers + `
#include <sched.h>
#include <sys/utsname.h>

static int ns_of(const char *path, char *kind, unsigned long *ino) {
	char link[128];
	ssize_t n = readlink(path, link, sizeof link - 1);
	if (n <= 0) return 0;
	link[n] = 0;
	return sscanf(link, "%15[a-z_]:[%lu]", kind, ino) == 2;
}

int main(void) {
	char kind[16], path[96], name[64];
	unsigned long mine, yours, stat_ino;
	struct stat sb;
	int pipes[2], hold[2];

	CHECK(1, ns_of("/proc/self/ns/uts", kind, &mine) && !strcmp(kind, "uts"));
	CHECK(2, stat("/proc/self/ns/uts", &sb) == 0 && sb.st_ino == mine);
	CHECK(3, ns_of("/proc/self/ns/pid", kind, &yours) && !strcmp(kind, "pid") && yours != mine);
	unsigned long pid_ns = yours;
	CHECK(4, ns_of("/proc/self/ns/pid_for_children", kind, &yours) && !strcmp(kind, "pid") && yours == pid_ns);
	CHECK(5, ns_of("/proc/self/ns/mnt", kind, &yours) && !strcmp(kind, "mnt"));

	/* a child makes a namespace of its own, and is in it */
	CHECK(6, pipe(pipes) == 0 && pipe(hold) == 0);
	pid_t child = fork();
	if (child == 0) {
		char b;
		close(hold[1]);
		if (unshare(CLONE_NEWUTS) != 0 || sethostname("inner", 5) != 0) _exit(10);
		write(pipes[1], "x", 1);
		read(hold[0], &b, 1);
		_exit(0);
	}
	char b;
	CHECK(7, read(pipes[0], &b, 1) == 1);
	snprintf(path, sizeof path, "/proc/%d/ns/uts", child);
	CHECK(8, ns_of(path, kind, &yours) && yours != mine);
	snprintf(path, sizeof path, "/proc/%d/ns/pid", child);
	CHECK(9, ns_of(path, kind, &yours) && yours == pid_ns); /* but the same PID namespace */

	/* joined by a descriptor of the link: the names are its names, and the link says its number */
	snprintf(path, sizeof path, "/proc/%d/ns/uts", child);
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	CHECK(10, fd >= 0);
	snprintf(path, sizeof path, "/proc/%d/ns/uts", child);
	ns_of(path, kind, &yours);
	FAILS(11, setns(fd, CLONE_NEWNET), EINVAL);
	CHECK(12, gethostname(name, sizeof name) == 0 && strcmp(name, "inner") != 0); /* nothing has changed */
	CHECK(13, setns(fd, CLONE_NEWUTS) == 0);
	CHECK(14, gethostname(name, sizeof name) == 0 && !strcmp(name, "inner"));
	CHECK(15, ns_of("/proc/self/ns/uts", kind, &mine) && mine == yours);
	CHECK(16, slurp("/proc/sys/kernel/hostname", name, sizeof name) > 0 && !strcmp(name, "inner\n")); /* the file of it says so too */
	CHECK(17, setns(fd, 0) == 0);

	/* what is not a namespace of the guest's is not joined */
	int other = open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC);
	CHECK(18, other >= 0);
	FAILS(19, setns(other, 0), EPERM);
	FAILS(20, setns(-1, 0), EPERM);
	close(other);
	close(fd);
	close(hold[1]);
	int status;
	CHECK(21, waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	return 0;
}
`
	runCGuestIn(t, simulation.Config{VirtualUID: 0, VirtualGID: 0, Hostname: "outer"}, program)

	// a guest that has not CAP_SYS_ADMIN may not join one, whoever's it is
	runCGuestIn(t, simulation.Config{VirtualUID: 1000, VirtualGID: 1000, Hostname: "outer"}, procHelpers+`
#include <sched.h>
int main(void) {
	int fd = open("/proc/self/ns/uts", O_RDONLY | O_CLOEXEC);
	CHECK(1, fd >= 0);
	FAILS(2, setns(fd, CLONE_NEWUTS), EPERM);
	FAILS(3, setns(fd, CLONE_NEWNET), EINVAL);
	return 0;
}
`)
}

// A process that has ended and that its parent has not waited for is in /proc as the kernel has it, until the parent does: a zombie, listed and named by the ID that the guest has for it, whose parent is the guest's number for its parent, with no program and no working directory; a parent that ignores the end of its children is left with none; and a zombie whose parent goes first is the child of the process that adopts it.
func TestProcHasZombies(t *testing.T) {
	runCGuestIn(t, simulation.Config{VirtualUID: 0, VirtualGID: 0}, procHelpers+`
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>

static void pause_ms(int ms) {
	struct timespec ts = { 0, ms * 1000000L };
	nanosleep(&ts, NULL);
}

int main(void) {
	static char st[8192];
	char path[64], num[16], v[256], link[64];
	struct stat sb;
	siginfo_t si;

	/* a child that has ended, and that the parent has looked at without reaping */
	pid_t z = fork();
	if (z == 0) _exit(7);
	CHECK(1, z == 2 && waitid(P_PID, z, &si, WEXITED | WNOWAIT) == 0 && si.si_pid == z);
	snprintf(num, sizeof num, "%d", z);
	CHECK(2, names("/proc", num));
	snprintf(path, sizeof path, "/proc/%d/status", z);
	CHECK(3, slurp(path, st, sizeof st) > 0 && value(st, "State", v, sizeof v) && v[0] == 'Z');
	CHECK(4, number(st, "Pid") == z && number(st, "Tgid") == z && number(st, "PPid") == getpid());
	snprintf(path, sizeof path, "/proc/%d/stat", z);
	CHECK(5, slurp(path, st, sizeof st) > 0 && strstr(st, ") Z 1 ") != NULL); /* the state, and its parent's number */
	snprintf(path, sizeof path, "/proc/%d", z);
	CHECK(6, stat(path, &sb) == 0 && S_ISDIR(sb.st_mode) && sb.st_uid == geteuid());
	CHECK(7, kill(z, 0) == 0);
	snprintf(path, sizeof path, "/proc/%d/exe", z);
	FAILS(8, readlink(path, link, sizeof link), ENOENT);

	/* reaped, it is gone */
	int status;
	CHECK(9, waitpid(z, &status, 0) == z && WIFEXITED(status) && WEXITSTATUS(status) == 7);
	CHECK(10, !names("/proc", num));
	snprintf(path, sizeof path, "/proc/%d/status", z);
	FAILS(11, open(path, O_RDONLY), ENOENT);

	/* a parent that ignores the end of its children never has one */
	signal(SIGCHLD, SIG_IGN);
	pid_t a = fork();
	if (a == 0) _exit(0);
	for (int i = 0; i < 200 && kill(a, 0) == 0; i++) pause_ms(10); /* the kernel reaps it as it ends */
	snprintf(num, sizeof num, "%d", a);
	CHECK(12, kill(a, 0) == -1 && !names("/proc", num));
	signal(SIGCHLD, SIG_DFL);

	/* a zombie whose parent goes first is the child of the process that adopts it: this one, which is the supervisor's subreaper here */
	CHECK(13, prctl(PR_SET_CHILD_SUBREAPER, 1) == 0);
	int sync[2];
	CHECK(14, pipe(sync) == 0);
	pid_t mid = fork();
	if (mid == 0) {
		pid_t gc = fork();
		if (gc == 0) _exit(0);
		siginfo_t inner;
		waitid(P_PID, gc, &inner, WEXITED | WNOWAIT); /* it has ended, and is this process's to reap */
		if (write(sync[1], &gc, sizeof gc) != sizeof gc) _exit(1);
		_exit(0);
	}
	pid_t gc = 0;
	CHECK(15, read(sync[0], &gc, sizeof gc) == sizeof gc && gc > mid);
	CHECK(16, waitpid(mid, &status, 0) == mid);
	snprintf(path, sizeof path, "/proc/%d/status", gc);
	CHECK(17, slurp(path, st, sizeof st) > 0 && value(st, "State", v, sizeof v) && v[0] == 'Z' && number(st, "PPid") == getpid());
	CHECK(18, waitpid(gc, &status, 0) == gc);
	FAILS(19, open(path, O_RDONLY), ENOENT);
	return 0;
}
`)
}
