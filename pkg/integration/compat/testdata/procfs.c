/* what a program sees of itself and of the tasks around it in /proc: the files `status` and `stat`, the names that lead to the program's own task, and what is listed.  The numbers of tasks are not printed (they are the guest's own on simulacra), only what they say of each other, and the names of the lines of a `status` in the order they come, which is the kernel's and does not vary.  The helpers are in common.h, which is put before this. */
#include <pthread.h>
#include <sys/prctl.h>
#include <sys/utsname.h>
#include <sys/syscall.h>
#include <sys/wait.h>

static void yes(const char *label, int cond) { printf("%s: %s\n", label, cond ? "yes" : "no"); }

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
	char v[256];
	return value(text, key, v, sizeof v) ? atol(v) : -1;
}

static int listed(const char *dir, const char *want) {
	DIR *d = opendir(dir);
	struct dirent *e;
	int found = 0;
	while (d && (e = readdir(d))) if (!strcmp(e->d_name, want)) found = 1;
	if (d) closedir(d);
	return found;
}

static int uname_release_is(const char *text) {
	struct utsname u;
	return uname(&u) == 0 && !strncmp(text, u.release, strlen(u.release));
}

/* the number of white-space separated words of a line */
static int words(const char *line) {
	int n = 0;
	for (const char *p = line; *p;) {
		while (*p == ' ' || *p == '\t' || *p == '\n') p++;
		if (!*p) break;
		n++;
		while (*p && *p != ' ' && *p != '\t' && *p != '\n') p++;
	}
	return n;
}

static volatile int ready, release;
static volatile long tid;

static void *thread(void *arg) {
	tid = syscall(SYS_gettid);
	ready = 1;
	while (!release) usleep(1000);
	return NULL;
}

int main(int argc, char **argv) {
	static char st[8192], text[8192];
	char v[256], link[512], path[96], want[32];
	struct stat sb;

	/* what the kernel says of the task, in the order that it says it: the names of the lines, and what the lines say of the task in relation to what the calls say */
	if (slurp("/proc/self/status", st, sizeof st) <= 0) { printf("status: unreadable\n"); return 0; }
	char keys[2048] = "";
	for (const char *line = st; line && *line; line = strchr(line, '\n') ? strchr(line, '\n') + 1 : NULL) {
		size_t k = strcspn(line, ":\n");
		if (line[k] != ':') continue;
		if (strlen(keys) + k + 2 < sizeof keys) { strncat(keys, line, k); strcat(keys, ","); }
	}
	printf("status-keys: %s\n", keys);
	yes("status-pid", number(st, "Pid") == getpid());
	yes("status-tgid", number(st, "Tgid") == getpid());
	yes("status-ppid", number(st, "PPid") == getppid());
	yes("status-tracer", number(st, "TracerPid") == 0);
	yes("status-nspid", number(st, "NSpid") == getpid());
	yes("status-nstgid", number(st, "NStgid") == getpid());
	yes("status-nspgid", number(st, "NSpgid") == getpgrp());
	yes("status-nssid", number(st, "NSsid") == getsid(0));
	yes("status-state", value(st, "State", v, sizeof v) && !strcmp(v, "R (running)"));
	yes("status-name", value(st, "Name", v, sizeof v) && v[0]);
	yes("status-uid", number(st, "Uid") == (long)getuid());
	yes("status-gid", number(st, "Gid") == (long)getgid());
	printf("status-threads: %ld\n", number(st, "Threads"));
	yes("status-nonewprivs", number(st, "NoNewPrivs") == prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));

	/* stat */
	long pid, ppid, pgrp, sid;
	char state;
	int fields = 0;
	if (slurp("/proc/self/stat", text, sizeof text) > 0) {
		char *end = strrchr(text, ')');
		for (char *p = end; end && *p && *p != '\n'; p++) if (*p == ' ') fields++;
		printf("stat-fields: %d\n", fields + 1);
	}
	yes("stat-parsed", sscanf(text, "%ld (%*[^)]) %c %ld %ld %ld", &pid, &state, &ppid, &pgrp, &sid) == 5);
	yes("stat-pid", pid == getpid());
	yes("stat-state", state == 'R');
	yes("stat-ppid", ppid == getppid());
	yes("stat-pgrp", pgrp == getpgrp());
	yes("stat-session", sid == getsid(0));

	/* the names that lead to this task */
	ssize_t n = readlink("/proc/self", link, sizeof link - 1);
	snprintf(want, sizeof want, "%d", getpid());
	yes("self-link", n > 0 && (link[n] = 0, !strcmp(link, want)));
	n = readlink("/proc/thread-self", link, sizeof link - 1);
	snprintf(want, sizeof want, "%d/task/%ld", getpid(), syscall(SYS_gettid));
	yes("thread-self-link", n > 0 && (link[n] = 0, !strcmp(link, want)));
	snprintf(path, sizeof path, "/proc/%d/status", getpid());
	yes("by-number", slurp(path, text, sizeof text) > 0 && number(text, "Pid") == getpid());
	snprintf(path, sizeof path, "/proc/%d/task/%d/stat", getpid(), getpid());
	yes("by-number-task", slurp(path, text, sizeof text) > 0 && atol(text) == getpid());
	snprintf(want, sizeof want, "%d", getpid());
	yes("listed-self", listed("/proc", "self") && listed("/proc", "thread-self"));
	yes("listed-number", listed("/proc", want));
	yes("listed-task", listed("/proc/self/task", want));
	yes("listed-files", listed("/proc/self", "status") && listed("/proc/self", "stat") && listed("/proc/self", "task") && listed("/proc/self", "fd"));

	/* the links of this task are where the calls say it is, and a descriptor is the name it was opened by */
	char cwd[512];
	n = readlink("/proc/self/cwd", link, sizeof link - 1);
	yes("cwd-link", n > 0 && (link[n] = 0, getcwd(cwd, sizeof cwd) && !strcmp(link, cwd)));
	n = readlink("/proc/self/root", link, sizeof link - 1);
	yes("root-link", n > 0 && (link[n] = 0, !strcmp(link, "/")));
	int held = open("/proc/cmdline", O_RDONLY);
	snprintf(path, sizeof path, "/proc/self/fd/%d", held);
	yes("fd-link-is-the-name", held >= 0 && (n = readlink(path, link, sizeof link - 1)) > 0 && (link[n] = 0, !strcmp(link, "/proc/cmdline")));
	close(held);
	snprintf(want, sizeof want, "/proc/%d/status", getpid());
	held = open("/proc/self/status", O_RDONLY);
	snprintf(path, sizeof path, "/proc/self/fd/%d", held);
	yes("fd-link-is-the-number", held >= 0 && (n = readlink(path, link, sizeof link - 1)) > 0 && (link[n] = 0, !strcmp(link, want)));
	close(held);

	/* the control groups: a line each of the form the kernel writes, a number, the controllers, and a path */
	{
		FILE *f = fopen("/proc/self/cgroup", "r");
		char line[1024];
		int lines = 0, whole = 0;
		while (f && fgets(line, sizeof line, f)) {
			int hierarchy;
			char controllers[256], where[512];
			lines++;
			if (sscanf(line, "%d:%255[^:]:%511s", &hierarchy, controllers, where) == 3 || sscanf(line, "%d::%511s", &hierarchy, where) == 2) whole++;
		}
		if (f) fclose(f);
		yes("cgroup-lines", lines > 0 && whole == lines);
	}

	/* what is mapped is named as the program's own path is: the program is among the files mapped, by the name that its link gives */
	{
		char exe[512];
		ssize_t len = readlink("/proc/self/exe", exe, sizeof exe - 1);
		static char maps[1 << 18], seek[600];
		if (len > 0) exe[len] = 0;
		snprintf(seek, sizeof seek, " %s\n", exe);
		int have = slurp("/proc/self/maps", maps, sizeof maps);
		yes("maps-names-the-program", len > 0 && have > 0 && strstr(maps, seek));
		yes("maps-smaps-agree", have > 0 && slurp("/proc/self/smaps", text, sizeof text) > 0 && strstr(text, seek));
	}

	/* the namespaces: a link says the kind and a number, which a stat of it says as its inode, and the namespaces of a task and of the child it made are the same where the child made none */
	{
		static const char *kinds[] = {"uts", "pid", "mnt", "net", "ipc", "user", "cgroup"};
		for (int i = 0; i < 7; i++) {
			char label[32], kind[16] = "";
			unsigned long ino = 0;
			snprintf(path, sizeof path, "/proc/self/ns/%s", kinds[i]);
			n = readlink(path, link, sizeof link - 1);
			if (n > 0) link[n] = 0;
			snprintf(label, sizeof label, "ns-%s-link", kinds[i]);
			yes(label, n > 0 && sscanf(link, "%15[a-z_]:[%lu]", kind, &ino) == 2 && !strcmp(kind, kinds[i]));
			snprintf(label, sizeof label, "ns-%s-stat", kinds[i]);
			yes(label, stat(path, &sb) == 0 && sb.st_ino == ino);
		}
	}

	/* the numbers that lead nowhere */
	opn("no-task", "/proc/0/status", O_RDONLY, 0);
	opn("no-task-leading-zero", "/proc/0001/status", O_RDONLY, 0);
	opn("no-task-sign", "/proc/+1/status", O_RDONLY, 0);
	opn("no-task-big", "/proc/99999999999/status", O_RDONLY, 0);
	snprintf(path, sizeof path, "/proc/%d/task/0/status", getpid());
	opn("no-thread", path, O_RDONLY, 0);
	snprintf(path, sizeof path, "/proc/%d/task/x/status", getpid());
	opn("no-thread-name", path, O_RDONLY, 0);
	snprintf(path, sizeof path, "/proc/%d/nothing", getpid());
	opn("no-file", path, O_RDONLY, 0);
	snprintf(path, sizeof path, "/proc/%d/status/deeper", getpid());
	opn("not-a-directory", path, O_RDONLY, 0);
	opn("directory-of-a-file", "/proc/self/status", O_RDONLY | O_DIRECTORY, 0);
	opn("exclusive", "/proc/self/status", O_RDONLY | O_CREAT | O_EXCL, 0644);

	/* what it is that the name is: owned by the task, read by everyone, in the directory that is the task's */
	N("stat-status", stat("/proc/self/status", &sb));
	printf("status-mode: %o\n", sb.st_mode & 07777);
	yes("status-regular", S_ISREG(sb.st_mode));
	yes("status-owner", sb.st_uid == geteuid() && sb.st_gid == getegid());
	N("stat-dir", stat("/proc/self", &sb));
	yes("dir-is-a-directory", S_ISDIR(sb.st_mode));
	yes("dir-owner", sb.st_uid == geteuid() && sb.st_gid == getegid());
	N("lstat-self", lstat("/proc/self", &sb));
	yes("self-is-a-link", S_ISLNK(sb.st_mode));

	/* a file is the same each time it is read, and a descriptor of it reads to its end, and again from the start */
	int fd = open("/proc/self/status", O_RDONLY);
	char a[64], b[64];
	yes("read-head", fd >= 0 && read(fd, a, 5) == 5 && !memcmp(a, "Name:", 5));
	yes("read-rest", read(fd, text, sizeof text) > 0);
	yes("read-end", read(fd, b, sizeof b) == 0);
	yes("read-again", lseek(fd, 0, SEEK_SET) == 0 && read(fd, b, 5) == 5 && !memcmp(b, "Name:", 5));
	close(fd);

	/* the files of the system that say what it is: the names agree with the calls, and the command line and the types are there */
	char name[256];
	yes("hostname-file", slurp("/proc/sys/kernel/hostname", text, sizeof text) > 0 && gethostname(name, sizeof name) == 0 && !strcmp(text, strcat(name, "\n")));
	yes("domainname-file", slurp("/proc/sys/kernel/domainname", text, sizeof text) > 0 && getdomainname(name, sizeof name) == 0 && !strcmp(text, strcat(name, "\n")));
	yes("cmdline-line", slurp("/proc/cmdline", text, sizeof text) > 1 && text[strlen(text) - 1] == '\n');
	yes("filesystems-known", slurp("/proc/filesystems", text, sizeof text) > 0 && strstr(text, "\tproc\n") && strstr(text, "\ttmpfs\n"));
	yes("osrelease-file", slurp("/proc/sys/kernel/osrelease", text, sizeof text) > 0 && uname_release_is(text));

	/* the mounts: a line each of the form the kernel writes, with the root among them, and the same mounts in the other file */
	{
		FILE *f = fopen("/proc/self/mountinfo", "r");
		char line[4096];
		int lines = 0, whole = 0, root = 0;
		while (f && fgets(line, sizeof line, f)) {
			int id, parent, major, minor;
			char rootdir[512], point[512];
			char *sep = strstr(line, " - ");
			lines++;
			if (sep && sscanf(line, "%d %d %d:%d %511s %511s", &id, &parent, &major, &minor, rootdir, point) == 6 && words(sep + 3) == 3) whole++;
			if (sep && !strcmp(point, "/")) root = 1;
		}
		if (f) fclose(f);
		yes("mountinfo-lines", lines > 0 && whole == lines);
		yes("mountinfo-root", root);
		f = fopen("/proc/self/mounts", "r");
		int mounts = 0, six = 0;
		while (f && fgets(line, sizeof line, f)) {
			mounts++;
			size_t n = strlen(line);
			if (words(line) == 6 && n > 5 && !strcmp(line + n - 5, " 0 0\n")) six++;
		}
		if (f) fclose(f);
		yes("mounts-lines", mounts > 0 && six == mounts);
		yes("mounts-link", readlink("/proc/mounts", text, sizeof text) == 11 && !strncmp(text, "self/mounts", 11));
	}

	/* a child, and a thread: named by the number that the calls give them */
	int hold[2], chdone[2];
	if (pipe(hold) != 0 || pipe(chdone) != 0) return 1;
	pid_t child = fork();
	if (child == 0) {
		char c;
		close(hold[1]);
		close(chdone[0]);
		if (chdir("/proc") != 0) _exit(1);
		write(chdone[1], "x", 1);
		read(hold[0], &c, 1);
		_exit(0);
	}
	close(chdone[1]);
	char said;
	yes("child-chdir", read(chdone[0], &said, 1) == 1); /* it has changed its directory: its being asleep says no more than that it is at a call, which is where a task that is traced stops */
	close(chdone[0]);
	snprintf(path, sizeof path, "/proc/%d/status", child);
	int read_status = 0;
	for (int i = 0; i < 400; i++) { /* it is asleep once it is in its read, which takes as long as the machine takes to get it there; the file that says so is the one that is looked at, since a task that another is tracing is asleep as it stops at each call, and awake as it goes on to the next */
		read_status = slurp(path, text, sizeof text) > 0;
		if (read_status && value(text, "State", v, sizeof v) && v[0] == 'S') break;
		usleep(5000);
	}
	yes("child-status", read_status && number(text, "Pid") == child && number(text, "PPid") == getpid());
	yes("child-sleeps", value(text, "State", v, sizeof v) && v[0] == 'S');
	snprintf(want, sizeof want, "%d", child);
	yes("child-listed", listed("/proc", want));
	snprintf(path, sizeof path, "/proc/%d/cwd", child);
	yes("child-cwd", (n = readlink(path, link, sizeof link - 1)) > 0 && (link[n] = 0, !strcmp(link, "/proc")));
	snprintf(path, sizeof path, "/proc/%d/root", child);
	yes("child-root", (n = readlink(path, link, sizeof link - 1)) > 0 && (link[n] = 0, !strcmp(link, "/")));
	snprintf(path, sizeof path, "/proc/%d/exe", child);
	char self_exe[512];
	yes("child-exe", (n = readlink(path, link, sizeof link - 1)) > 0 && (link[n] = 0, readlink("/proc/self/exe", self_exe, sizeof self_exe - 1) == n) && !memcmp(link, self_exe, n));
	pthread_t th;
	if (pthread_create(&th, NULL, thread, NULL) != 0) return 1;
	while (!ready) usleep(1000);
	snprintf(want, sizeof want, "%ld", tid);
	yes("thread-listed-in-task", listed("/proc/self/task", want));
	yes("thread-not-listed", !listed("/proc", want));
	snprintf(path, sizeof path, "/proc/self/task/%ld/status", tid);
	yes("thread-status", slurp(path, text, sizeof text) > 0 && number(text, "Pid") == tid && number(text, "Tgid") == getpid());
	snprintf(path, sizeof path, "/proc/%ld/status", tid);
	yes("thread-by-number", slurp(path, text, sizeof text) > 0 && number(text, "Pid") == tid && number(text, "Tgid") == getpid());
	snprintf(path, sizeof path, "/proc/%d/task/%ld/status", child, tid);
	opn("thread-of-another", path, O_RDONLY, 0);
	snprintf(path, sizeof path, "/proc/%d/status", getpid());
	yes("threads-count", slurp(path, text, sizeof text) > 0 && number(text, "Threads") == 2);
	release = 1;
	pthread_join(th, NULL);
	close(hold[1]);
	int status;
	yes("child-reaped", waitpid(child, &status, 0) == child);
	snprintf(path, sizeof path, "/proc/%d/status", child);
	opn("child-gone", path, O_RDONLY, 0);

	/* a child that has ended and that its parent has not reaped is a zombie, which /proc lists until the parent waits for it */
	pid_t dead = fork();
	if (dead == 0) _exit(0);
	siginfo_t si;
	yes("zombie-ended", waitid(P_PID, dead, &si, WEXITED | WNOWAIT) == 0 && si.si_pid == dead);
	snprintf(want, sizeof want, "%d", dead);
	yes("zombie-listed", listed("/proc", want));
	snprintf(path, sizeof path, "/proc/%d/status", dead);
	char zstate[64];
	yes("zombie-state", slurp(path, text, sizeof text) > 0 && value(text, "State", zstate, sizeof zstate) && zstate[0] == 'Z');
	yes("zombie-ids", number(text, "Pid") == dead && number(text, "PPid") == getpid());
	yes("zombie-signal-zero", kill(dead, 0) == 0);
	snprintf(path, sizeof path, "/proc/%d/exe", dead);
	yes("zombie-exe", readlink(path, link, sizeof link - 1) == -1 && errno == ENOENT);
	yes("zombie-reaped", waitpid(dead, &status, 0) == dead);
	yes("zombie-not-listed", !listed("/proc", want));
	snprintf(path, sizeof path, "/proc/%d/status", dead);
	opn("zombie-gone", path, O_RDONLY, 0);
	return 0;
}
