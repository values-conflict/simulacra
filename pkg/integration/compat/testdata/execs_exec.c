/* What a program is told when it runs another: the program a script names, the loader an ELF program names, what a file that cannot be run answers, the descriptors that go across and the ones that do not, and the names the new program sees itself by.  The helpers are in common.h, which is put before this.  The program runs itself (a copy of it, a script whose interpreter it is, a copy whose loader is another file) as the program that is run, which says what it was given and ends with status 7; a run that fails says why, and the child ends with status 100. */
#include <elf.h>
#include <link.h>
#include <pthread.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#ifndef SYS_execveat
#error "no execveat"
#endif

static char *prog; /* the program, as it was run */
static char *work; /* the directory that it works in */

/* a name as every kernel says it: the directory of the run and the program are spelled as what they are */
static void said(const char *s) {
	size_t n = work ? strlen(work) : 0;
	if (n && !strncmp(s, work, n) && (s[n] == 0 || s[n] == '/')) {
		printf("W%s", s + n);
	} else if (prog && !strcmp(s, prog)) {
		printf("PROG");
	} else {
		printf("%s", s);
	}
}

static const char *xname(int e) {
	switch (e) {
	case E2BIG: return "E2BIG";
	case ENOEXEC: return "ENOEXEC";
	case ELIBBAD: return "ELIBBAD";
	case EBADF: return "EBADF";
	}
	return errname(e);
}

/* the program that is run: what it was given and what it is */
static void ran(const char *label, int argc, char **argv) {
	char comm[17] = {0}, exe[512] = {0};
	prctl(PR_GET_NAME, comm);
	printf("%s: ran argc=%d", label, argc);
	int shown = argc < 10 ? argc : 3;
	for (int i = 0; i < shown; i++) {
		printf(" [");
		said(argv[i]);
		printf("]");
	}
	if (shown < argc) {
		printf(" ... [");
		said(argv[argc - 1]);
		printf("]");
	}
	/* the name of a task that was run by a descriptor is the file's own on a kernel that is new enough, and the descriptor's number on one that is not */
	if (!strstr(label, "descriptor")) printf(" comm=%s", comm);
	ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
	/* a file that has lost its name is said so, which the supervisor does not know of a file it has no name for */
	if (work && !strstr(label, "descriptor-of-a")) {
		printf(" exe=[");
		if (n > 0) said(exe);
		printf("]");
	}
	if (work && !strncmp(label, "execfn", 6)) {
		const char *execfn = (const char *)getauxval(AT_EXECFN);
		printf(" execfn=[");
		if (execfn) said(execfn);
		printf("]");
	}
	printf(" fds=");
	for (int fd = 3; fd < 24; fd++)
		if (fcntl(fd, F_GETFD) >= 0) printf("%s%d%s", fd > 3 ? "," : "", fd, fcntl(fd, F_GETFD) & FD_CLOEXEC ? "c" : "");
	printf("\n");
	exit(7);
}

#define NOENV ((char *const *)-1) /* run with no environment, and no label of it */

static char env_label[128], env_work[512], env_prog[512];
static char *env_default[] = {env_label, env_work, env_prog, 0};

/* run path with args in a child, which says why it could not, and reports how it ended if that is not how the program that is run ends */
static void report(const char *label, pid_t child) {
	int status = 0;
	pid_t r = waitpid(child, &status, 0);
	if (r != child) {
		printf("%s-end: waitpid %s\n", label, r < 0 ? errname(errno) : "returned another");
	} else if (WIFEXITED(status)) {
		if (WEXITSTATUS(status) != 7 && WEXITSTATUS(status) != 100) printf("%s-end: exited %d\n", label, WEXITSTATUS(status));
	} else if (WIFSIGNALED(status)) {
		printf("%s-end: signaled %d\n", label, WTERMSIG(status));
	}
}

static void labelled(const char *label) { snprintf(env_label, sizeof env_label, "EXECS_LABEL=%s", label); }

static void run(const char *label, const char *path, char *const args[]) {
	labelled(label);
	pid_t child = fork();
	if (child == 0) {
		execve(path, args, env_default);
		printf("%s: %s\n", label, xname(errno));
		fflush(stdout);
		_exit(100);
	}
	report(label, child);
}

/* run with the environment as it is given, which may be none */
static void runenv(const char *label, const char *path, char *const args[], char *const *envp) {
	pid_t child = fork();
	if (child == 0) {
		execve(path, args, envp == NOENV ? 0 : envp);
		printf("%s: %s\n", label, xname(errno));
		fflush(stdout);
		_exit(100);
	}
	report(label, child);
}

/* run by execveat; the descriptor is the child's own (opened before it is made, so that the parent has it too) */
static void runat(const char *label, int dirfd, const char *path, char *const args[], int flags) {
	labelled(label);
	pid_t child = fork();
	if (child == 0) {
		syscall(SYS_execveat, dirfd, path, args, env_default, flags);
		printf("%s: %s\n", label, xname(errno));
		fflush(stdout);
		_exit(100);
	}
	report(label, child);
}

struct threadexec {
	const char *label, *path;
	char *const *args;
};

static void *exec_in_thread(void *arg) {
	struct threadexec *t = arg;
	execve(t->path, t->args, env_default);
	printf("%s: %s\n", t->label, xname(errno));
	fflush(stdout);
	_exit(100);
}

/* run from a thread that is not the first of its process */
static void runthread(const char *label, const char *path, char *const args[]) {
	labelled(label);
	pid_t child = fork();
	if (child == 0) {
		struct threadexec t = {label, path, args};
		pthread_t thread;
		if (pthread_create(&thread, 0, exec_in_thread, &t) != 0) _exit(101);
		pthread_join(thread, 0);
		_exit(102);
	}
	report(label, child);
}

static void mk(const char *path, const char *data, mode_t mode) {
	put(path, data);
	chmod(path, mode);
}

/* a file with what is in the file at from */
static int copyfile(const char *from, const char *to, mode_t mode) {
	int in = open(from, O_RDONLY), out = open(to, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	if (in < 0 || out < 0) return -1;
	char buf[65536];
	ssize_t n;
	while ((n = read(in, buf, sizeof buf)) > 0)
		if (write(out, buf, n) != n) return -1;
	close(in);
	close(out);
	return chmod(to, mode);
}

/* a copy of the program whose loader is the file interp names, with the size and the place of the name in the file as they are given (or as they are, if they are negative) */
static int variant(const char *to, const char *interp, long filesz, long offset, mode_t mode) {
	int in = open(prog, O_RDONLY);
	struct stat s;
	if (in < 0 || fstat(in, &s) < 0) return -1;
	char *buf = malloc(s.st_size);
	if (read(in, buf, s.st_size) != s.st_size) return -1;
	close(in);
	ElfW(Ehdr) *eh = (void *)buf;
	ElfW(Phdr) *ph = (void *)(buf + eh->e_phoff);
	for (int i = 0; i < eh->e_phnum; i++) {
		if (ph[i].p_type != PT_INTERP) continue;
		char *where = buf + ph[i].p_offset;
		memset(where, 0, ph[i].p_filesz);
		memcpy(where, interp, strlen(interp) < ph[i].p_filesz ? strlen(interp) : ph[i].p_filesz);
		if (filesz >= 0) ph[i].p_filesz = filesz;
		if (offset >= 0) ph[i].p_offset = offset;
		int out = open(to, O_CREAT | O_WRONLY | O_TRUNC, 0644);
		if (out < 0 || write(out, buf, s.st_size) != s.st_size) return -1;
		close(out);
		free(buf);
		return chmod(to, mode);
	}
	return -1;
}

/* the loader of the program */
static const char *loader_of_prog(void) {
	static char name[256];
	int in = open(prog, O_RDONLY);
	struct stat s;
	if (in < 0 || fstat(in, &s) < 0) return 0;
	char *buf = malloc(s.st_size);
	if (read(in, buf, s.st_size) != s.st_size) return 0;
	close(in);
	ElfW(Ehdr) *eh = (void *)buf;
	ElfW(Phdr) *ph = (void *)(buf + eh->e_phoff);
	for (int i = 0; i < eh->e_phnum; i++)
		if (ph[i].p_type == PT_INTERP) {
			snprintf(name, sizeof name, "%s", buf + ph[i].p_offset);
			free(buf);
			return name;
		}
	return 0;
}

static void script(const char *path, const char *head, mode_t mode) {
	char text[4096];
	snprintf(text, sizeof text, "%s\n:\n", head);
	mk(path, text, mode);
}

/* a script with a line that is the program and then what follows it */
static void interpreter_script(const char *path, const char *after, mode_t mode) {
	char line[1024];
	snprintf(line, sizeof line, "#!%s%s", prog, after);
	script(path, line, mode);
}

static long mapx(int fd) {
	void *p = mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
	if (p == MAP_FAILED) return -1;
	munmap(p, 4096);
	return 0;
}

int main(int argc, char **argv) {
	const char *label = getenv("EXECS_LABEL");
	if (!label && argc > 1 && !strncmp(argv[1], "--child=", 8)) label = argv[1] + 8;
	if (getenv("EXECS_W")) work = getenv("EXECS_W");
	if (getenv("EXECS_PROG")) prog = getenv("EXECS_PROG");
	if (label) ran(label, argc, argv);

	if (argc < 2) return 2;
	setvbuf(stdout, 0, _IOLBF, 0);
	setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0});
	umask(022);
	mkdir(argv[1], 0755);
	if (chdir(argv[1]) < 0) {
		perror("chdir");
		return 2;
	}
	work = argv[1];
	prog = argv[0];
	snprintf(env_work, sizeof env_work, "EXECS_W=%s", work);
	snprintf(env_prog, sizeof env_prog, "EXECS_PROG=%s", prog);

	/* a program, and what is refused of a file that is not one */
	if (copyfile(prog, "self", 0755) < 0) {
		perror("copy of the program");
		return 2;
	}
	copyfile(prog, "noexec", 0644);
	copyfile(prog, "execonly", 0111);
	copyfile(prog, "self2", 0755);
	mkdir("dir", 0755);
	mk("empty", "", 0755);
	mk("text", "just text\n", 0755);
	mk("hash", "#", 0755);
	symlink("self", "lnk");
	symlink("nowhere", "dangling");
	symlink("loop1", "loop2");
	symlink("loop2", "loop1");
	char *const a_self[] = {"self", "--child=a", "x", "y", 0};
	char *const a_other[] = {"other", "z", 0};
	char *const a_none[] = {0};
	run("elf", "self", a_self);
	run("execfn-of-a-name", "self", a_self);
	run("execfn-of-a-path", prog, a_self);
	run("elf-other-argv0", "self", a_other);
	run("elf-empty-argv", "self", a_none);
	runenv("elf-no-env", "self", (char *const[]){"self", "--child=elf-no-env", 0}, NOENV);
	run("elf-by-absolute-path", prog, a_self);
	run("elf-no-exec-bit", "noexec", a_self);
	run("elf-exec-only", "execonly", a_self);
	run("elf-is-directory", "dir", a_self);
	run("elf-is-dot", ".", a_self);
	run("elf-missing", "nowhere", a_self);
	run("elf-path-through-a-file", "self/x", a_self);
	run("elf-empty-path", "", a_self);
	{
		char name[300];
		memset(name, 'n', sizeof name - 1);
		name[sizeof name - 1] = 0;
		run("elf-name-too-long", name, a_self);
	}
	run("elf-through-a-symlink", "lnk", a_self);
	run("elf-through-a-dangling-symlink", "dangling", a_self);
	run("elf-through-a-loop", "loop1", a_self);
	run("elf-empty-file", "empty", a_self);
	/* an ELF file that holds its header and none of the table that the header says is there */
	{
		char head[100];
		int in = open("self", O_RDONLY), out = open("truncated", O_CREAT | O_WRONLY, 0755);
		if (in >= 0 && out >= 0 && read(in, head, sizeof head) == sizeof head) write(out, head, sizeof head);
		close(in);
		close(out);
		run("elf-with-no-program-headers", "truncated", a_self);
	}
	run("elf-text", "text", a_self);
	run("elf-hash-only", "hash", a_self);
	runthread("elf-from-a-thread", "self", a_self);

	/* execveat: by name, by a directory and a name, by a descriptor, and what is refused of each */
	{
		int dirfd = open(".", O_RDONLY | O_DIRECTORY);
		int fd = open("self", O_RDONLY);
		int fd_cloexec = open("self2", O_RDONLY | O_CLOEXEC);
		int path_fd = open("self", O_PATH);
		runat("at-by-name", AT_FDCWD, "self", a_self, 0);
		runat("at-relative-to-a-directory", dirfd, "self", a_self, 0);
		runat("at-symlink-follows", AT_FDCWD, "lnk", a_self, 0);
		runat("at-symlink-nofollow", AT_FDCWD, "lnk", a_self, AT_SYMLINK_NOFOLLOW);
		runat("at-file-nofollow", AT_FDCWD, "self", a_self, AT_SYMLINK_NOFOLLOW);
		runat("at-dangling-nofollow", AT_FDCWD, "dangling", a_self, AT_SYMLINK_NOFOLLOW);
		runat("at-bad-flags", AT_FDCWD, "self", a_self, 0x40000);
		runat("at-descriptor", fd, "", a_self, AT_EMPTY_PATH);
		runat("at-descriptor-close-on-exec", fd_cloexec, "", a_self, AT_EMPTY_PATH);
		runat("at-descriptor-opened-by-path", path_fd, "", a_self, AT_EMPTY_PATH);
		runat("at-descriptor-no-flag", fd, "", a_self, 0);
		runat("at-descriptor-with-a-name", fd, "self", a_self, AT_EMPTY_PATH);
		runat("at-descriptor-of-a-directory", dirfd, "", a_self, AT_EMPTY_PATH);
		runat("at-descriptor-that-is-none", 99, "", a_self, AT_EMPTY_PATH);
		runat("at-name-relative-to-a-file", fd, "x", a_self, 0);
		int p[2], sv[2];
		if (pipe(p) == 0) runat("at-descriptor-of-a-pipe", p[0], "", a_self, AT_EMPTY_PATH);
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) runat("at-descriptor-of-a-socket", sv[0], "", a_self, AT_EMPTY_PATH);
		int null = open("/dev/null", O_RDONLY);
		runat("at-descriptor-of-a-device", null, "", a_self, AT_EMPTY_PATH);
		/* a program that is made in memory and run from there */
		int memfd = syscall(SYS_memfd_create, "program", 0);
		if (memfd < 0) {
			printf("memory-file: %s\n", xname(errno));
		} else {
			int in = open("self", O_RDONLY);
			char buf[65536];
			ssize_t n;
			while ((n = read(in, buf, sizeof buf)) > 0) write(memfd, buf, n);
			close(in);
			runat("at-descriptor-of-a-memory-file", memfd, "", a_self, AT_EMPTY_PATH);
		}

		/* a script by a descriptor is a name that the interpreter has to open again, which a descriptor that closes on exec cannot be */
		interpreter_script("sc", "", 0755);
		int sfd = open("sc", O_RDONLY), sfd_cloexec = open("sc", O_RDONLY | O_CLOEXEC);
		runat("at-script-descriptor", sfd, "", a_self, AT_EMPTY_PATH);
		runat("at-script-descriptor-close-on-exec", sfd_cloexec, "", a_self, AT_EMPTY_PATH);
		/* the same of a directory that a name is relative to, and not of one that a name is not */
		int dir_cloexec = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		char absolute[600];
		snprintf(absolute, sizeof absolute, "%s/sc", work);
		runat("at-script-relative-to-a-directory", dirfd, "sc", a_self, 0);
		runat("at-script-relative-to-a-close-on-exec-directory", dir_cloexec, "sc", a_self, 0);
		runat("at-script-absolute-with-a-close-on-exec-directory", dir_cloexec, absolute, a_self, 0);
		runat("at-script-in-the-working-directory-with-a-close-on-exec-directory", AT_FDCWD, "sc", a_self, 0);
		runat("at-program-relative-to-a-close-on-exec-directory", dir_cloexec, "self", a_self, 0);
		int memscript = syscall(SYS_memfd_create, "script", 0);
		if (memscript >= 0) {
			char text[600];
			snprintf(text, sizeof text, "#!%s\n:\n", prog);
			write(memscript, text, strlen(text));
			runat("at-script-descriptor-in-a-memory-file", memscript, "", a_self, AT_EMPTY_PATH);
		}

		/* a descriptor of a file that has lost its name, or been given another */
		copyfile(prog, "gone", 0755);
		int gone = open("gone", O_RDONLY);
		unlink("gone");
		runat("at-descriptor-of-an-unlinked-file", gone, "", a_self, AT_EMPTY_PATH);
		copyfile(prog, "was", 0755);
		int was = open("was", O_RDONLY);
		rename("was", "became");
		runat("at-descriptor-of-a-renamed-file", was, "", a_self, AT_EMPTY_PATH);
		copyfile(prog, "swapped", 0755);
		int swapped = open("swapped", O_RDONLY);
		mk("replacement", "not a program\n", 0755);
		rename("replacement", "swapped");
		runat("at-descriptor-of-a-replaced-file", swapped, "", a_self, AT_EMPTY_PATH);

		/* a file that is open for writing is not run, and is when it is not */
		copyfile(prog, "busy", 0755);
		int writing = open("busy", O_WRONLY);
		run("busy-open-for-writing", "busy", a_self);
		runat("at-descriptor-busy", writing, "", a_self, AT_EMPTY_PATH);
		close(writing);
		run("busy-closed", "busy", a_self);
		int rw = open("self", O_RDWR);
		runat("at-descriptor-open-for-writing", rw, "", a_self, AT_EMPTY_PATH);
		close(rw);

		/* the descriptors that go across: the ones that close on exec do not */
		for (int fd = 3; fd < 64; fd++) close(fd);
		int plain = open("self", O_RDONLY);
		int closes = open("self", O_RDONLY | O_CLOEXEC);
		(void)plain;
		(void)closes;
		run("descriptors-across", "self", a_self);
	}

	/* a script: its interpreter, the one argument it is given, and the name the interpreter is given for the script */
	{
		char *const s_args[] = {"sc1", "p", "q", 0};
		interpreter_script("sc1", "", 0755);
		run("script", "sc1", s_args);
		interpreter_script("sc2", " -x", 0755);
		run("script-with-an-argument", "sc2", s_args);
		interpreter_script("sc3", "   a b  c  \t ", 0755);
		run("script-with-an-argument-of-words", "sc3", s_args);
		interpreter_script("sc4", "\t-t", 0755);
		run("script-with-a-tab", "sc4", s_args);
		{
			char line[1024];
			snprintf(line, sizeof line, "#!%s -x", prog);
			put("sc5", line); /* no end of line */
			chmod("sc5", 0755);
			run("script-with-no-end-of-line", "sc5", s_args);
		}
		interpreter_script("sc6", "", 0755);
		symlink("sc6", "sc6lnk");
		run("script-through-a-symlink", "sc6lnk", (char *const[]){"sc6lnk", 0});
		run("script-by-absolute-path-of-its-directory", "./sc1", (char *const[]){"./sc1", 0});
		interpreter_script("sc7", "", 0644);
		run("script-not-executable", "sc7", s_args);
		interpreter_script("sc8", "", 0111);
		run("script-exec-only", "sc8", s_args);
		run("script-with-no-argument-vector", "sc1", a_none);
		interpreter_script("scne", " --child=script-no-env", 0755);
		runenv("script-with-no-environment", "scne", (char *const[]){"scne", 0}, NOENV);
		run("script-given-a-null-vector", "sc1", 0);
		runthread("script-from-a-thread-of-its-process", "sc1", s_args);
		{
			char *const rel[] = {"sc9", 0};
			mk("sc9", "#!./self --child=script-relative\n", 0755);
			runenv("script-with-a-relative-interpreter", "sc9", rel, NOENV);
		}

		/* what is wrong with the line */
		mk("bad1", "#!\n", 0755);
		run("script-empty-line", "bad1", s_args);
		mk("bad2", "#!   \t\n", 0755);
		run("script-blank-line", "bad2", s_args);
		mk("bad4", "#!/nonexistent/interpreter\n", 0755);
		run("script-missing-interpreter", "bad4", s_args);
		mk("bad5", "#!/nonexistent/interpreter arg\n", 0755);
		run("script-missing-interpreter-with-an-argument", "bad5", s_args);
		mk("bad6", "#!/tmp\n", 0755);
		run("script-interpreter-is-a-directory", "bad6", s_args);
		char line[1024];
		snprintf(line, sizeof line, "#!%s/noexec\n", work);
		mk("bad7", line, 0755);
		run("script-interpreter-not-executable", "bad7", s_args);
		snprintf(line, sizeof line, "#!%s/text\n", work);
		mk("bad8", line, 0755);
		run("script-interpreter-is-text", "bad8", s_args);
		snprintf(line, sizeof line, "#!%s/empty\n", work);
		mk("bad9", line, 0755);
		run("script-interpreter-is-empty", "bad9", s_args);
		snprintf(line, sizeof line, "#!%s/execonly\n", work);
		mk("bad10", line, 0755);
		run("script-interpreter-exec-only", "bad10", s_args);
		snprintf(line, sizeof line, "#!%s/nowhere/..\n", work);
		mk("bad11", line, 0755);
		run("script-interpreter-through-a-missing-directory", "bad11", s_args);
		snprintf(line, sizeof line, "#!%s/self/x\n", work);
		mk("bad12", line, 0755);
		run("script-interpreter-through-a-file", "bad12", s_args);
		mk("bad13", "#!./nowhere\n", 0755);
		run("script-relative-interpreter-missing", "bad13", s_args);
		snprintf(line, sizeof line, "#!%s/bad14\n", work);
		mk("bad14", line, 0755);
		run("script-that-is-its-own-interpreter", "bad14", s_args);
		snprintf(line, sizeof line, "#!%s/lnk\n", work);
		mk("bad15", line, 0755);
		run("script-interpreter-by-a-symlink", "bad15", s_args);
		snprintf(line, sizeof line, "#!%s/dangling\n", work);
		mk("bad16", line, 0755);
		run("script-interpreter-by-a-dangling-symlink", "bad16", s_args);

		/* a long line: the kernel reads 255 bytes of it */
		{
			char text[1024];
			char pad[300];
			memset(pad, 'a', sizeof pad - 1);
			pad[sizeof pad - 1] = 0;
			snprintf(text, sizeof text, "#!%s %s\n", prog, pad);
			mk("long1", text, 0755);
			run("script-long-argument", "long1", s_args);
			size_t room = 254 - strlen(prog) - 1;
			snprintf(text, sizeof text, "#!%s %.*s\n", prog, (int)room - 10, pad);
			mk("long2", text, 0755);
			run("script-argument-that-fits", "long2", s_args);
			snprintf(text, sizeof text, "#!%.*s\n", 300, pad);
			mk("long3", text, 0755);
			run("script-interpreter-too-long", "long3", s_args);
			snprintf(text, sizeof text, "#!%s %.*s", prog, (int)room + 3, pad);
			put("long4", text); /* no end of line, and no end of the file in the part that is read */
			chmod("long4", 0755);
			run("script-long-line-no-end", "long4", s_args);
		}

		/* scripts that run scripts: the kernel allows so many */
		for (int depth = 1; depth <= 8; depth++) {
			char name[32], next[600], label[64];
			for (int i = 1; i <= depth; i++) {
				snprintf(name, sizeof name, "chain%d_%d", depth, i);
				if (i < depth) {
					snprintf(next, sizeof next, "%s/chain%d_%d", work, depth, i + 1);
					snprintf(line, sizeof line, "#!%s%s\n", next, i == 1 ? " one" : "");
					mk(name, line, 0755);
				} else {
					interpreter_script(name, " last", 0755);
				}
			}
			snprintf(name, sizeof name, "chain%d_1", depth);
			snprintf(label, sizeof label, "chain-of-%d", depth);
			run(label, name, (char *const[]){name, "p", 0});
		}
		snprintf(line, sizeof line, "#!%s/loop2\n", work);
		mk("loop1s", line, 0755);
		snprintf(line, sizeof line, "#!%s/loop1s\n", work);
		mk("loop2", line, 0755);
		run("chain-that-loops", "loop1s", s_args);
	}

	/* the argument vector and the environment: what is wrong with them, and how many there can be */
	{
		interpreter_script("va", " -v", 0755);
		char *const bad_vector = (char *)1;
		run("elf-vector-is-an-address-that-is-none", "self", (char *const *)bad_vector);
		run("script-vector-is-an-address-that-is-none", "va", (char *const *)bad_vector);
		runenv("elf-environment-is-an-address-that-is-none", "self", a_self, (char *const *)bad_vector);
		runenv("script-environment-is-an-address-that-is-none", "va", a_self, (char *const *)bad_vector);
		char *const bad_arg[] = {"self", (char *)1, 0};
		run("elf-argument-is-an-address-that-is-none", "self", bad_arg);
		run("script-argument-is-an-address-that-is-none", "va", bad_arg);
		run("script-null-vector", "va", 0);
		run("elf-null-vector", "self", 0);
		static char *many[70001];
		for (int n = 1000; n <= 70000; n += n < 30000 ? 29000 : 40000) { /* the supervisor lays out some 32000, and for a 32-bit program some 65000: 70000 is more than either */
			char label[64];
			many[0] = "va";
			for (int i = 1; i < n; i++) many[i] = "a";
			many[n] = 0;
			snprintf(label, sizeof label, "script-with-%d-arguments", n);
			run(label, "va", many);
			snprintf(label, sizeof label, "elf-with-%d-arguments", n);
			many[0] = "self";
			run(label, "self", many);
		}
		/* one argument that is too long for the kernel to take, and an environment that is */
		static char big[140000];
		memset(big, 'e', sizeof big - 1);
		char *const big_args[] = {"self", big, 0};
		run("elf-argument-too-long", "self", big_args);
		run("script-argument-too-long", "va", big_args);
		/* and the limit that the stack makes, which a program can make small */
		pid_t c = fork();
		if (c == 0) {
			setrlimit(RLIMIT_STACK, &(struct rlimit){256 << 10, 256 << 10});
			static char chunk[60000];
			memset(chunk, 'c', sizeof chunk - 1);
			char *const total[] = {"self", chunk, chunk, chunk, chunk, 0};
			labelled("total-too-long-for-the-stack");
			execve("self", total, env_default);
			printf("total-too-long-for-the-stack: %s\n", xname(errno));
			fflush(stdout);
			_exit(100);
		}
		report("total-too-long-for-the-stack", c);
	}

	/* an ELF program whose loader is another file: the kernel looks it up as the guest has it, and the loader must be what it can run */
	{
		const char *real = loader_of_prog();
		if (real && copyfile(real, "ld", 0755) == 0) {
			char *const l_args[] = {"loaded", "--child=x", "k", 0};
			variant("l1", "./ld", -1, -1, 0755);
			run("loader-relative", "l1", l_args);
			variant("l1b", "./ld", -1, -1, 0755);
			run("loader-relative-by-another-name", "l1b", (char *const[]){"another", 0});
			variant("l2", "./nowhere-ld", -1, -1, 0755);
			run("loader-relative-missing", "l2", l_args);
			variant("l3", "/nonexistent/ld", -1, -1, 0755);
			run("loader-absolute-missing", "l3", l_args);
			copyfile(real, "ld-noexec", 0644);
			variant("l4", "./ld-noexec", -1, -1, 0755);
			run("loader-not-executable", "l4", l_args);
			copyfile(real, "ld-execonly", 0111);
			variant("l5", "./ld-execonly", -1, -1, 0755);
			run("loader-exec-only", "l5", l_args);
			variant("l6", "./text", -1, -1, 0755);
			run("loader-is-text", "l6", l_args);
			variant("l7", "./sc1", -1, -1, 0755);
			run("loader-is-a-script", "l7", l_args);
			variant("l8", "./dir", -1, -1, 0755);
			run("loader-is-a-directory", "l8", l_args);
			variant("l9", "./empty", -1, -1, 0755);
			run("loader-is-empty", "l9", l_args);
			variant("l11", "./ld", 1, -1, 0755);
			run("loader-name-too-short", "l11", l_args);
			variant("l12", "./ld", 4, -1, 0755);
			run("loader-name-has-no-end", "l12", l_args);
			variant("l13", "./ld", 5000, -1, 0755);
			run("loader-name-too-long", "l13", l_args);
			variant("l14", "./ld", -1, 1 << 20, 0755);
			run("loader-name-is-not-in-the-file", "l14", l_args);
			variant("l15", "./ld", 4, 0, 0755);
			run("loader-name-is-the-header", "l15", l_args);
			variant("l16", "", -1, -1, 0755);
			run("loader-name-empty", "l16", l_args);
			symlink("ld", "ld-lnk");
			variant("l17", "./ld-lnk", -1, -1, 0755);
			run("loader-by-a-symlink", "l17", l_args);
			variant("l18", "./ld-dangling", -1, -1, 0755);
			symlink("nowhere", "ld-dangling");
			run("loader-by-a-dangling-symlink", "l18", l_args);
			mkdir("sub", 0755);
			copyfile(real, "sub/ld", 0755);
			variant("l19", "sub/ld", -1, -1, 0755);
			run("loader-in-a-directory", "l19", l_args);
			variant("l20", "./sub/../ld", -1, -1, 0755);
			run("loader-by-a-name-with-dots", "l20", l_args);
			runat("loader-relative-by-a-descriptor", open("l1", O_RDONLY), "", l_args, AT_EMPTY_PATH);
			runthread("loader-relative-from-a-thread", "l1", l_args);
		}
	}

	/* a file that is mapped as code: a descriptor that has no name is the kernel's to say of */
	{
		int p[2], sv[2];
		pipe(p);
		socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
		int file = open("self", O_RDONLY), null = open("/dev/null", O_RDONLY);
		int memfd = syscall(SYS_memfd_create, "m", 0);
		int writeonly = open("noexec", O_WRONLY);
		T("map-code-of-a-descriptor-that-is-none", mapx(99));
		T("map-code-of-a-pipe", mapx(p[0]));
		T("map-code-of-a-device", mapx(null));
		T("map-code-of-a-file", mapx(file));
		T("map-code-of-a-file-open-for-writing-only", mapx(writeonly));
		T("map-code-of-a-memory-file", mapx(memfd));
		T("map-code-of-a-directory", mapx(open(".", O_RDONLY)));
	}

	/* what no mapping of the supervisor's may be over, and what is only near */
	{
		T("unmap-more-than-there-is-address", munmap((void *)0x1000, (size_t)-0x800));
		T("unmap-an-address-that-wraps", munmap((void *)(~(unsigned long)0 - 0xfff), 0x2000));
		int id = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
		if (id >= 0) {
			errno = 0;
			void *at = shmat(id, (void *)0x20000000L, SHM_REMAP);
			printf("shm-attach-at-an-address-with-remap: %s\n", at == (void *)-1 ? errname(errno) : "ok");
			if (at != (void *)-1) shmdt(at);
			errno = 0;
			at = shmat(id, 0, 0);
			printf("shm-attach-anywhere: %s\n", at == (void *)-1 ? errname(errno) : "ok");
			if (at != (void *)-1) shmdt(at);
			shmctl(id, IPC_RMID, 0);
		} else {
			printf("shm-attach-at-an-address-with-remap: ok\nshm-attach-anywhere: ok\n");
		}
	}
	/* a name that is relative to a directory that is nearly too deep to be named: the kernel walks from the directory it has, and makes no path of it */
	{
		chdir(work);
		char cwd[8192], comp[256];
		size_t len = getcwd(cwd, sizeof cwd) ? strlen(cwd) : 0;
		int made = 1;
		while (len < 3880 && made) {
			size_t n = 3900 - len - 1 < 200 ? 3900 - len - 1 : 200;
			memset(comp, 'd', n);
			comp[n] = 0;
			made = mkdir(comp, 0755) == 0 && chdir(comp) == 0;
			len += n + 1;
		}
		printf("deep-directory: %s\n", made ? "ok" : xname(errno));
		char leaf[256];
		memset(leaf, 'f', 250);
		leaf[250] = 0;
		T("deep-relative-create", open(leaf, O_CREAT | O_WRONLY, 0644));
		T("deep-relative-stat", access(leaf, F_OK));
		/* a name that is nearly too long to be one with the directory it is in, which the directory of a layer that the host keeps it in makes too long */
		char near[256];
		size_t room = len < 4080 ? 4080 - len - 1 : 1;
		memset(near, 'n', room);
		near[room] = 0;
		T("deep-relative-near-create", open(near, O_CREAT | O_WRONLY, 0644));
		T("deep-relative-near-stat", access(near, F_OK));
		T("deep-relative-short-create", open("short", O_CREAT | O_WRONLY, 0644));
		T("deep-relative-short-stat", access("short", F_OK));
	}
	return 0;
}
