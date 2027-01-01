//go:build linux && !posix_trap

package vfs_test

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// execGuest is a dynamically linked program in a root of its own, whose loader is at a path the host does not have.  Run with a first argument of "report" (or by a script, which gives it "-from-script") it prints what it was run as; otherwise it runs the battery.
const execGuest = `
#define _GNU_SOURCE
#ifndef ROOTDIR
#define ROOTDIR "/no-root-of-the-host"
#endif
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int report(int argc, char **argv) {
	char comm[64] = "", exe[512] = "";
	int fd = open("/proc/self/comm", O_RDONLY);
	if (fd >= 0 && read(fd, comm, sizeof comm - 1) > 0) comm[strcspn(comm, "\n")] = 0;
	if (readlink("/proc/self/exe", exe, sizeof exe - 1) < 0) strcpy(exe, "?");
	if (argc > 100) { printf("argc=%d last=%s", argc, argv[argc - 1]); return 0; }
	printf("argv=");
	for (int i = 0; i < argc; i++) printf("%s%s", i ? "|" : "", argv[i]);
	printf(" comm=%s exe=%s", comm, exe);
	return 0;
}

/* collects what a child running path (or the open descriptor fd) prints, or the errno of failing to run it */
static void run(const char *path, int fd, char **argv, char *out, size_t size) {
	int pipes[2];
	if (pipe(pipes)) exit(3);
	pid_t child = fork();
	if (child == 0) {
		dup2(pipes[1], 1);
		close(pipes[0]);
		close(pipes[1]);
		if (path) execv(path, argv); else fexecve(fd, argv, environ);
		printf("errno %s", strerrorname_np(errno));
		fflush(stdout);
		_exit(0);
	}
	close(pipes[1]);
	size_t n = 0;
	ssize_t r;
	while (n < size - 1 && (r = read(pipes[0], out + n, size - 1 - n)) > 0) n += r;
	out[n] = 0;
	close(pipes[0]);
	waitpid(child, 0, 0);
}

static int failures;

static void expect(int line, const char *path, int fd, char **argv, const char *want) {
	char got[4096];
	run(path, fd, argv, got, sizeof got);
	if (strcmp(got, want)) { fprintf(stderr, "line %d: got  %s\nline %d: want %s\n", line, got, line, want); failures++; }
}

#define ARGS(...) ((char *[]){__VA_ARGS__, 0})
#define RUNS(path, want, ...) expect(__LINE__, path, -1, ARGS(__VA_ARGS__), want)

static void *spawner(void *unused) {
	for (int i = 0; i < 20; i++) {
		pid_t child;
		int status, err = posix_spawn(&child, "/bin/script", 0, 0, ARGS("x", "quiet"), environ);
		if (err || waitpid(child, &status, 0) != child || status) { fprintf(stderr, "posix_spawn: %s, status %#x\n", strerror(err), status); __atomic_add_fetch(&failures, 1, __ATOMIC_SEQ_CST); }
	}
	return 0;
}

int main(int argc, char **argv) {
	if (argc > 3 && !strcmp(argv[1], "-from-script") && !strcmp(argv[3], "quiet")) return 0;
	if (argc > 1 && (!strcmp(argv[1], "report") || !strcmp(argv[1], "-from-script"))) return report(argc, argv);

	/* the initial program: its loader came from this root, and it is told nothing of that */
	char self[512] = "", maps[1 << 16] = "";
	if (readlink("/proc/self/exe", self, sizeof self - 1) < 0 || strcmp(self, "/bin/prog")) { fprintf(stderr, "initial exe %s\n", self); failures++; }
	if (strcmp(argv[0], "/bin/prog")) { fprintf(stderr, "initial argv0 %s\n", argv[0]); failures++; }
	FILE *f = fopen("/proc/self/maps", "r");
	if (!f || !fread(maps, 1, sizeof maps - 1, f) || !strstr(maps, " /opt/guest-ld.so")) { fprintf(stderr, "the root's loader is not mapped by its own name\n"); failures++; }
	if (!strstr(maps, " /bin/prog\n")) { fprintf(stderr, "the program is not mapped by its own name\n"); failures++; }
	if (strstr(maps, ROOTDIR)) { fprintf(stderr, "a map says where the root is on the host: %s\n", strstr(maps, ROOTDIR)); failures++; }

	RUNS("/bin/prog", "argv=custom0|report|x y comm=prog exe=/bin/prog", "custom0", "report", "x y");
	RUNS("/bin/alias", "argv=a|report comm=alias exe=/bin/prog", "a", "report");
	RUNS("/proc/self/exe", "argv=again|report comm=exe exe=/bin/prog", "again", "report");
	RUNS("/bin/script", "argv=/bin/prog|-from-script|/bin/script|a|b comm=script exe=/bin/prog", "ignored", "a", "b");
	RUNS("/bin/nested", "argv=/bin/prog|-from-script|/bin/script|/bin/nested|z comm=nested exe=/bin/prog", "n", "z");
	if (chdir("/bin")) return 3;
	RUNS("./script", "argv=/bin/prog|-from-script|./script comm=script exe=/bin/prog", "s");

	RUNS("/bin/loop", "errno ELOOP", "x");
	RUNS("/bin/orphan", "errno ENOENT", "x");      /* its interpreter is only on the host */
	RUNS("/bin/hostloader", "errno ENOENT", "x");  /* and so is this program's loader */
	RUNS("/bin/scriptloader", "errno EIO", "x");   /* a loader shorter than an ELF header is a read that comes up short */
	RUNS("/bin/longscriptloader", "errno ELIBBAD", "x"); /* and one that is longer and is no ELF file is a bad library */
	RUNS("/bin/notexec", "errno EACCES", "x");
	RUNS("/bin/i386", "errno ENOEXEC", "x");

	/* running an open descriptor: what the kernel calls such a task varies between releases */
	char want[256], got[4096];
	int fd = open("/bin/prog", O_RDONLY);
	run(0, fd, ARGS("f0", "report"), got, sizeof got);
	if (strncmp(got, "argv=f0|report comm=", 20) || !strstr(got, " exe=/bin/prog")) { fprintf(stderr, "fexecve: %s\n", got); failures++; }
	fd = open("/bin/script", O_RDONLY);
	snprintf(want, sizeof want, "argv=/bin/prog|-from-script|/dev/fd/%d comm=%d exe=/bin/prog", fd, fd);
	expect(__LINE__, 0, fd, ARGS("f1"), want);

	/* a copy with no path cannot be handed to the root's loader, and the host's must not be used instead */
	int held = memfd_create("copy", MFD_CLOEXEC), from = open("/bin/prog", O_RDONLY);
	char block[4096];
	for (ssize_t n; (n = read(from, block, sizeof block)) > 0;)
		if (write(held, block, n) != n) return 3;
	expect(__LINE__, 0, held, ARGS("m", "report"), "errno ENOENT");

	static char *many[6000];
	for (int i = 0; i < 5000; i++) many[i] = "arg";
	many[4999] = "end";
	expect(__LINE__, "/bin/script", -1, many, "argc=5002 last=end");

	/* threads spawning at once share an address space, and so its scratch memory */
	pthread_t threads[16];
	for (int i = 0; i < 16; i++) pthread_create(&threads[i], 0, spawner, 0);
	for (int i = 0; i < 16; i++) pthread_join(threads[i], 0);
	return failures != 0;
}
`

func TestInterpretersInPrivateRoot(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"bin", "opt", "proc"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	build := t.TempDir()
	prog := filepath.Join(root, "bin/prog")
	compileC(t, build, prog, execGuest, "-Wl,--dynamic-linker=/opt/guest-ld.so", `-DROOTDIR="`+root+`"`)

	// the host's loader and C library, as the root's own
	native := filepath.Join(build, "native")
	compileC(t, build, native, execGuest)
	loader := loaderOf(t, native)
	if loader == "" {
		t.Skip("the C compiler links statically")
	}
	libc, err := exec.Command("cc", "-print-file-name=libc.so.6").Output()
	if err != nil {
		t.Fatal(err)
	}
	libcPath := filepath.Clean(strings.TrimSpace(string(libc)))
	if err := os.MkdirAll(filepath.Join(root, filepath.Dir(libcPath)), 0o755); err != nil {
		t.Fatal(err)
	}
	for src, dst := range map[string]string{loader: "opt/guest-ld.so", libcPath: libcPath} {
		if err := copyFile(filepath.Join(root, dst), src, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	compileC(t, build, filepath.Join(root, "bin/hostloader"), execGuest, "-Wl,--dynamic-linker="+native) // exists on the host only
	compileC(t, build, filepath.Join(root, "bin/scriptloader"), execGuest, "-Wl,--dynamic-linker=/bin/script")
	if err := os.WriteFile(filepath.Join(root, "bin/longscript"), []byte("#!/bin/prog\n"+strings.Repeat("#", 200)+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	compileC(t, build, filepath.Join(root, "bin/longscriptloader"), execGuest, "-Wl,--dynamic-linker=/bin/longscript")

	// the header of a 32-bit program
	i386 := make([]byte, 128)
	copy(i386, "\x7fELF\x01\x01\x01")
	binary.LittleEndian.PutUint16(i386[16:], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(i386[18:], uint16(elf.EM_386))
	binary.LittleEndian.PutUint16(i386[42:], 32)

	for name, file := range map[string]struct {
		content string
		mode    os.FileMode
	}{
		"script":  {"#!/bin/prog -from-script\n", 0o755},
		"nested":  {"#! /bin/script \n", 0o755},
		"loop":    {"#!/bin/loop\n", 0o755},
		"orphan":  {"#!/bin/sh\n", 0o755},
		"notexec": {"#!/bin/prog\n", 0o644},
		"i386":    {string(i386), 0o755},
	} {
		if err := os.WriteFile(filepath.Join(root, "bin", name), []byte(file.content), file.mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("prog", filepath.Join(root, "bin/alias")); err != nil {
		t.Fatal(err)
	}

	runGuestProgram(t, privateRoot(root), "/bin/prog")
}

// memfdGuest runs a copy of itself held only in memory, which in an unconfined guest the host's own loader serves, and a script held the same way.
const memfdGuest = `
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int runs(int fd, char *arg, int want) {
	pid_t child = fork();
	if (child == 0) {
		fexecve(fd, (char *[]){"held", arg, 0}, environ);
		perror("fexecve");
		_exit(1);
	}
	int status;
	return waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == want;
}

int main(int argc, char **argv) {
	if (argc > 1) return !strcmp(argv[1], "again") ? 7 : 1;
	int held = memfd_create("copy", MFD_CLOEXEC), from = open("/proc/self/exe", O_RDONLY);
	char block[4096];
	for (ssize_t n; (n = read(from, block, sizeof block)) > 0;)
		if (write(held, block, n) != n) return 3;
	if (!runs(held, "again", 7)) return 4;
	int script = memfd_create("script", 0);
	if (write(script, "#!/bin/sh\nexit 8\n", 17) != 17) return 5;
	return !runs(script, "unused", 8);
}
`

func TestExecHeldPrograms(t *testing.T) {
	runCGuest(t, simulation.Config{ReadOnly: true}, memfdGuest)
}

// privateRoot is a configuration whose guest sees only root, and the host's /proc.
func privateRoot(root string) simulation.Config {
	return simulation.Config{Mounts: []simulation.MountSpec{simulation.BindMount(root, "/").RO(), simulation.BindMount("/proc", "/proc").RO()}}
}

// loaderOf returns the ELF loader the program at path names ("" if it is static).
func loaderOf(t *testing.T, path string) string {
	t.Helper()
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // read only
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			b := make([]byte, p.Filesz)
			if _, err := p.ReadAt(b, 0); err != nil {
				t.Fatal(err)
			}
			return strings.TrimRight(string(b), "\x00")
		}
	}
	return ""
}
