//go:build linux && !posix_trap

package vfs_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
)

// scratchGuest is a C guest because it needs paths in read-only memory, and its own address space left alone by a runtime.
const scratchGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static int fail(const char *what) { fprintf(stderr, "%s: %s\n", what, strerror(errno)); return 1; }

static int reads(const char *path, const char *want) {
	char buf[256] = "";
	int fd = open(path, O_RDONLY);
	if (fd < 0) return 0;
	ssize_t n = read(fd, buf, sizeof buf - 1);
	close(fd);
	return n >= 0 && strstr(buf, want) != 0;
}

static void *hammer(void *failures) {
	for (int i = 0; i < 100; i++)
		if (!reads("/only-in-overlay", "overlay")) __atomic_add_fetch((int *)failures, 1, __ATOMIC_SEQ_CST);
	return 0;
}

int main(void) {
	/* a string literal is in read-only memory, and the host path is longer than it */
	if (!reads("/only-in-overlay", "overlay")) return fail("literal path");

	/* nothing next to the guest's path may be touched */
	struct { char path[17]; char next[8]; } adjacent = { "/only-in-overlay", "intact!" };
	if (!reads(adjacent.path, "overlay") || strcmp(adjacent.path, "/only-in-overlay") || strcmp(adjacent.next, "intact!")) return fail("adjacent memory");

	/* find the scratch mapping, and try every way of putting something else there */
	unsigned long start = 0, end = 0;
	char line[512];
	FILE *maps = fopen("/proc/self/maps", "r");
	if (!maps) return fail("open /proc/self/maps");
	while (fgets(line, sizeof line, maps))
		if (strstr(line, "memfd:scratch")) { sscanf(line, "%lx-%lx", &start, &end); break; }
	fclose(maps);
	if (!start) return fail("no scratch mapping");
	char *scratch = (char *)start;
	if (!mprotect(scratch, 4096, PROT_READ | PROT_WRITE)) return fail("mprotect allowed");
	if (mmap(scratch, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != MAP_FAILED) return fail("mmap over it allowed");
	if (!munmap(scratch - 4096, 8192) || errno != EINVAL) return fail("munmap allowed");
	if (mremap(scratch, end - start, 2 * (end - start), MREMAP_MAYMOVE) != MAP_FAILED) return fail("mremap allowed");
	int mem = open("/proc/self/mem", O_RDONLY); /* write opens are refused while the VFS is read-only */
	if (mem >= 0) close(mem);
	if (!reads("/only-in-overlay", "overlay")) return fail("path after the attempts");

	/* /proc/self is the guest, directly and through /dev */
	if (!reads("/proc/self/comm", "guest")) return fail("/proc/self/comm");
	int fds[2];
	if (pipe(fds) || write(fds[1], "through the pipe", 16) != 16 || close(fds[1]) || dup2(fds[0], 0)) return fail("pipe");
	if (!reads("/dev/stdin", "through the pipe")) return fail("/dev/stdin");

	/* threads have their own slots */
	int failures = 0;
	pthread_t threads[8];
	for (int i = 0; i < 8; i++) pthread_create(&threads[i], 0, hammer, &failures);
	for (int i = 0; i < 8; i++) pthread_join(threads[i], 0);
	if (failures) return fail("concurrent opens");

	/* forked children use the mapping they inherit, and new images get their own, even under a file size limit of zero */
	int out[2];
	if (pipe(out)) return fail("pipe"); /* a pipe, so the limit does not apply to what cat writes */
	pid_t child = fork();
	if (child == 0) {
		if (!reads("/only-in-overlay", "overlay")) _exit(fail("read in a forked child"));
		struct rlimit none = { 0, 0 };
		setrlimit(RLIMIT_FSIZE, &none);
		dup2(out[1], 1);
		dup2(out[1], 2);
		execl("/bin/cat", "cat", "/only-in-overlay", (char *)0);
		_exit(2);
	}
	close(out[1]);
	char got[256] = "";
	ssize_t n = 0, r;
	while ((r = read(out[0], got + n, sizeof got - 1 - n)) > 0) n += r;
	int status;
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) || n < 0 || !strstr(got, "overlay")) {
		fprintf(stderr, "child status %#x, read %zd: %s\n", status, n, got);
		return 1;
	}
	return 0;
}
`

func TestScratchPaths(t *testing.T) {
	overlay := t.TempDir()
	if err := os.WriteFile(filepath.Join(overlay, "only-in-overlay"), []byte("overlay\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runCGuest(t, simulation.Config{Mounts: []simulation.MountSpec{simulation.BindMount(overlay, "/").AsOverlay().RO()}}, scratchGuest)
}

// runCGuest compiles source and runs it as a guest under cfg, expecting success.
func runCGuest(t *testing.T, cfg simulation.Config, source string) {
	t.Helper()
	dir := t.TempDir()
	binary := filepath.Join(dir, "guest")
	compileC(t, dir, binary, source)
	runGuestProgram(t, cfg, binary)
}

// compileC compiles source to the program at binary, working in dir.
func compileC(t *testing.T, dir, binary, source string, flags ...string) {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	src := filepath.Join(dir, "guest.c")
	if err := os.WriteFile(src, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, append(flags, "-D_FILE_OFFSET_BITS=64", "-pthread", "-o", binary, src)...).CombinedOutput(); err != nil {
		t.Fatalf("cannot compile the C guest: %v\n%s", err, out)
	}
	supervisable.Require(t, binary)
}

// runGuestProgram runs the guest's program at binary under cfg, expecting success.
func runGuestProgram(t *testing.T, cfg simulation.Config, binary string) {
	t.Helper()
	rt := supervisor.New(cfg)
	defer rt.Close()
	result, err := rt.Run(context.Background(), binary)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (its stderr above names the failure)", result.ExitCode)
	}
}
