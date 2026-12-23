//go:build linux && !posix_trap

package process_test

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// backendConfig is a simulation with two tmpfs of the supervisor's (/mnt, and /owned with a mode and an owner) over the host's tree, made in the backend that the test names, or a skip where the host has no such backend: a directory needs a tmpfs of the host's that it can make a directory in, and a real mount needs the capability and a host that allows it.  A directory on a tmpfs of the host's is taken though programs do not run from it (as /dev/shm is mounted in most containers), since what the tests of it ask is not that.
func backendConfig(t testing.TB, backend simulation.TmpfsBackend) simulation.Config {
	t.Helper()
	cfg := simulation.Config{
		ReadOnly:     true, // the host's tree is read-only: a run that means to change it says so
		TmpfsBackend: backend,
		Mounts:       []simulation.MountSpec{simulation.TmpfsMount("/mnt"), simulation.TmpfsMount("/owned").WithMode(0o750).WithOwner(7, 8)},
	}
	switch backend {
	case simulation.TmpfsBackendDirectory:
		dir := hostTmpfsDir(t)
		cfg.TmpfsDirs = []string{dir}
	case simulation.TmpfsBackendMount:
		if !simulation.DetectRuntimeCaps().HasSysAdmin {
			t.Skip("the supervisor does not have CAP_SYS_ADMIN, which a real mount of a tmpfs needs")
		}
		v, err := simulation.BuildVFS(cfg)
		if err != nil {
			if strings.Contains(err.Error(), "was asked for and is not available") {
				t.Skipf("the host does not allow it: %v", err)
			}
			t.Fatal(err)
		}
		v.Close() //nolint:errcheck // only the probe was wanted
	}
	return cfg
}

// hostTmpfsDir is a directory of the host's that is a tmpfs and that a directory can be made in, or a skip.
func hostTmpfsDir(t testing.TB) string {
	t.Helper()
	for _, d := range []string{"/dev/shm", "/tmp", os.TempDir()} {
		var st unix.Statfs_t
		if unix.Statfs(d, &st) != nil || int64(st.Type) != unix.TMPFS_MAGIC {
			continue
		}
		if unix.Access(d, unix.W_OK) == nil {
			return d
		}
	}
	t.Skip("the host has no tmpfs that a directory can be made in")
	return ""
}

// leftIn lists what the supervisor made in dir (its directories are simulacra-ID).
func leftIn(t *testing.T, dir string) []string {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(dir, "simulacra-*"))
	if err != nil {
		t.Fatal(err)
	}
	return left
}

// What a guest sees of a tmpfs does not tell it the backend: the root has the mode and the owner that a tmpfs's has (or the ones the mount says), the filesystem is a tmpfs of its own, and the changes that a guest makes of a file are the file's.
const tmpfsAlikeGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#define TMPFS_MAGIC 0x01021994
#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

int main(void) {
	struct stat st, up;
	struct statfs sf;
	char buf[16];

	CHECK(10, stat("/mnt", &st) == 0 && st.st_mode == (S_IFDIR | 01777) && st.st_uid == 0 && st.st_gid == 0);
	CHECK(11, stat("/owned", &st) == 0 && st.st_mode == (S_IFDIR | 0750) && st.st_uid == 7 && st.st_gid == 8);
	CHECK(12, stat("/mnt", &st) == 0 && stat("/", &up) == 0 && st.st_dev != up.st_dev); /* a mount of its own */
	CHECK(13, statfs("/mnt", &sf) == 0 && sf.f_type == TMPFS_MAGIC);

	int fd = open("/mnt/f", O_CREAT | O_EXCL | O_RDWR, 0640);
	CHECK(20, fd >= 0 && write(fd, "hello", 5) == 5);
	CHECK(21, pread(fd, buf, 5, 0) == 5 && memcmp(buf, "hello", 5) == 0);
	CHECK(22, fstat(fd, &st) == 0 && st.st_size == 5 && st.st_mode == (S_IFREG | 0640) && st.st_uid == 0 && st.st_gid == 0 && st.st_nlink == 1);
	CHECK(23, fchown(fd, 5, 6) == 0 && fstat(fd, &st) == 0 && st.st_uid == 5 && st.st_gid == 6);
	CHECK(24, fchmod(fd, 0600) == 0 && fstat(fd, &st) == 0 && (st.st_mode & 07777) == 0600);
	CHECK(25, close(fd) == 0 && stat("/mnt/f", &st) == 0 && st.st_uid == 5 && st.st_gid == 6 && (st.st_mode & 07777) == 0600);

	CHECK(30, mkdir("/mnt/d", 0755) == 0 && symlink("f", "/mnt/l") == 0 && link("/mnt/f", "/mnt/h") == 0);
	CHECK(31, stat("/mnt/f", &st) == 0 && st.st_nlink == 2);
	CHECK(32, readlink("/mnt/l", buf, sizeof buf) == 1 && buf[0] == 'f');
	CHECK(33, rename("/mnt/h", "/mnt/d/h") == 0 && stat("/mnt/d/h", &st) == 0 && st.st_size == 5);
	CHECK(34, rmdir("/mnt/d") < 0 && errno == ENOTEMPTY);
	CHECK(35, mkfifo("/mnt/p", 0600) == 0 && stat("/mnt/p", &st) == 0 && S_ISFIFO(st.st_mode));
	CHECK(36, unlink("/mnt/d/h") == 0 && rmdir("/mnt/d") == 0 && unlink("/mnt/l") == 0 && unlink("/mnt/p") == 0);
	CHECK(37, stat("/mnt/f", &st) == 0 && st.st_nlink == 1);
	CHECK(38, truncate("/mnt/f", 2) == 0 && stat("/mnt/f", &st) == 0 && st.st_size == 2);
	CHECK(39, unlink("/mnt/f") == 0 && stat("/mnt/f", &st) < 0 && errno == ENOENT);
	return 0;
}
`

func TestTmpfsBackendsAreAlikeToAGuest(t *testing.T) {
	for _, backend := range []simulation.TmpfsBackend{simulation.TmpfsBackendBuiltin, simulation.TmpfsBackendDirectory, simulation.TmpfsBackendMount} {
		t.Run(backend.String(), func(t *testing.T) {
			runCGuestIn(t, backendConfig(t, backend), tmpfsAlikeGuest)
		})
	}
}

// On the backends that are the host's, a watch of a file of a tmpfs is the kernel's, and says what happens to it: the tree could not (DESIGN.md, "the tmpfs backends").
const tmpfsInotifyGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

/* the names of the events that are waiting, in one string, each with its mask */
static void events(int fd, char *out, size_t size) {
	char buf[4096];
	ssize_t n = read(fd, buf, sizeof buf);
	out[0] = 0;
	for (ssize_t off = 0; n > 0 && off < n;) {
		struct inotify_event *e = (struct inotify_event *)(buf + off);
		size_t used = strlen(out);
		snprintf(out + used, size - used, "[%x %s]", e->mask, e->len ? e->name : "");
		off += sizeof *e + e->len;
	}
}

int main(void) {
	char got[1024];
	int fd = inotify_init1(IN_NONBLOCK);
	CHECK(10, fd >= 0);
	int dir = inotify_add_watch(fd, "/mnt", IN_CREATE | IN_DELETE);
	CHECK(11, dir >= 0);
	CHECK(12, creat("/mnt/f", 0600) >= 0);
	events(fd, got, sizeof got);
	CHECK(13, strstr(got, " f]") != NULL && strstr(got, "simulacra") == NULL); /* what the guest made, and nothing of the supervisor's */
	int file = inotify_add_watch(fd, "/mnt/f", IN_MODIFY);
	CHECK(14, file >= 0);
	int w = open("/mnt/f", O_WRONLY);
	CHECK(15, w >= 0 && write(w, "x", 1) == 1);
	events(fd, got, sizeof got);
	CHECK(16, strstr(got, "[2 ]") != NULL); /* IN_MODIFY of the file itself */
	CHECK(17, unlink("/mnt/f") == 0);
	events(fd, got, sizeof got);
	CHECK(18, strstr(got, " f]") != NULL && strstr(got, "simulacra") == NULL);

	/* what only the Residual can hold (an owner that the host's user cannot give) is kept in memory and is never written, so that a watch of the directory is told of nothing of the supervisor's, however long it waits (a Residual that was flushed would show after its delay of 100 milliseconds) */
	CHECK(20, creat("/mnt/g", 0600) >= 0 && chown("/mnt/g", 5, 6) == 0);
	usleep(600 * 1000);
	events(fd, got, sizeof got);
	CHECK(21, strstr(got, " g]") != NULL && strstr(got, "simulacra") == NULL && strstr(got, "residual") == NULL);
	return 0;
}
`

func TestTmpfsInotifyWorksOnTheHostsBackends(t *testing.T) {
	for _, backend := range []simulation.TmpfsBackend{simulation.TmpfsBackendDirectory, simulation.TmpfsBackendMount} {
		t.Run(backend.String(), func(t *testing.T) {
			runCGuestIn(t, backendConfig(t, backend), tmpfsInotifyGuest)
		})
	}
}

// What the supervisor made on the host for a tmpfs is gone when the run is over, and nothing the guest made in it outlives it.  The run makes its directories in one of its own, since the host's tmpfs is shared with the other runs of the tests, which come and go beside this one.
func TestTmpfsDirectoryLeavesNothingOnTheHost(t *testing.T) {
	dir, err := os.MkdirTemp(hostTmpfsDir(t), "leaves-nothing-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) }) //nolint:errcheck // this test's own directory
	cfg := backendConfig(t, simulation.TmpfsBackendDirectory)
	cfg.TmpfsDirs = []string{dir}
	runCGuestIn(t, cfg, tmpfsAlikeGuest)
	if left := leftIn(t, dir); len(left) != 0 {
		t.Errorf("a run of a directory-backed tmpfs left %v in %s, which was empty", left, dir)
	}
}

// A guest that makes, looks at, opens, renames, lists and removes files in a tmpfs, a hundred to a directory, and says what each took per file.  What it finds it checks, so that it is a test of the backends at a size that a small one does not reach (a directory's count of entries, the order of names), and the timings are the same work in each backend, which makes them comparable between backends and between runs on one host, and not between hosts.
const tmpfsTimingsGuest = `
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define FILES FILES_IN_THE_RUN
#define PER 100 /* files to a directory */
#define DIRS ((FILES + PER - 1) / PER)

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed at %d: %s (errno %d: %s)\n", n, i, #cond, errno, strerror(errno)); return n; } } while (0)

static long long now(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static void report(const char *what, long long since) {
	printf("timing %-7s %9lld ns per file\n", what, (now() - since) / FILES);
	fflush(stdout);
}

static void path(char *out, size_t size, int i, char kind) {
	snprintf(out, size, "/mnt/d%d/%c%d", i / PER, kind, i);
}

/* the number of names in a directory, not counting . and .. */
static int names(const char *dir) {
	DIR *d = opendir(dir);
	int n = 0;
	if (!d) return -1;
	for (struct dirent *e; (e = readdir(d)) != NULL;) if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) n++;
	closedir(d);
	return n;
}

int main(void) {
	char p[64], q[64];
	struct stat st;
	int i = 0, fd;
	long long t;

	for (i = 0; i < DIRS; i++) {
		snprintf(p, sizeof p, "/mnt/d%d", i);
		CHECK(10, mkdir(p, 0755) == 0);
	}

	t = now();
	for (i = 0; i < FILES; i++) {
		path(p, sizeof p, i, 'f');
		fd = open(p, O_CREAT | O_EXCL | O_WRONLY, 0600);
		CHECK(20, fd >= 0 && write(fd, "0123456789abcdef", 16) == 16 && close(fd) == 0);
	}
	report("create", t);

	t = now();
	for (i = 0; i < FILES; i++) {
		path(p, sizeof p, i, 'f');
		CHECK(30, stat(p, &st) == 0 && st.st_size == 16 && S_ISREG(st.st_mode));
	}
	report("stat", t);

	t = now();
	for (i = 0; i < FILES; i++) {
		path(p, sizeof p, i, 'f');
		fd = open(p, O_RDONLY);
		CHECK(40, fd >= 0 && close(fd) == 0);
	}
	report("open", t);

	t = now();
	for (i = 0; i < FILES; i++) {
		path(p, sizeof p, i, 'f');
		path(q, sizeof q, i, 'g');
		CHECK(50, rename(p, q) == 0);
	}
	report("rename", t);

	t = now();
	for (i = 0; i < DIRS; i++) {
		snprintf(p, sizeof p, "/mnt/d%d", i);
		CHECK(60, names(p) == (i < DIRS - 1 || FILES % PER == 0 ? PER : FILES % PER));
	}
	i = 0;
	CHECK(61, names("/mnt") == DIRS);
	report("list", t);

	/* what was renamed is under its new name only, and is what was written */
	for (i = 0; i < FILES; i += 7) {
		path(p, sizeof p, i, 'f');
		path(q, sizeof q, i, 'g');
		CHECK(70, stat(p, &st) < 0 && errno == ENOENT && stat(q, &st) == 0 && st.st_size == 16);
	}

	t = now();
	for (i = 0; i < FILES; i++) {
		path(q, sizeof q, i, 'g');
		CHECK(80, unlink(q) == 0);
	}
	report("unlink", t);

	for (i = 0; i < DIRS; i++) {
		snprintf(p, sizeof p, "/mnt/d%d", i);
		CHECK(90, names(p) == 0 && rmdir(p) == 0);
	}
	CHECK(91, names("/mnt") == 0);
	return 0;
}
`

// backendFiles is the number of files that the timings of the backends are of: 300, which is a second or so in a backend, or what SIMULACRA_BACKEND_FILES says (20000 shows what a run of a build or an install does to a backend).  A backend that is a directory of a tmpfs of the host's has the host's space for the files: a file is a page, so 20000 of them are 80 MiB, which the 64 MiB of /dev/shm in a container does not hold.
func backendFiles(t testing.TB) int {
	t.Helper()
	v := os.Getenv("SIMULACRA_BACKEND_FILES")
	if v == "" {
		return 300
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		t.Fatalf("SIMULACRA_BACKEND_FILES=%q: want a number of files, one or more", v)
	}
	return n
}

// capturedStdout is what run writes to the process's standard output, which a guest of the supervisor's writes to as the supervisor does.  Nothing else is to run at the same time (no test of this package does).
func capturedStdout(t testing.TB, run func()) (out string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		read <- string(b)
	}()
	old := os.Stdout
	os.Stdout = w
	defer func() { // also when run skips or fails the test
		os.Stdout = old
		w.Close() //nolint:errcheck // the reader ends at it
		out = <-read
		r.Close() //nolint:errcheck // read to its end
	}()
	run()
	return
}

// tmpfsTimings runs tmpfsTimingsGuest in a backend, and returns what the guest says each operation took per file, in nanoseconds, by the name of the operation.
func tmpfsTimings(t testing.TB, backend simulation.TmpfsBackend, files int) map[string]float64 {
	t.Helper()
	cfg := backendConfig(t, backend)
	cfg.UnknownSyscall = simulation.UnknownSyscallPassthrough // the guest reads the clock, which is not handled, and a line for each would hide what it prints
	guest := strings.ReplaceAll(tmpfsTimingsGuest, "FILES_IN_THE_RUN", strconv.Itoa(files))
	out := capturedStdout(t, func() { runCGuestIn(t, cfg, guest) })
	timings := map[string]float64{}
	for _, line := range strings.Split(out, "\n") {
		var op string
		var ns float64
		if _, err := fmt.Sscanf(line, "timing %s %f ns per file", &op, &ns); err == nil {
			timings[op] = ns
		}
	}
	if len(timings) != len(tmpfsTimedOperations) {
		t.Fatalf("the guest timed %v, want %v; it said:\n%s", timings, tmpfsTimedOperations, out)
	}
	return timings
}

var tmpfsTimedOperations = []string{"create", "stat", "open", "rename", "list", "unlink"}

var allBackends = []simulation.TmpfsBackend{simulation.TmpfsBackendBuiltin, simulation.TmpfsBackendDirectory, simulation.TmpfsBackendMount}

// TestTmpfsBackendTimings runs tmpfsTimingsGuest in each backend, which checks what the guest finds of a tmpfs of some size, and logs the timings (go test -v shows them).  They are for comparing the backends on one host, and one run of a backend with another of the same: BenchmarkTmpfsBackends repeats them.
func TestTmpfsBackendTimings(t *testing.T) {
	files := backendFiles(t)
	for _, backend := range allBackends {
		t.Run(backend.String(), func(t *testing.T) {
			timings := tmpfsTimings(t, backend, files)
			for _, op := range tmpfsTimedOperations {
				t.Logf("%d files in the %s backend: %-7s %9.0f ns per file", files, backend, op, timings[op])
			}
		})
	}
}

// BenchmarkTmpfsBackends is what a guest's operations on the files of a tmpfs cost in each backend, as the metrics of each operation (create-ns/file, and so on).  It is the cost of a syscall of the guest from the guest's side, which is what the supervisor's own work and every stop of the guest add up to, so a change to the tracer, to the descriptor hand-over of the tree, or to a layer shows in it.  The ns/op of the benchmark is the whole run, with the compile of the guest, and is not what to read.  A run is a second or more, so each is one iteration: use -count to have several to compare (benchstat does).
func BenchmarkTmpfsBackends(b *testing.B) {
	files := backendFiles(b)
	for _, backend := range allBackends {
		b.Run(backend.String(), func(b *testing.B) {
			sums := map[string]float64{}
			for i := 0; i < b.N; i++ {
				for op, ns := range tmpfsTimings(b, backend, files) {
					sums[op] += ns
				}
			}
			for _, op := range tmpfsTimedOperations {
				b.ReportMetric(sums[op]/float64(b.N), op+"-ns/file")
			}
		})
	}
}
