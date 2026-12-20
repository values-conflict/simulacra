//go:build linux && !posix_trap

package vfs_test

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
)

// openat2Guest prints what openat2 makes of a range of arguments in the tree at TREE, which the test builds.  The kernel's own answers are the expected ones.
const openat2Guest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef RESOLVE_CACHED
#define RESOLVE_CACHED 0x20
#endif

static void report(const char *what, long fd) {
	if (fd < 0) { fprintf(stderr, "%s: %s\n", what, strerrorname_np(errno)); return; }
	char content[64] = "";
	struct stat st;
	if (!fstat(fd, &st) && S_ISREG(st.st_mode) && read(fd, content, sizeof content - 1) > 0) content[strcspn(content, "\n")] = 0;
	fprintf(stderr, "%s: ok %o %s\n", what, st.st_mode & S_IFMT, S_ISREG(st.st_mode) && st.st_size < 64 ? content : "");
	close(fd);
}

static void how(const char *label, int dirfd, const char *path, unsigned long long flags, unsigned long long mode, unsigned long long resolve, size_t size, int dirt) {
	union { struct open_how how; char bytes[64]; } u = {0};
	u.how.flags = flags;
	u.how.mode = mode;
	u.how.resolve = resolve;
	if (dirt) u.bytes[sizeof u.how] = 1;
	char what[256];
	snprintf(what, sizeof what, "%s %s flags=%llo mode=%llo resolve=%llx size=%zu", label, path, flags, mode, resolve, size);
	report(what, syscall(SYS_openat2, dirfd, path, &u, size));
}

#define R(dirfd, path, resolve) how(#dirfd, dirfd, path, O_RDONLY, 0, resolve, sizeof(struct open_how), 0)

int main(void) {
	int tree = open(TREE, O_PATH | O_DIRECTORY), sub = open(TREE "/sub", O_RDONLY | O_DIRECTORY), root = open("/", O_PATH), proc = open("/proc", O_PATH);
	if (tree < 0 || sub < 0 || root < 0 || proc < 0 || chdir(TREE "/sub")) return 2;

	const unsigned long long every[] = {0, RESOLVE_BENEATH, RESOLVE_IN_ROOT, RESOLVE_NO_SYMLINKS, RESOLVE_NO_MAGICLINKS};
	const char *paths[] = {"inner", "./inner", "../outer", "../sub/inner", "deeper/../inner", "deeper/../../outer", "link", "up/outer", "away", "absolute", "absolute-inside", "/inner", "/etc/hostname", "..", "deeper/back/inner", "missing", "inner/"};
	for (size_t i = 0; i < sizeof every / sizeof *every; i++)
		for (size_t j = 0; j < sizeof paths / sizeof *paths; j++) {
			R(sub, paths[j], every[i]);
			R(AT_FDCWD, paths[j], every[i]);
		}
	R(tree, "sub/inner", RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS);
	R(tree, "sub/link", RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS);

	/* mounts: /dev is one of its own on both sides */
	R(root, "etc", RESOLVE_NO_XDEV);
	R(root, "dev/null", RESOLVE_NO_XDEV);
	R(root, "dev/..", RESOLVE_NO_XDEV);
	R(tree, "sub/inner", RESOLVE_NO_XDEV);

	/* magic links */
	R(proc, "self/exe", RESOLVE_NO_MAGICLINKS);
	R(proc, "self/exe", RESOLVE_BENEATH);
	R(proc, "self/cwd/inner", RESOLVE_NO_MAGICLINKS);
	R(proc, "self/cwd/inner", 0);
	R(proc, "self/status", RESOLVE_NO_SYMLINKS);

	/* the arguments themselves */
	how("args", tree, "outer", O_RDONLY, 0, RESOLVE_BENEATH | RESOLVE_IN_ROOT, sizeof(struct open_how), 0);
	how("args", tree, "outer", O_RDONLY, 0, 1ull << 40, sizeof(struct open_how), 0);
	how("args", tree, "outer", 1ull << 40, 0, 0, sizeof(struct open_how), 0);
	how("args", tree, "outer", O_RDONLY, 0600, 0, sizeof(struct open_how), 0);
	how("args", tree, "outer", O_PATH | O_RDWR, 0, 0, sizeof(struct open_how), 0);
	how("args", tree, "outer", O_PATH | O_NOFOLLOW, 0, 0, sizeof(struct open_how), 0);
	how("args", tree, "sub/link", O_PATH | O_NOFOLLOW, 0, RESOLVE_NO_SYMLINKS, sizeof(struct open_how), 0);
	how("args", tree, "sub/link", O_RDONLY | O_NOFOLLOW, 0, 0, sizeof(struct open_how), 0);
	how("args", tree, "outer", O_RDONLY, 0, 0, 16, 0);
	how("args", tree, "outer", O_RDONLY, 0, 0, 64, 0);
	how("args", tree, "outer", O_RDONLY, 0, 0, 64, 1);
	how("args", tree, "outer", O_RDONLY, 0, 0, 8192, 0);
	how("args", tree, "", O_RDONLY, 0, 0, sizeof(struct open_how), 0);
	how("args", 999, "outer", O_RDONLY, 0, 0, sizeof(struct open_how), 0);
	report("args null how", syscall(SYS_openat2, tree, "outer", (void *)1, sizeof(struct open_how)));
	return 0;
}
`

// openat2 answers as the kernel does, for a tree both can see.
func TestOpenat2MatchesKernel(t *testing.T) {
	tree := t.TempDir()
	for _, dir := range []string{"sub/deeper"} {
		if err := os.MkdirAll(filepath.Join(tree, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range map[string]string{"outer": "outer\n", "sub/inner": "inner\n"} {
		if err := os.WriteFile(filepath.Join(tree, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range map[string]string{
		"sub/link":            "inner",
		"sub/up":              "..",
		"sub/away":            "../outer",
		"sub/absolute":        "/etc/hostname",
		"sub/absolute-inside": filepath.Join(tree, "sub/inner"),
		"sub/deeper/back":     "..",
	} {
		if err := os.Symlink(target, filepath.Join(tree, name)); err != nil {
			t.Fatal(err)
		}
	}
	binary := filepath.Join(t.TempDir(), "guest")
	compileC(t, t.TempDir(), binary, openat2Guest, "-static", `-DTREE="`+tree+`"`)

	native, err := exec.Command(binary).CombinedOutput()
	if err != nil {
		t.Skipf("the guest fails on this kernel: %v\n%s", err, native)
	}
	simulated := captureStderr(t, simulation.Config{InMemory: true}, binary)
	want, got := strings.Split(string(native), "\n"), strings.Split(simulated, "\n")
	if len(want) != len(got) {
		t.Fatalf("%d lines simulated, %d native:\n%s", len(got), len(want), simulated)
	}
	for i := range want {
		if want[i] != got[i] {
			t.Errorf("simulated: %s\n    native:    %s", got[i], want[i])
		}
	}
}

// captureStderr runs the guest's program at binary under cfg, expecting success, and returns what it wrote to stderr.
func captureStderr(t *testing.T, cfg simulation.Config, binary string, args ...string) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close() //nolint:errcheck // read only
	collected := make(chan []byte)
	go func() {
		b, _ := io.ReadAll(r)
		collected <- b
	}()
	rt := supervisor.New(cfg)
	defer rt.Close()
	original := os.Stderr
	os.Stderr = w
	result, runErr := rt.Run(context.Background(), binary, args...)
	os.Stderr = original
	w.Close() //nolint:errcheck // the guest is gone
	out := string(<-collected)
	if runErr != nil {
		t.Fatal(runErr)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d:\n%s", result.ExitCode, out)
	}
	return out
}
