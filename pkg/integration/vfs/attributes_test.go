//go:build linux && !posix_trap

package vfs_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
)

// xattrGuest reads the attributes of DIR_/file, whose real ones are user.real and user.gone, and whose Residual records user.recorded, user.empty, a capability, and the deletion of user.gone.
const xattrGuest = cHelpers + `
#include <stdint.h>
#include <sys/xattr.h>

struct xattr_args { unsigned long long value; unsigned size, flags; };

static int value(long n, const char *got, const char *want, size_t length) {
	return n == (long)length && !memcmp(got, want, length);
}

static int listed(const char *list, long n, const char *name) {
	for (long i = 0; i < n; i += strlen(list + i) + 1)
		if (!strcmp(list + i, name)) return 1;
	return 0;
}

#define CHECK(condition) do { if (!(condition)) { fprintf(stderr, "line %d: %s (%s)\n", __LINE__, #condition, strerror(errno)); return 1; } } while (0)

int main(void) {
	char buf[256];
	const char *file = DIR_ "/file", *link = DIR_ "/link";
	CHECK(value(getxattr(file, "user.recorded", buf, sizeof buf), buf, "from the Residual", 17));
	CHECK(getxattr(file, "user.recorded", 0, 0) == 17);
	WANT(getxattr(file, "user.recorded", buf, 3), ERANGE);
	CHECK(value(getxattr(file, "user.real", buf, sizeof buf), buf, "real", 4));
	WANT(getxattr(file, "user.gone", buf, sizeof buf), ENODATA);
	CHECK(getxattr(file, "user.empty", buf, sizeof buf) == 0);
	CHECK(value(getxattr(file, "security.capability", buf, sizeof buf), buf, "\1", 1));
	WANT(getxattr(file, "security.selinux", buf, sizeof buf), ENODATA); /* never the host's */
	WANT(getxattr(file, "user.never", buf, sizeof buf), ENODATA);
	WANT(getxattr(file, "", buf, sizeof buf), ERANGE);
	WANT(getxattr(file, (char *)1, buf, sizeof buf), EFAULT);
	WANT(getxattr(DIR_ "/no-such", "user.real", buf, sizeof buf), ENOENT);

	/* through a link, of a link, and by descriptor */
	CHECK(value(getxattr(link, "user.recorded", buf, sizeof buf), buf, "from the Residual", 17));
	WANT(lgetxattr(link, "user.recorded", buf, sizeof buf), ENODATA);
	int fd = open(file, O_RDONLY);
	CHECK(value(fgetxattr(fd, "user.recorded", buf, sizeof buf), buf, "from the Residual", 17));
	CHECK(value(fgetxattr(fd, "user.real", buf, sizeof buf), buf, "real", 4));
	WANT(fgetxattr(999, "user.real", buf, sizeof buf), EBADF);

	char list[512];
	long n = listxattr(file, list, sizeof list);
	CHECK(n > 0 && listed(list, n, "user.recorded") && listed(list, n, "user.real") && listed(list, n, "user.empty") && listed(list, n, "security.capability") && !listed(list, n, "user.gone"));
	CHECK(listxattr(file, 0, 0) == n && flistxattr(fd, list, sizeof list) == n);
	WANT(listxattr(file, list, 4), ERANGE);
	CHECK(llistxattr(link, list, sizeof list) == 0);
	CHECK(listxattr(DIR_ "/plain", list, sizeof list) == 0);
	CHECK(listxattr("/dev/null", list, sizeof list) >= 0);

	/* the newer calls, which this kernel may lack; the pointer goes through uintptr_t, since a 32-bit pointer cast to a 64-bit integer is sign-extended, so that a stack address, whose top bit is set, gets a high half of all ones, which is no address of the process */
	struct xattr_args args = {(unsigned long long)(uintptr_t)buf, sizeof buf, 0};
	CHECK(value(syscall(464, AT_FDCWD, file, 0, "user.recorded", &args, sizeof args), buf, "from the Residual", 17));
	CHECK(value(syscall(464, fd, "", AT_EMPTY_PATH, "user.recorded", &args, sizeof args), buf, "from the Residual", 17));
	WANT(syscall(464, AT_FDCWD, file, 0, "user.recorded", &args, 8), EINVAL);
	WANT(syscall(464, AT_FDCWD, file, 0, "user.recorded", 1, sizeof args), EFAULT);
	struct xattr_args high = {0xffffffff00000000ull | (uintptr_t)buf, sizeof buf, 0}; /* the address of buf, sign-extended: a 64-bit kernel takes it for another address, which is none of the process's */
	WANT(syscall(464, AT_FDCWD, file, 0, "user.recorded", &high, sizeof high), EFAULT);
	CHECK(syscall(465, AT_FDCWD, file, 0, list, sizeof list) == n);
	return 0;
}
`

func TestResidualAttributes(t *testing.T) {
	dir := reachable(t, t.TempDir())
	file := filepath.Join(dir, "file")
	for name, content := range map[string]string{
		"file":    "content\n",
		"plain":   "content\n",
		"private": "content\n",
		".simulacra-residual.json": `{"version":1,
			"/file":{"xattrs":{"user.recorded":"ZnJvbSB0aGUgUmVzaWR1YWw=","user.empty":"","user.gone":null,"security.capability":"AQ=="}},
			"/private":{"uid":500,"mode":"0600","xattrs":{"user.recorded":"AQ=="}}}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("file", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"user.real": "real", "user.gone": "really there"} {
		if err := unix.Setxattr(file, name, []byte(value), 0); errors.Is(err, syscall.ENOTSUP) {
			t.Skip("the temporary directory's filesystem has no user attributes")
		} else if err != nil {
			t.Fatal(err)
		}
	}
	binary := filepath.Join(t.TempDir(), "guest")
	compileC(t, t.TempDir(), binary, xattrGuest, `-DDIR_="`+dir+`"`)
	mounts := []simulation.MountSpec{simulation.BindMount(dir, dir).RO()}
	runGuestProgram(t, simulation.Config{InMemory: true, Mounts: mounts}, binary)

	// as a user whom the recorded owner and mode shut out: user attributes are read with the file's read permission
	nonroot := filepath.Join(reachable(t, t.TempDir()), "guest")
	compileC(t, t.TempDir(), nonroot, cHelpers+`
#include <sys/xattr.h>
int main(void) {
	char buf[64];
	WANT(getxattr(DIR_ "/private", "user.recorded", buf, sizeof buf), EACCES);
	WANT(getxattr(DIR_ "/file", "user.recorded", buf, sizeof buf), 0);
	return 0;
}`, `-DDIR_="`+dir+`"`)
	runGuestProgram(t, simulation.Config{InMemory: true, Mounts: mounts, VirtualUID: 1000, VirtualGID: 1000}, nonroot)
}

// flagsGuest runs against a mount at FLAGGED with noexec, nodev, and nosuid: it holds a program, and a device node the Residual records, and a program with a recorded set-ID bit.
const flagsGuest = cHelpers + `
#include <sys/mman.h>
#include <sys/wait.h>

static int exec(const char *path) {
	pid_t child = fork();
	if (child == 0) { execl(path, path, (char *)0); _exit(errno); }
	int status = 0;
	return waitpid(child, &status, 0) == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

int main(void) {
	if (exec(FLAGGED "/prog") != EACCES) { fprintf(stderr, "noexec: ran\n"); return 1; }
	int fd = open(FLAGGED "/prog", O_RDONLY);
	WANT(fd, 0);
	WANT(mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0), EPERM);
	WANT(mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd, 0), 0);
	WANT(open(FLAGGED "/node", O_RDONLY), EACCES);
	struct stat st;
	WANT(stat(FLAGGED "/node", &st), 0);
	WANT(open(FLAGGED "/node", O_PATH), 0);
	WANT(open("/dev/null", O_RDONLY), 0); /* the other mounts are unaffected */
	return 0;
}
`

func TestMountFlags(t *testing.T) {
	flagged := t.TempDir()
	compileC(t, t.TempDir(), filepath.Join(flagged, "prog"), `int main(void) { return 0; }`)
	for name, content := range map[string]string{
		"node":                     "",
		".simulacra-residual.json": `{"version":1,"/node":{"devtype":2,"devmajor":1,"devminor":3}}`,
	} {
		if err := os.WriteFile(filepath.Join(flagged, name), []byte(content), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	binary := filepath.Join(t.TempDir(), "guest")
	compileC(t, t.TempDir(), binary, flagsGuest, `-DFLAGGED="`+flagged+`"`)
	spec := simulation.BindMount(flagged, flagged).RO()
	spec.NoExec, spec.NoDev, spec.NoSUID = true, true, true
	runGuestProgram(t, simulation.Config{InMemory: true, Mounts: []simulation.MountSpec{spec}}, binary)

	// the same, declared by an overlay layer on the mount
	over := simulation.BindMount(t.TempDir(), flagged).AsOverlay().RO()
	over.NoExec, over.NoDev = true, true
	runGuestProgram(t, simulation.Config{InMemory: true, Mounts: []simulation.MountSpec{simulation.BindMount(flagged, flagged).RO(), over}}, binary)

}

// a recorded set-ID bit changes the identity of the initial program and of one the guest runs alike, except on a nosuid mount
func TestRecordedSetID(t *testing.T) {
	dir := t.TempDir()
	prog := filepath.Join(dir, "prog")
	// it exits 10 having taken the recorded identity (and become undumpable for it), 11 unchanged
	compileC(t, t.TempDir(), prog, `#include <sys/prctl.h>
#include <unistd.h>
int main(void) {
	int dumpable = prctl(PR_GET_DUMPABLE);
	if (geteuid() == 500 && getuid() == 0) return dumpable == 0 ? 10 : 12;
	if (geteuid() == 0) return dumpable == 1 ? 11 : 13;
	return 14;
}`)
	if err := os.WriteFile(filepath.Join(dir, ".simulacra-residual.json"), []byte(`{"version":1,"/prog":{"uid":500,"mode":"4755"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	runner := runnerOf(t, prog)
	for _, tt := range []struct {
		name   string
		binary string
		noSUID bool
		want   int
	}{
		{"initial program", prog, false, 10},
		{"program the guest runs", runner, false, 10},
		{"initial program, nosuid", prog, true, 11},
		{"program the guest runs, nosuid", runner, true, 11},
	} {
		t.Run(tt.name, func(t *testing.T) {
			spec := simulation.BindMount(dir, dir).RO()
			spec.NoSUID = tt.noSUID
			rt := supervisor.New(simulation.Config{InMemory: true, Mounts: []simulation.MountSpec{spec}})
			defer rt.Close()
			result, err := rt.Run(context.Background(), tt.binary)
			if err != nil {
				t.Fatal(err)
			}
			if result.ExitCode != tt.want {
				t.Errorf("exit %d, want %d", result.ExitCode, tt.want)
			}
		})
	}
}

// runnerOf builds a program that runs the one at path and exits as it does.
func runnerOf(t *testing.T, path string) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "runner")
	compileC(t, t.TempDir(), binary, `#include <unistd.h>
int main(void) { execl(PROG, PROG, (char *)0); return 2; }`, `-DPROG="`+path+`"`)
	return binary
}
