//go:build linux && !posix_trap

package vfs_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// A user who is not root has no more of the calls that move a root, or name a file by its descriptor alone, than the kernel gives it: a directory that its owner has no access to is not one to make a root of (EACCES), and a descriptor's file is not linked by an empty name (ENOENT), which the kernel lets only a caller that can read any file do.
func TestUnprivilegedUserIsRefusedWhatOnlyRootMay(t *testing.T) {
	binary := filepath.Join(reachable(t, t.TempDir()), "guest")
	compileC(t, t.TempDir(), binary, socksHelpers+`
int main(void) {
	CHECK(1, mkdir("/tmp/shut", 0700) == 0 && chmod("/tmp/shut", 0600) == 0);
	FAILS(2, chroot("/tmp/shut"), EACCES);
	int fd = open("/tmp/held", O_CREAT | O_RDWR, 0600);
	CHECK(3, fd >= 0);
	FAILS(4, linkat(fd, "", AT_FDCWD, "/tmp/linked", AT_EMPTY_PATH), ENOENT);
	return 0;
}
`)
	runGuestProgram(t, simulation.Config{InMemory: true, VirtualUID: 1000, VirtualGID: 1000}, binary)
}

// A file that a guest makes in a directory layer is made by the host's kernel, which has the last word: where it refuses the supervisor's own user (a directory of the host that has no write permission, which virtual root does not need), the guest is refused with the kernel's answer, and no file is left.
func TestCreateInADirectoryTheHostRefuses(t *testing.T) {
	lower, upper := writesLower(t), reachable(t, t.TempDir())
	shut := filepath.Join(upper, "shut")
	if err := os.Mkdir(shut, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shut, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(shut, 0o755) }) //nolint:errcheck // so that the directory can be removed
	if f, err := os.Create(filepath.Join(shut, "probe")); err == nil {
		f.Close()
		t.Skip("this user may make files in a directory that has no permission to")
	}
	compileC(t, t.TempDir(), filepath.Join(lower, "guest"), socksHelpers+`
int main(void) {
	FAILS(1, open("/shut/f", O_CREAT | O_WRONLY, 0644), EACCES);
	CHECK(2, stat("/shut/f", &st) == -1 && errno == ENOENT);
	return 0;
}
`, "-static", "-no-pie")
	runGuestProgram(t, writesRoot(lower, upper), "/guest")
}
