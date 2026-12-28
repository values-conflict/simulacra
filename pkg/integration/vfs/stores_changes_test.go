//go:build linux && !posix_trap

package vfs_test

import (
	"path/filepath"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// storesChangesGuest changes what a guest may change in a read-only tree through a descriptor by the calls that name an extended attribute, and asks the ioctl of a descriptor that is not open.  The change of a file that is not of the tree is made by the guest's own kernel, by the path of a descriptor of the supervisor's, which a non-dumpable supervisor forbids (EACCES) until descriptors are injected: what it must never fail with is EROFS, the answer for a file of the tree.
const storesChangesGuest = cHelpers + `
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/xattr.h>

#define NOT_EROFS(call) do { errno = 0; long got = (long)(call); \
	if (got == -1 && errno == EROFS) { fprintf(stderr, "line %d: %s failed EROFS, the answer for a file of the tree\n", __LINE__, #call); return 1; } } while (0)

int main(void) {
	int mem = memfd_create("m", 0), pipes[2], flags = 0;
	WANT(mem, 0);
	WANT(pipe(pipes), 0);
	NOT_EROFS(fsetxattr(mem, "user.x", "y", 1, 0));
	NOT_EROFS(fremovexattr(mem, "user.x"));
	NOT_EROFS(fsetxattr(pipes[1], "user.x", "y", 1, 0));
	NOT_EROFS(fremovexattr(pipes[1], "user.x"));

	/* a request that no filesystem numbers is for the descriptor's own device: a descriptor that is not open has none */
	WANT(ioctl(999, 0x4004bc00, &flags), EBADF);
	WANT(ioctl(-1, 0x4004bc00, &flags), EBADF);
	WANT(ioctl(mem, 0x4004bc00, &flags), ENOTTY);
	return 0;
}
`

// The extended attributes of what is not a file of a read-only tree are the guest's to change by descriptor, and a request to a descriptor that is not open is the kernel's EBADF, not the ENOTTY that a file of the tree answers.
func TestStoresDescriptorsChangeXattrsOfWhatIsNotTheTree(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "guest")
	compileC(t, t.TempDir(), binary, storesChangesGuest)
	runGuestProgram(t, simulation.Config{ReadOnly: true}, binary)
}
