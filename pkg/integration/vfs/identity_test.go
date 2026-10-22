//go:build linux && !posix_trap

package vfs_test

import (
	"path/filepath"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// setIDGuest runs as virtual root with supplementary groups 4 and 20.
const setIDGuest = cHelpers + `
#include <sys/types.h>

static int unchanged(void) {
	uid_t r, e, s;
	gid_t groups[8];
	if (getresuid(&r, &e, &s) || r || e || s || getresgid(&r, &e, &s) || r || e || s) return 0;
	return getgroups(8, groups) == 2;
}

int main(void) {
	/* what asks for nothing new succeeds */
	WANT(syscall(SYS_setuid, 0), 0);
	WANT(syscall(SYS_setgid, 0), 0);
	WANT(syscall(SYS_setreuid, -1, 0), 0);
	WANT(syscall(SYS_setregid, -1, -1), 0);
	WANT(syscall(SYS_setresuid, 0, -1, 0), 0);
	WANT(syscall(SYS_setresgid, 0, 0, 0), 0);
	gid_t same[] = {20, 4}, other[] = {5};
	WANT(syscall(SYS_setgroups, 2, same), 0);

	/* a change is refused, not claimed to have happened */
	WANT(syscall(SYS_setuid, 1000), EPERM);
	WANT(syscall(SYS_setgid, 1000), EPERM);
	WANT(syscall(SYS_setreuid, 1000, 1000), EPERM);
	WANT(syscall(SYS_setregid, 1000, 1000), EPERM);
	WANT(syscall(SYS_setresuid, 1000, 1000, 1000), EPERM);
	WANT(syscall(SYS_setresgid, 1000, 1000, 1000), EPERM);
	WANT(syscall(SYS_setgroups, 1, other), EPERM);
	WANT(syscall(SYS_setuid, -1), EINVAL);
	WANT(syscall(SYS_setgid, -1), EINVAL);
	WANT(syscall(SYS_setgroups, 1, NULL), EFAULT);
	WANT(syscall(SYS_setgroups, 70000, NULL), EINVAL);

	/* these report no errors, only the ID that was in force */
	for (int i = 0; i < 2; i++) {
		if (syscall(SYS_setfsuid, 1000) != 0 || syscall(SYS_setfsgid, 1000) != 0) {
			fputs("setfsuid or setfsgid took effect\n", stderr);
			return 1;
		}
	}
	if (!unchanged()) { fputs("identity changed\n", stderr); return 1; }
	return 0;
}
`

// setIDUserGuest runs as virtual user 1000.
const setIDUserGuest = cHelpers + `
#include <sys/types.h>
int main(void) {
	WANT(syscall(SYS_setuid, 1000), 0);
	WANT(syscall(SYS_setresgid, 1000, 1000, 1000), 0);
	WANT(syscall(SYS_setuid, 0), EPERM);
	WANT(syscall(SYS_setgroups, 0, NULL), EPERM);
	return 0;
}
`

func TestSetIDKeepsToTheVirtualIdentity(t *testing.T) {
	tests := []struct {
		name   string
		source string
		cfg    simulation.Config
	}{
		{"root", setIDGuest, simulation.Config{SupplementaryGroups: []uint32{4, 20}}},
		{"user", setIDUserGuest, simulation.Config{VirtualUID: 1000, VirtualGID: 1000}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			binary := filepath.Join(reachable(t, t.TempDir()), "guest")
			compileC(t, t.TempDir(), binary, tt.source)
			runGuestProgram(t, tt.cfg, binary)
		})
	}
}

// sharedDirectoryGuest changes directory from separate processes, with and without CLONE_FS.
const sharedDirectoryGuest = cHelpers + `
#include <sched.h>
#include <signal.h>
#include <sys/wait.h>

static int moved(long flags, const char *to) {
	long child = syscall(SYS_clone, flags | SIGCHLD, 0, 0, 0, 0);
	if (child == 0) syscall(SYS_exit_group, chdir(to) != 0);
	int status = 0;
	return child > 0 && waitpid(child, &status, 0) == child && status == 0;
}

static int in(const char *want) {
	char cwd[256];
	if (!getcwd(cwd, sizeof cwd) || strcmp(cwd, want)) { fprintf(stderr, "in %s, want %s\n", cwd, want); return 0; }
	return 1;
}

int main(void) {
	WANT(chdir("/"), 0);
	if (!moved(CLONE_FS, "/usr") || !in("/usr")) return 1;
	if (!moved(0, "/etc") || !in("/usr")) return 1;
	/* relative paths agree with getcwd */
	struct stat shared, absolute;
	WANT(stat("bin", &shared), 0);
	WANT(stat("/usr/bin", &absolute), 0);
	return shared.st_ino != absolute.st_ino;
}
`

func TestDirectorySharedUnderCloneFS(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "guest")
	compileC(t, t.TempDir(), binary, sharedDirectoryGuest)
	runGuestProgram(t, simulation.Config{}, binary)
}
