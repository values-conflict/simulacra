//go:build linux && !posix_trap

package vfs_test

import (
	"path/filepath"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// setIDGuest runs as virtual root with supplementary groups 4 and 20, and works through the setuid family as a daemon does: drops its identity but for the saved one, which it goes back to, and then drops it for good.
const setIDGuest = cHelpers + `
#include <sys/types.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

static int ids(uid_t u[3], gid_t g[3]) { return getresuid(&u[0], &u[1], &u[2]) == 0 && getresgid(&g[0], &g[1], &g[2]) == 0; }

/* what a file made now is owned by */
static int made(const char *path, uid_t uid, gid_t gid) {
	struct stat st;
	int fd = open(path, O_CREAT | O_WRONLY | O_EXCL, 0600);
	if (fd < 0 || close(fd) || stat(path, &st)) return 0;
	return st.st_uid == uid && st.st_gid == gid;
}

int main(void) {
	uid_t u[3];
	gid_t g[3], list[8];

	/* what asks for nothing new is nothing */
	WANT(syscall(SYS_setuid, 0), 0);
	WANT(syscall(SYS_setreuid, -1, 0), 0);
	WANT(syscall(SYS_setregid, -1, -1), 0);
	WANT(syscall(SYS_setresuid, 0, -1, 0), 0);
	CHECK(1, ids(u, g) && !u[0] && !u[1] && !u[2] && !g[0] && !g[1] && !g[2] && getgroups(8, list) == 2);
	WANT(syscall(SYS_setuid, -1), EINVAL);
	WANT(syscall(SYS_setgid, -1), EINVAL);
	WANT(syscall(SYS_setgroups, 1, NULL), EFAULT);
	WANT(syscall(SYS_setgroups, 70000, NULL), EINVAL);

	/* the groups are the guest's, and are listed in order */
	gid_t groups[] = {30, 5, 20, 5};
	WANT(syscall(SYS_setgroups, 4, groups), 0);
	CHECK(2, getgroups(8, list) == 4 && list[0] == 5 && list[1] == 5 && list[2] == 20 && list[3] == 30);
	WANT(syscall(SYS_setgroups, 0, NULL), 0);
	CHECK(3, getgroups(8, list) == 0);

	/* a file is the file-system ID's, which setfsuid has other than the effective one */
	CHECK(4, syscall(SYS_setfsuid, 77) == 0 && syscall(SYS_setfsgid, 88) == 0 && syscall(SYS_setfsuid, -1) == 77);
	CHECK(5, made("/work/by-fs", 77, 88) && syscall(SYS_setfsuid, 0) == 77 && syscall(SYS_setfsgid, 0) == 88);

	/* work as a user, with root to come back to */
	WANT(syscall(SYS_setresgid, 1000, 1000, 1000), 0);
	WANT(syscall(SYS_setresuid, 1000, 1000, 0), 0);
	CHECK(6, ids(u, g) && u[0] == 1000 && u[1] == 1000 && u[2] == 0 && g[0] == 1000 && getuid() == 1000 && geteuid() == 1000);
	CHECK(7, made("/work/as-user", 1000, 1000));
	WANT(syscall(SYS_setgroups, 0, NULL), EPERM);
	WANT(syscall(SYS_setuid, 5), EPERM);
	WANT(syscall(SYS_setresuid, -1, 6, -1), EPERM);
	WANT(syscall(SYS_setreuid, -1, 0), 0); /* back: the saved ID is one it has */
	CHECK(8, geteuid() == 0 && getuid() == 1000 && made("/work/as-root", 0, 1000));
	WANT(syscall(SYS_setgroups, 0, NULL), 0);

	/* and then for good */
	WANT(syscall(SYS_setresuid, 1000, 1000, 1000), 0);
	CHECK(9, ids(u, g) && u[0] == 1000 && u[1] == 1000 && u[2] == 1000);
	WANT(syscall(SYS_setuid, 0), EPERM);
	WANT(syscall(SYS_setresuid, 0, 0, 0), EPERM);
	WANT(syscall(SYS_setgroups, 0, NULL), EPERM);
	CHECK(10, syscall(SYS_setfsuid, 0) == 1000 && syscall(SYS_setfsuid, -1) == 1000); /* which does not give what it cannot have */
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
	WANT(syscall(SYS_setgid, 0), EPERM);
	WANT(syscall(SYS_setreuid, 0, -1), EPERM);
	WANT(syscall(SYS_setregid, -1, 7), EPERM);
	WANT(syscall(SYS_setgroups, 0, NULL), EPERM);
	return syscall(SYS_setfsuid, 0) == 1000 && syscall(SYS_setfsgid, 0) == 1000 ? 0 : 1;
}
`

func TestSetIDChangesTheVirtualIdentity(t *testing.T) {
	tests := []struct {
		name   string
		source string
		cfg    simulation.Config
	}{
		{"root", setIDGuest, simulation.Config{InMemory: true, SupplementaryGroups: []uint32{4, 20}, Mounts: []simulation.MountSpec{simulation.TmpfsMount("/work")}}},
		{"user", setIDUserGuest, simulation.Config{InMemory: true, VirtualUID: 1000, VirtualGID: 1000}},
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
	runGuestProgram(t, simulation.Config{ReadOnly: true}, binary)
}
