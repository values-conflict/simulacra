//go:build linux && !posix_trap

package vfs_test

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs/inode"
)

// socksHelpers are what the guests that bind sockets have in common: the call of bind that makes an address of a name, and the checks.
const socksHelpers = cHelpers + `
#include <stddef.h>
#include <sys/un.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)
#define FAILS(n, call, err) do { errno = 0; long got = (long)(call); if (got != -1 || errno != (err)) { fprintf(stderr, "check %d failed: %s = %ld (errno %d: %s), want %s\n", n, #call, got, errno, strerror(errno), strerror(err)); return n; } } while (0)

static int bind_to(const char *path) {
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	strcpy(a.sun_path, path);
	int s = socket(AF_UNIX, SOCK_STREAM, 0);
	int r = bind(s, (void *)&a, offsetof(struct sockaddr_un, sun_path) + strlen(path) + 1);
	int e = errno;
	close(s);
	errno = e;
	return r;
}

/* a socket that is bound and listened on by a name, which says that name as its own, and is connected to by it */
static int serve_and_dial(const char *path) {
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	strcpy(a.sun_path, path);
	socklen_t n = offsetof(struct sockaddr_un, sun_path) + strlen(path) + 1;
	int l = socket(AF_UNIX, SOCK_STREAM, 0);
	if (bind(l, (void *)&a, n) || listen(l, 1)) return -1;
	struct sockaddr_un told = {0};
	socklen_t told_n = sizeof told;
	if (getsockname(l, (void *)&told, &told_n) || told_n != n || strcmp(told.sun_path, path)) return -2;
	int c = socket(AF_UNIX, SOCK_STREAM, 0);
	if (connect(c, (void *)&a, n)) return -3;
	int s = accept(l, 0, 0);
	if (s < 0) return -4;
	close(s);
	close(c);
	close(l);
	return 0;
}

/* a directory that is deeper than an address of a socket holds, and the guest is in it */
static int go_deep(void) {
	char name[64];
	memset(name, 'd', 40);
	name[40] = 0;
	for (int i = 0; i < 4; i++) {
		if (mkdir(name, 0755) && errno != EEXIST) return -1;
		if (chdir(name)) return -1;
	}
	return 0;
}

static struct stat st;
`

// socksSetgidGuest is the part of the guests that both layers have: a socket that is bound in a directory whose group new files take is of that group, whoever makes it, and the synthetic /dev has no place to bind.
const socksSetgidGuest = `
	/* a directory whose group new files take */
	CHECK(10, mkdir("/sg", 0755) == 0 && chown("/sg", 0, 1234) == 0 && chmod("/sg", 02775) == 0);
	CHECK(11, bind_to("/sg/s") == 0 && stat("/sg/s", &st) == 0 && S_ISSOCK(st.st_mode) && st.st_gid == 1234);
	CHECK(12, stat("/sg", &st) == 0 && st.st_gid == 1234 && (st.st_mode & S_ISGID));

	/* a name in the synthetic /dev, which has no directory of the host behind it */
	FAILS(13, bind_to("/dev/s"), EROFS);
`

// A socket that is bound in a directory layer is made by the kernel in the directory of the host, and what the guest sees of it is what the layer recorded.
func TestSocksSocketsInADirectoryLayer(t *testing.T) {
	lower, upper := writesLower(t), reachable(t, t.TempDir())
	compileC(t, t.TempDir(), filepath.Join(lower, "guest"), socksHelpers+`
int main(void) {
	/* the file that the supervisor keeps at the top of a layer is not the guest's to make */
	FAILS(1, bind_to("/`+inode.ResidualFileName+`"), EACCES);
`+socksSetgidGuest+`
	/* a name that is relative, in a directory that is deeper than an address holds: the host's path to the socket is as long as the directories are, and the kernel makes it by the relative name */
	CHECK(20, go_deep() == 0);
	CHECK(21, bind_to("s") == 0 && stat("s", &st) == 0 && S_ISSOCK(st.st_mode));
	CHECK(22, serve_and_dial("t") == 0);
	return 0;
}
`, "-static", "-no-pie")
	runGuestProgram(t, writesRoot(lower, upper), "/guest")
}

// A socket that is bound in a tree of memory has a real one behind it in a directory of the supervisor's, whose name is short, so that a name that is deeper than an address holds is bound all the same.
func TestSocksSocketsInATreeOfMemory(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "guest")
	compileC(t, dir, binary, socksHelpers+`
int main(void) {
`+socksSetgidGuest+`
	CHECK(20, mkdir("/tmp/deep", 0755) == 0 && chdir("/tmp/deep") == 0 && go_deep() == 0);
	CHECK(21, bind_to("s") == 0 && stat("s", &st) == 0 && S_ISSOCK(st.st_mode));
	CHECK(22, serve_and_dial("t") == 0);
	return 0;
}
`)
	runGuestProgram(t, simulation.Config{InMemory: true}, binary)
}

// A tree of memory that has no room for another file has none for a socket, and what was made of it is taken back.
func TestSocksSocketsInATreeThatIsFull(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "guest")
	compileC(t, dir, binary, socksHelpers+`
int main(void) {
	int bound = 0;
	for (int i = 0; i < 100 && !errno; i++) {
		char path[32];
		snprintf(path, sizeof path, "/mnt/s%d", i);
		if (bind_to(path) == 0) bound++;
	}
	CHECK(1, bound >= 1 && bound < 100 && errno == ENOSPC);
	CHECK(2, stat("/mnt/s0", &st) == 0 && S_ISSOCK(st.st_mode));
	return 0;
}
`)
	runGuestProgram(t, simulation.Config{InMemory: true, Mounts: []simulation.MountSpec{simulation.TmpfsMount("/mnt").WithInodes(3)}}, binary)
}

// The directory that the supervisor makes the real sockets of a tree in is in the host's temporary directory, and a path of that is as long as an address holds at the most: a socket cannot be made in a tree, and one of the host's, whose path is too long to be an address, cannot be named by a link there.
func TestSocksSocketsWhereTheTemporaryDirectoryIsDeep(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "guest")
	// a socket of the host's, in a directory too deep for its path to be an address, which a guest reaches by its name in that directory
	far := filepath.Join(dir, strings.Repeat("f", 60), strings.Repeat("f", 60), strings.Repeat("f", 60))
	if err := os.MkdirAll(far, 0o755); err != nil {
		t.Fatal(err)
	}
	dirFile, err := os.Open(far)
	if err != nil {
		t.Fatal(err)
	}
	defer dirFile.Close() //nolint:errcheck // read only
	listener, err := net.Listen("unix", fmt.Sprintf("/proc/self/fd/%d/far.sock", dirFile.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close() //nolint:errcheck // a socket of the test
	compileC(t, dir, binary, socksHelpers+`
int main(void) {
	FAILS(1, bind_to("/tmp/s"), ENAMETOOLONG);
	CHECK(2, chdir("`+far+`") == 0);
	FAILS(3, bind_to("far.sock"), EADDRINUSE); /* it is a name that is taken, whatever its length */
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	strcpy(a.sun_path, "far.sock");
	int s = socket(AF_UNIX, SOCK_STREAM, 0);
	FAILS(4, connect(s, (void *)&a, sizeof a), ENAMETOOLONG);
	return 0;
}
`)
	deep := filepath.Join(dir, strings.Repeat("t", 50), strings.Repeat("t", 50))
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", deep)
	runGuestProgram(t, simulation.Config{InMemory: true}, binary)
}

// The link that a socket in a directory that is too deep for an address is made through is in the temporary directory, which has to be short enough for the link and the name to be an address: where it is not, the name is too long, as it is where the temporary directory is the store of a tree.
func TestSocksSocketsInADeepDirectoryWhereTheTemporaryDirectoryIsDeep(t *testing.T) {
	lower, upper := writesLower(t), reachable(t, t.TempDir())
	compileC(t, t.TempDir(), filepath.Join(lower, "guest"), socksHelpers+`
int main(void) {
	CHECK(1, go_deep() == 0);
	FAILS(2, bind_to("s"), ENAMETOOLONG);
	return 0;
}
`, "-static", "-no-pie")
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), strings.Repeat("t", 50), strings.Repeat("t", 50)))
	if err := os.MkdirAll(os.Getenv("TMPDIR"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGuestProgram(t, writesRoot(lower, upper), "/guest")
}

// A socket that was bound is the guest's whether or not the layer could record whose it is: where it cannot be written, the guest still has its socket.
func TestSocksSocketsWhereTheLayerCannotRecordThem(t *testing.T) {
	lower, upper := writesLower(t), reachable(t, t.TempDir())
	if err := os.Mkdir(filepath.Join(upper, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	// the record is kept at the top of the layer, which is where nothing can be made now
	if err := os.Chmod(upper, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(upper, 0o755) }) //nolint:errcheck // so that the directory can be removed
	if f, err := os.Create(filepath.Join(upper, "probe")); err == nil {
		f.Close()
		t.Skip("this user may make files in a directory that has no permission to")
	}
	compileC(t, t.TempDir(), filepath.Join(lower, "guest"), socksHelpers+`
int main(void) {
	CHECK(1, bind_to("/d/s") == 0);
	CHECK(2, stat("/d/s", &st) == 0 && S_ISSOCK(st.st_mode));
	return 0;
}
`, "-static", "-no-pie")
	runGuestProgram(t, writesRoot(lower, upper), "/guest")
}
