//go:build linux && !posix_trap

package process_test

import (
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// tmpfsConfig is a simulation with an in-memory tmpfs at /mnt, over the host's tree.
func tmpfsConfig() simulation.Config {
	return simulation.Config{Mounts: []simulation.MountSpec{simulation.TmpfsMount("/mnt")}}
}

// A file made in an in-memory tmpfs is an ordinary one to the guest: opened, written, read, mapped, and stat, with the offset of each open its own, though its data is the supervisor's and the guest's kernel does every one of those on a descriptor it was given.
const memFileGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "check %d failed: %s (errno %d: %s)\n", n, #cond, errno, strerror(errno)); return n; } } while (0)

int main(void) {
	int fd = open("/mnt/f", O_CREAT | O_EXCL | O_RDWR, 0640);
	CHECK(10, fd >= 0);
	CHECK(11, write(fd, "hello world", 11) == 11);
	// a second open of the same file has an offset of its own, and sees what the first wrote
	int other = open("/mnt/f", O_RDONLY);
	CHECK(12, other >= 0 && other != fd);
	char buf[32] = {0};
	CHECK(13, read(other, buf, 5) == 5 && memcmp(buf, "hello", 5) == 0);
	CHECK(14, lseek(fd, 0, SEEK_CUR) == 11);
	CHECK(15, lseek(other, 0, SEEK_CUR) == 5);

	// the metadata is the tree's: the guest's own identity (root) and the mode with the umask applied
	struct stat st;
	CHECK(16, fstat(fd, &st) == 0 && st.st_size == 11 && S_ISREG(st.st_mode) && st.st_uid == 0 && (st.st_mode & 07777) == (0640 & ~umask(022)));
	struct stat byName;
	CHECK(17, stat("/mnt/f", &byName) == 0 && byName.st_size == 11 && byName.st_ino == st.st_ino);

	// what a mapping sees is the file's pages, and a write through one is seen by a read
	char *map = mmap(0, 11, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(18, map != MAP_FAILED && memcmp(map, "hello world", 11) == 0);
	map[0] = 'J';
	CHECK(19, pread(other, buf, 5, 0) == 5 && memcmp(buf, "Jello", 5) == 0);
	munmap(map, 11);

	// the open of what is there: O_EXCL fails, O_TRUNC empties it, O_APPEND appends
	CHECK(20, open("/mnt/f", O_CREAT | O_EXCL | O_RDWR, 0640) < 0 && errno == EEXIST);
	int app = open("/mnt/f", O_WRONLY | O_APPEND);
	CHECK(21, app >= 0 && write(app, "!", 1) == 1);
	CHECK(22, stat("/mnt/f", &byName) == 0 && byName.st_size == 12);
	close(app);
	int trunc = open("/mnt/f", O_WRONLY | O_TRUNC);
	CHECK(23, trunc >= 0 && stat("/mnt/f", &byName) == 0 && byName.st_size == 0);
	close(trunc);
	CHECK(24, read(other, buf, 5) == 0); // the other offset is past the end of what is left

	// the mode of what was made is the guest's, and what is not there is not
	CHECK(25, open("/mnt/nowhere", O_RDONLY) < 0 && errno == ENOENT);
	CHECK(26, open("/mnt/no/such", O_CREAT | O_RDWR, 0600) < 0 && errno == ENOENT);
	CHECK(27, open("/mnt/f", O_RDONLY | O_DIRECTORY) < 0 && errno == ENOTDIR);
	close(fd);
	close(other);

	// the descriptors that carried the file in are gone: only the ones the guest opened were ever there
	int probe = open("/dev/null", O_RDONLY);
	CHECK(28, probe >= 0 && probe < 8);
	return 0;
}
`

func TestMemFileOpenCreateReadWriteMap(t *testing.T) { runCGuestIn(t, tmpfsConfig(), memFileGuest) }
