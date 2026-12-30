//go:build linux && !posix_trap

package vfs_test

import (
	"path/filepath"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// The directory that the supervisor makes in the host's temporary directory for what is behind the FIFOs and sockets of a tree (real ones, and the links that a name too long for an address is reached by) is the supervisor's own, and no part of the guest's view of the host, whose files the guest may be given to change: a guest that lists the temporary directory, or names the directory, does not find it.
func TestTheSupervisorsDirectoryIsNotInTheGuestsView(t *testing.T) {
	temp := reachable(t, t.TempDir())
	t.Setenv("TMPDIR", temp) // the directory is made in this one, in which nothing else makes one
	dir := t.TempDir()
	binary := filepath.Join(dir, "guest")
	compileC(t, dir, binary, socksHelpers+`
#include <dirent.h>

static int entries(DIR *d) {
	int n = 0;
	for (struct dirent *e; (e = readdir(d)) != NULL;) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
		fprintf(stderr, "found %s\n", e->d_name);
		n++;
	}
	return n;
}

int main(void) {
	/* a directory that is open before the supervisor's own is made in it is no different */
	DIR *before = opendir("`+temp+`");
	CHECK(1, before != NULL);
	/* a FIFO of the tree has a real one behind it, in the supervisor's directory, which is made now */
	CHECK(2, mkfifo("/tmp/f", 0600) == 0);
	DIR *after = opendir("`+temp+`");
	CHECK(3, after != NULL);
	CHECK(4, entries(before) == 0);
	CHECK(5, entries(after) == 0);
	return 0;
}
`)
	runGuestProgram(t, simulation.Config{InMemory: true}, binary)
}
