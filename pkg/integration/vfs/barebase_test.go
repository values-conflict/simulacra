//go:build linux && !posix_trap

package vfs_test

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs/inode"
)

// bareGuest changes a directory of the host through the implicit base, the way a bare `simulacra run` has the host's tree: each change is to be answered with ERR (0 when the tree is the run's own to change, EROFS when `--read-only` says it is not).  The guest is the host's own user, who the host's files say that it is.
const bareGuest = cHelpers + `
int main(void) {
	WANT(mkdir(DIR "/made-dir", 0755), ERR);
	int fd = open(DIR "/made", O_CREAT | O_EXCL | O_WRONLY, 0644);
	if (ERR) {
		if (fd != -1 || errno != ERR) { fprintf(stderr, "open = %d (%s), want %s\n", fd, strerror(errno), strerror(ERR)); return 1; }
	} else {
		WANT(fd, 0);
		WANT(write(fd, "new", 3), 0);
		close(fd);
		struct stat st;
		WANT(stat(DIR "/made", &st), 0);
		if (st.st_uid != getuid() || st.st_gid != getgid()) { fprintf(stderr, "owner %d:%d, want %d:%d, the guest's own\n", st.st_uid, st.st_gid, getuid(), getgid()); return 1; }

		/* a user gives its own file the mode it likes, as the host gives it: nothing is pretended of the host's file */
		WANT(chmod(DIR "/made", 0600), 0);
		WANT(stat(DIR "/made", &st), 0);
		if ((st.st_mode & 07777) != 0600) { fprintf(stderr, "mode %o, want 600\n", st.st_mode & 07777); return 1; }
		/* a setuid bit is one that only a record could hold, and the host's file never has it */
		WANT(chmod(DIR "/made", 04755), EPERM);
		WANT(chown(DIR "/made", getuid(), getgid()), 0);
		WANT(chown(DIR "/made", -1, -1), 0);
#ifndef HOST_ROOT
		/* and gives it to no one else, which is the host's to say */
		WANT(chown(DIR "/made", getuid() + 1, -1), EPERM);
#endif
		WANT(link(DIR "/made", DIR "/made-link"), 0);
		WANT(rename(DIR "/made-link", DIR "/made-moved"), 0);

		/* a file that is setuid on the host keeps the bit through a chmod that leaves it (chmod g+w), a chmod that takes it takes it, and one that is not is never given it */
		WANT(stat(DIR "/suid", &st), 0);
		if ((st.st_mode & 07777) != 04755) { fprintf(stderr, "the host's setuid file is %o, want 4755\n", st.st_mode & 07777); return 1; }
		WANT(chmod(DIR "/suid", 04775), 0);
		WANT(stat(DIR "/suid", &st), 0);
		if ((st.st_mode & 07777) != 04775) { fprintf(stderr, "mode %o after a chmod that keeps the setuid bit, want 4775\n", st.st_mode & 07777); return 1; }
		WANT(chmod(DIR "/suid", 0775), 0);
		WANT(chmod(DIR "/suid", 04775), EPERM);
	}
	WANT(unlink(DIR "/gone"), ERR);
	return 0;
}
`

// A bare run (no --root, no layer over the host's tree) has the host's own files as its tree, which it changes unless it is read-only: --read-only is what makes the difference, and a layer over the tree (--overlay, --in-memory) is the other way to keep the host's files as they are.  Nothing is pretended of them: the guest is the host's own user, and an owner, a mode and a time are the host's to give or to refuse.
func TestBareRunChangesTheHostUnlessReadOnly(t *testing.T) {
	for _, tt := range []struct {
		name     string
		readOnly bool
	}{{"read-write", false}, {"read-only", true}} {
		t.Run(tt.name, func(t *testing.T) {
			dir := reachable(t, t.TempDir())
			if err := os.WriteFile(filepath.Join(dir, "gone"), []byte("g"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "suid"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(dir, "suid"), 0o755|os.ModeSetuid); err != nil { // made so by the host's user, as the host lets it
				t.Fatal(err)
			}
			errno := "0"
			if tt.readOnly {
				errno = "EROFS"
			}
			flags := []string{"-static", "-no-pie", `-DDIR=` + strconv.Quote(dir), "-DERR=" + errno}
			if os.Geteuid() == 0 {
				flags = append(flags, "-DHOST_ROOT=1") // a root that gives a file away is the host's to allow
			}
			binary := filepath.Join(reachable(t, t.TempDir()), "guest")
			compileC(t, t.TempDir(), binary, bareGuest, flags...)
			runGuestProgram(t, simulation.Config{ReadOnly: tt.readOnly, VirtualUID: uint32(os.Geteuid()), VirtualGID: uint32(os.Getegid())}, binary)

			_, goneErr := os.Lstat(filepath.Join(dir, "gone"))
			made, madeErr := os.ReadFile(filepath.Join(dir, "made"))
			_, dirErr := os.Stat(filepath.Join(dir, "made-dir"))
			if tt.readOnly {
				if goneErr != nil || madeErr == nil || dirErr == nil {
					t.Errorf("--read-only: the host's directory changed (gone: %v, made: %v, made-dir: %v)", goneErr, madeErr, dirErr)
				}
			} else {
				if goneErr == nil || madeErr != nil || string(made) != "new" || dirErr != nil {
					t.Errorf("the host's directory is as it was (gone: %v, made: %q %v, made-dir: %v), want the guest's changes", goneErr, made, madeErr, dirErr)
				}
				if fi, err := os.Stat(filepath.Join(dir, "made")); err != nil || fi.Mode().Perm() != 0o600 {
					t.Errorf("the host's file is %v, %v, want the mode 0600 that the guest gave it, on the host's own file", fi, err)
				}
				if fi, err := os.Stat(filepath.Join(dir, "suid")); err != nil || fi.Mode() != 0o775 {
					t.Errorf("the host's suid is %v, %v, want 0775, the setuid bit taken by the guest and not given back", fi, err)
				}
				if _, err := os.Lstat(filepath.Join(dir, "made-moved")); err != nil {
					t.Errorf("the host's directory has no made-moved: %v", err)
				}
			}
			if _, err := os.Lstat(inode.PathOf(dir)); err == nil {
				t.Error("a Residual was written in the host's directory, which the host's own files are not a place to keep one")
			}
		})
	}
}
