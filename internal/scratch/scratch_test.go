package scratch

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/internal/covdir"
)

// noMounts is a host with no mounts, whose unmount is not to be called.
func noMounts(t *testing.T) host {
	t.Helper()
	return host{
		mounts:  func() ([]string, error) { return nil, nil },
		unmount: func(target string) error { t.Errorf("unmount of %s", target); return nil },
	}
}

// supervisorDir makes a directory as a supervisor does: simulacra-ID in parent, locked.
func supervisorDir(t *testing.T, parent string) (dir string, release func()) {
	t.Helper()
	dir, err := os.MkdirTemp(parent, Prefix)
	if err != nil {
		t.Fatal(err)
	}
	release, err = Hold(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir, release
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// A directory that a guest gave a mode that its owner cannot use is still taken away.
func TestRemoveTreeTakesAwayWhatAGuestLockedUp(t *testing.T) {
	root := filepath.Join(t.TempDir(), "simulacra-x")
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a", "b", "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc", filepath.Join(root, "a", "link")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Join(root, "a", "b"), filepath.Join(root, "a")} {
		if err := os.Chmod(d, 0o000); err != nil {
			t.Fatal(err)
		}
	}
	if err := RemoveTree(root); err != nil {
		t.Fatal(err)
	}
	if exists(root) {
		t.Error("the tree is still there")
	}
	if _, err := os.Stat("/etc/passwd"); err != nil {
		t.Errorf("what the link named is gone: %v", err)
	}
}

// The directory of a supervisor that has let go of its lock, which is what the end of its process does, is taken away with all that is in it, and the directory of one that has not is left as it is.
func TestSweepTakesAwayTheDirectoriesOfSupervisorsThatAreGone(t *testing.T) {
	parent := t.TempDir()
	gone, release := supervisorDir(t, parent)
	alive, _ := supervisorDir(t, parent)
	for _, d := range []string{gone, alive} {
		if err := os.MkdirAll(filepath.Join(d, "mnt-1", "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "mnt-1", "sub", "f"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(gone, "mnt-1", "sub"), 0); err != nil {
		t.Fatal(err)
	}
	release()
	sweep(parent, noMounts(t))
	if exists(gone) {
		t.Error("the directory of a supervisor that is gone is still there")
	}
	if !exists(filepath.Join(alive, "mnt-1", "sub", "f")) {
		t.Error("the directory of a supervisor that is alive was taken away")
	}
}

// What is not certain to be a supervisor's, and gone, is never taken: a directory that has no lock, one whose lock was made and not yet held, one that is another's by name, mode or kind, and a link to a directory that would be.
func TestSweepTakesNothingThatIsNotSurelyAbandoned(t *testing.T) {
	parent := t.TempDir()
	mk := func(name string, mode os.FileMode, lock *string) string {
		d := filepath.Join(parent, name)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if lock != nil {
			if err := os.WriteFile(filepath.Join(d, lockName), []byte(*lock), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(d, mode); err != nil {
			t.Fatal(err)
		}
		return d
	}
	str := func(s string) *string { return &s }
	kept := []string{
		mk(Prefix+"no-lock", 0o700, nil),
		mk(Prefix+"not-yet-held", 0o700, str("")),
		mk(Prefix+"other-content", 0o700, str("someone else's file\n")),
		mk(Prefix+"open-mode", 0o755, str(held)),
		mk("other-"+Prefix+"name", 0o700, str(held)),
		mk("target", 0o700, str(held)),
	}
	if err := os.Symlink("target", filepath.Join(parent, Prefix+"link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, Prefix+"file"), []byte(held), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(parent, Prefix+"lock-is-a-link"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(kept[5], lockName), filepath.Join(parent, Prefix+"lock-is-a-link", lockName)); err != nil {
		t.Fatal(err)
	}
	kept = append(kept, filepath.Join(parent, Prefix+"link"), filepath.Join(parent, Prefix+"file"), filepath.Join(parent, Prefix+"lock-is-a-link"))
	sweep(parent, noMounts(t))
	for _, p := range kept {
		if !exists(p) {
			t.Errorf("%s was taken away", filepath.Base(p))
		}
	}
	if !exists(filepath.Join(kept[5], lockName)) {
		t.Error("what a link pointed at was taken away")
	}
}

// What is mounted on or below the directory of a supervisor that is gone is unmounted before the directory is, the deepest first, and what is mounted elsewhere, or on a directory that has only the same beginning, is left.
func TestSweepUnmountsBeforeItRemoves(t *testing.T) {
	parent := t.TempDir()
	dir, release := supervisorDir(t, parent)
	if err := os.Mkdir(filepath.Join(dir, "mnt-1"), 0o700); err != nil {
		t.Fatal(err)
	}
	release()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	h := host{
		mounts: func() ([]string, error) {
			return []string{"/", real + "/mnt-1", real + "/mnt-1/inner", real + "x/mnt-1", "/elsewhere", real}, nil
		},
		unmount: func(target string) error {
			if !exists(dir) {
				t.Errorf("%s was unmounted after its directory was removed", target)
			}
			got = append(got, target)
			if strings.HasSuffix(target, "/inner") {
				return errors.New("busy") // the others are still tried, and the directory is still removed
			}
			return nil
		},
	}
	sweep(parent, h)
	want := []string{real + "/mnt-1/inner", real + "/mnt-1", real}
	if !slices.Equal(got, want) {
		t.Errorf("unmounted %q, want %q", got, want)
	}
	if exists(dir) {
		t.Error("the directory is still there")
	}
}

// A mount table that cannot be read is no reason to leave a directory that is surely abandoned.
func TestSweepWithNoMountTable(t *testing.T) {
	parent := t.TempDir()
	dir, release := supervisorDir(t, parent)
	release()
	sweep(parent, host{
		mounts:  func() ([]string, error) { return nil, errors.New("no /proc") },
		unmount: func(string) error { t.Error("unmount"); return nil },
	})
	if exists(dir) {
		t.Error("the directory is still there")
	}
}

// A parent that is not there, or cannot be read, is nothing to sweep.
func TestSweepOfNoDirectory(t *testing.T) {
	sweep(filepath.Join(t.TempDir(), "none"), noMounts(t))
}

// Sweep looks in a directory once for a process, so that a supervisor that makes a mount for each tmpfs does not read a temporary directory of a hundred thousand names each time.
func TestSweepLooksOnceForEachDirectory(t *testing.T) {
	parent := t.TempDir()
	first, release := supervisorDir(t, parent)
	release()
	Sweep(parent)
	if exists(first) {
		t.Fatal("the first sweep left a directory that is abandoned")
	}
	second, release := supervisorDir(t, parent)
	release()
	Sweep(parent)
	if !exists(second) {
		t.Error("a second sweep of the same directory looked again")
	}
}

// The kernel lets go of the lock when the process that has it is killed, which is the whole of what this relies on: a directory whose supervisor is killed is taken away, and one whose supervisor is running is not.
func TestHoldIsLetGoOfWhenTheProcessIsKilled(t *testing.T) {
	parent := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHoldHelper$")
	cmd.Env = covdir.Env(append(os.Environ(), "SCRATCH_HELPER_PARENT="+parent))
	if _, err := cmd.StdinPipe(); err != nil { // the helper waits for it to close, which is when this process is gone too
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() }) //nolint:errcheck // already ended, or not worth the error
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatalf("the helper said nothing: %v", err)
	}
	dir := strings.TrimSpace(line)
	if !strings.HasPrefix(filepath.Base(dir), Prefix) {
		t.Fatalf("the helper said %q", line)
	}
	sweep(parent, noMounts(t))
	if !exists(dir) {
		t.Fatal("the directory of a supervisor that is running was taken away")
	}
	if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	cmd.Wait() //nolint:errcheck // killed
	sweep(parent, noMounts(t))
	if exists(dir) {
		t.Error("the directory of a supervisor that was killed is still there")
	}
}

// TestHoldHelper is the supervisor of TestHoldIsLetGoOfWhenTheProcessIsKilled: it makes a directory, holds it, says where, and waits to be killed.
func TestHoldHelper(t *testing.T) {
	parent := os.Getenv("SCRATCH_HELPER_PARENT")
	if parent == "" {
		t.Skip("run by another test")
	}
	dir, err := os.MkdirTemp(parent, Prefix)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Hold(dir); err != nil {
		t.Fatal(err)
	}
	os.Stdout.WriteString(dir + "\n") //nolint:errcheck // the test reads it
	io.Copy(io.Discard, os.Stdin)     //nolint:errcheck // until the test kills this process
}

// A program that the supervisor runs does not have the lock, so that a guest that outlives its supervisor does not keep the directory from being taken away.
func TestHoldIsNotInheritedByAProgram(t *testing.T) {
	parent := t.TempDir()
	dir, release := supervisorDir(t, parent)
	cmd := exec.Command("/bin/sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skipf("no program to run: %v", err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() }) //nolint:errcheck // killed
	release()
	sweep(parent, noMounts(t))
	if exists(dir) {
		t.Error("a program that was started while the lock was held has it")
	}
}

// A lock is one that no other has, and a directory that is not there has none to hold.
func TestHoldFailures(t *testing.T) {
	dir := t.TempDir()
	release, err := Hold(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, err := Hold(dir); err == nil {
		t.Error("a directory that has a lock was given another")
	}
	if _, err := Hold(filepath.Join(dir, "none")); err == nil {
		t.Error("a directory that is not there was held")
	}
}

func TestMountPoints(t *testing.T) {
	table := strings.Join([]string{
		`22 1 0:21 / / rw,relatime shared:1 - ext4 /dev/sda1 rw`,
		`40 22 0:35 / /tmp/simulacra-1/mnt-1 rw,nosuid,nodev - tmpfs tmpfs rw,size=1k`,
		`41 22 0:36 / /tmp/with\040space/a\134b\011c rw - tmpfs tmpfs rw`,
		`bad line`,
		``,
	}, "\n")
	want := []string{"/", "/tmp/simulacra-1/mnt-1", "/tmp/with space/a\\b\tc"}
	if got := mountPoints([]byte(table)); !reflect.DeepEqual(got, want) {
		t.Errorf("mountPoints = %q, want %q", got, want)
	}
	for in, want := range map[string]string{
		`plain`:    `plain`,
		`a\`:       `a\`,
		`a\04`:     `a\04`,
		`a\0zz`:    `a\0zz`,
		`a\777b`:   `a\777b`, // not a byte
		`\040\040`: `  `,
	} {
		if got := unescape(in); got != want {
			t.Errorf("unescape(%q) = %q, want %q", in, got, want)
		}
	}
}

// What a supervisor holds is its own, by what the kernel calls it: a link to it, or a name that goes through one, is the same directory, and the directory is its own no longer once it lets go.
func TestOwnIsTheDirectoriesThatAreHeld(t *testing.T) {
	parent := t.TempDir()
	dir, release := supervisorDir(t, parent)
	other := filepath.Join(parent, "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	own := func(path string) bool {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return Own(info)
	}
	if !own(dir) || !own(link) {
		t.Error("a directory that is held is not its own, or is not by another name")
	}
	if own(other) || own(parent) {
		t.Error("a directory that is not held is its own")
	}
	if info, err := os.Stat(filepath.Join(dir, lockName)); err != nil || Own(info) {
		t.Errorf("a file in it is its own: %v", err)
	}
	release()
	release()
	if own(dir) {
		t.Error("a directory that is let go of is its own")
	}
}

// A directory that has a supervisor's own in it is one that the supervisor lists, and so is one that it is to make one in: a listing that was begun before the directory was made is then the supervisor's too.
func TestHoldsIsTheDirectoriesThatHaveOneOrMayHave(t *testing.T) {
	parent := t.TempDir()
	dir, release := supervisorDir(t, parent)
	other := filepath.Join(parent, "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	holds := func(path string) bool {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return Holds(info)
	}
	if !holds(parent) {
		t.Error("the directory that a held directory is in does not hold it")
	}
	if holds(dir) || holds(other) || holds(filepath.Join(dir, lockName)) {
		t.Error("a directory that has none in it, or a file, holds one")
	}
	release()
	if holds(parent) {
		t.Error("a directory that has had one in it holds it still")
	}
	Expect(filepath.Join(parent, "none")) // nothing to make one in
	Expect(filepath.Join(dir, lockName))  // a file is no directory
	if holds(other) {
		t.Error("a directory that nothing was said of holds one")
	}
	Expect(other)
	if !holds(other) {
		t.Error("a directory that one may be made in does not hold it")
	}
}

// A file that has no device and inode to be known by (one that a layer makes up) is no directory of the supervisor's, whatever it says it is.
func TestOwnAndHoldsAreNotOfAFileWithNoIdentity(t *testing.T) {
	if Own(made{}) || Holds(made{}) {
		t.Error("a file that is no file of the host is the supervisor's")
	}
}

// made is a directory that is not of the host: its Sys is not a stat.
type made struct{ fs.FileInfo }

func (made) IsDir() bool { return true }
func (made) Sys() any    { return nil }
