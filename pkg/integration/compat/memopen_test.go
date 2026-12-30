//go:build linux && !posix_trap

package compat

import (
	"context"
	_ "embed"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/internal/covdir"
)

//go:embed testdata/memopen_nofile.c
var memopenNofileSource string

// The supervisor keeps a descriptor for each file of a tree that it has given a guest, and needs three more at the time it gives one, so the guest's own opens are refused when the supervisor's limit is reached: each by the call of the hand-over that has no descriptor to be made with (the accept, the open of the file's description, the listening socket, the file's own descriptor), and the guest is not given a descriptor that nothing was sent to.
func TestMemopenSupervisorWithNoDescriptorLeft(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh to set the supervisor's limit with")
	}
	dir := t.TempDir()
	program := build(t, dir, "memopen_nofile", commonSource+memopenNofileSource)
	command := simulacraCommand(t, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	// the limit is the shell's, hard as well as soft, so that the supervisor cannot raise it
	args := []string{"-c", `ulimit -n 64 && exec "$0" "$@"`, command, "run", "--unknown-syscall=passthrough", "--read-only", "--tmpfs-backend=builtin", "--tmpfs=/mnt", program, "/mnt"}
	cmd := exec.CommandContext(ctx, "sh", args...)
	cmd.Env = covdir.Env(append(os.Environ(), "SIMULACRA_TMPFS_BACKEND=builtin"))
	got, err := run(ctx, cmd)
	if err != nil {
		t.Fatal(err)
	}
	if got.ExitCode != 0 {
		t.Fatalf("the program failed: exit %d\n%s\n%s", got.ExitCode, got.Stdout, got.Stderr)
	}
	// which call of the hand-over each refusal falls on shifts by one between machines: each call that follows the first refusal is refused for want of a descriptor (`EIO`, or `EMFILE` where the hand-over finds none for the guest's own) or is one that still fitted, and what the refusals leave behind is exact
	said := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(got.Stdout), "\n") {
		label, result, _ := strings.Cut(line, ": ")
		said[label] = result
	}
	if said["make-until-one-is-refused"] != "EIO" {
		t.Errorf("make-until-one-is-refused: %q, want EIO\n%s", said["make-until-one-is-refused"], got.Stdout)
	}
	for _, label := range []string{"open-1", "make-1", "open-2", "make-2", "open-3", "make-3", "make-4"} {
		if result := said[label]; result != "ok" && result != "EIO" && result != "EMFILE" {
			t.Errorf("%s: %q, want ok, EIO or EMFILE\n%s", label, result, got.Stdout)
		}
	}
	for label, want := range map[string]string{"standard-input-kept": "ok", "lowest-descriptor": "3", "open-after": "3", "make-after": "3"} {
		if said[label] != want {
			t.Errorf("%s: %q, want %q\n%s", label, said[label], want, got.Stdout)
		}
	}
	for _, say := range []string{"accept", "open the file", "cannot listen for the descriptors of in-memory files"} {
		if !strings.Contains(got.Stderr, say) {
			t.Errorf("the supervisor did not log the refusal that %q is from:\n%s", say, got.Stderr)
		}
	}
}
