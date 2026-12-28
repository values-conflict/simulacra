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
	want := strings.Join([]string{
		"make-until-one-is-refused: EIO",
		"open-1: EIO",
		"make-1: EIO",
		"open-2: EIO",
		"make-2: EIO",
		"open-3: EIO",
		"make-3: EMFILE",
		"make-4: EMFILE",
		"standard-input-kept: ok",
		"lowest-descriptor: 3",
		"open-after: 3",
		"make-after: 3",
		"",
	}, "\n")
	if got.Stdout != want {
		t.Errorf("the program printed\n%s\nwant\n%s", got.Stdout, want)
	}
	for _, say := range []string{"accept", "open the file", "cannot listen for the descriptors of in-memory files"} {
		if !strings.Contains(got.Stderr, say) {
			t.Errorf("the supervisor did not log the refusal that %q is from:\n%s", say, got.Stderr)
		}
	}
}
