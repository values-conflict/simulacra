//go:build linux

package ptrace

import (
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
)

// A task that no one traces is not a child that an event can have made, and one that this process traces is; one that is gone, or that cannot be told, is let through, since a child may be gone before it is looked at.
func TestTracedByUs(t *testing.T) {
	if tracedByUs(1) {
		t.Error("init is taken for a task that this process traces")
	}
	if tracedByUs(os.Getpid()) {
		t.Error("this process is taken for a task that it traces itself")
	}
	if !tracedByUs(1 << 30) {
		t.Error("a task that is not there is refused")
	}

	// a task is traced by the thread that started it with Ptrace set, which has to be the one that waits for it
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd := exec.Command("sleep", "30")
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start a traced task: %v", err)
	}
	defer func() {
		cmd.Process.Kill() //nolint:errcheck // a scratch task
		cmd.Wait()         //nolint:errcheck // which ends with the signal
	}()
	if !tracedByUs(cmd.Process.Pid) {
		t.Error("a task that a thread of this process traces is refused")
	}
}
