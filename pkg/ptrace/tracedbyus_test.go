//go:build linux

package ptrace

import (
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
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

// A table that holds an ID that is no guest's, as one did when the message of an exit event was taken for the ID of a new task, must not have the process that has it signalled: only a task that this supervisor traces is.
func TestASignalIsNotSentToATaskThatIsNotTraced(t *testing.T) {
	bystander := exec.Command("sleep", "30")
	if err := bystander.Start(); err != nil {
		t.Skipf("cannot start a task: %v", err)
	}
	defer func() {
		bystander.Process.Kill() //nolint:errcheck // a scratch task
		bystander.Wait()         //nolint:errcheck // which ends with the signal
	}()
	pid := bystander.Process.Pid
	if err := signalTraced(pid, syscall.SIGKILL); err != syscall.ESRCH {
		t.Errorf("a signal to a task that is not traced: %v", err)
	}
	(&supervisor{}).killGuest(pid)
	if err := syscall.Kill(pid, 0); err != nil {
		t.Errorf("a task that is not traced was killed as a guest: %v", err)
	}
}

// The message of a stop is the ID of a new task only at the events that make one.
func TestOnlyAForkEventMakesATask(t *testing.T) {
	for _, event := range []int{unix.PTRACE_EVENT_FORK, unix.PTRACE_EVENT_VFORK, unix.PTRACE_EVENT_CLONE} {
		if !isForkEvent(event) {
			t.Errorf("event %d makes a task, and is refused", event)
		}
	}
	for _, event := range []int{0, unix.PTRACE_EVENT_EXEC, unix.PTRACE_EVENT_VFORK_DONE, unix.PTRACE_EVENT_EXIT, unix.PTRACE_EVENT_SECCOMP, unix.PTRACE_EVENT_STOP} {
		if isForkEvent(event) {
			t.Errorf("event %d makes no task, and is taken for one that does", event)
		}
	}
}
