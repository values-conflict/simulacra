//go:build linux

package ptrace

import (
	"errors"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// What the tracer leaves alive when it stops is killed explicitly, because PTRACE_O_EXITKILL only fires when the tracer's OS thread exits, and Go does not let a locked goroutine take the main thread with it.
func TestKillRemainingGuestsKillsWhatTheTracerLeaves(t *testing.T) {
	// a guest is traced from the moment it is made, by the thread that started it, which stays this one
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd := exec.Command("/bin/sleep", "30")
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		t.Skip("no /bin/sleep:", err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() }) //nolint:errcheck
	sim, _ := newTestProc(t, cmd.Process.Pid)

	(&supervisor{sim: sim}).killRemainingGuests()

	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	select {
	case <-waited:
		if sig := cmd.ProcessState.Sys().(syscall.WaitStatus).Signal(); sig != syscall.SIGKILL {
			t.Errorf("guest ended with signal %v, want SIGKILL", sig)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the guest is still alive")
	}
}

// A goroutine asking a tracer that is gone for a ptrace call is told so, whether the tracer went before the request was taken or after: nothing will ever answer, and waiting for it would leak the goroutine.
func TestPtraceRequestToAGoneTracerIsESRCH(t *testing.T) {
	for name, queue := range map[string]int{
		"before the request is taken": 0, // no buffer, and no one to receive
		"after it was taken":          1, // buffered, and never answered
	} {
		t.Run(name, func(t *testing.T) {
			s := &supervisor{ptraceReqCh: make(chan ptraceReq, queue), runnerDone: make(chan struct{})}
			done := make(chan error, 1)
			go func() { done <- s.ptraceSyscall(1, 0) }()
			select {
			case err := <-done:
				t.Fatalf("returned %v while the tracer was still running", err)
			case <-time.After(50 * time.Millisecond):
			}
			close(s.runnerDone)
			select {
			case err := <-done:
				if !errors.Is(err, syscall.ESRCH) {
					t.Errorf("err = %v, want ESRCH", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("still waiting for a tracer that is gone")
			}
		})
	}
}

// A guest that dies while it is traced with PTRACE_O_TRACEEXIT stops at its exit event and stays there until its tracer continues or detaches it.  When the tracer's thread is one that never exits (Go parks the process's main thread instead of ending it), only an explicit detach lets the killed guest go.  The goroutine here is that tracer: it keeps its thread alive until the test is done, and does the cleanup on it, as runTPtrace does.
func TestKillRemainingGuestsReleasesAGuestStoppedAtItsExit(t *testing.T) {
	type outcome struct {
		pid int
		err error
	}
	started := make(chan outcome, 1)
	finished := make(chan error, 1)
	release := make(chan struct{})
	go func() {
		runtime.LockOSThread() // and never unlock: this thread outlives the cleanup, as a parked main thread does
		cmd := exec.Command("/bin/sleep", "30")
		cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
		if err := cmd.Start(); err != nil {
			started <- outcome{err: err}
			return
		}
		pid := cmd.Process.Pid
		var ws syscall.WaitStatus
		if _, err := syscall.Wait4(pid, &ws, syscall.WALL, nil); err != nil { // the stop at its exec
			started <- outcome{pid: pid, err: err}
			return
		}
		if err := unix.PtraceSetOptions(pid, unix.PTRACE_O_TRACEEXIT); err != nil {
			started <- outcome{pid: pid, err: err}
			return
		}
		if err := unix.PtraceCont(pid, 0); err != nil {
			started <- outcome{pid: pid, err: err}
			return
		}
		sim, err := simulation.NewSimulation(simulation.Config{ReadOnly: true})
		if err != nil {
			started <- outcome{pid: pid, err: err}
			return
		}
		sim.AddProcess(pid, simulation.NewProcess(pid, pid, 1, sim.RootPIDNS, &simulation.SharedRlimits{}, &simulation.SharedCreds{}))
		started <- outcome{pid: pid}

		(&supervisor{sim: sim}).killRemainingGuests()

		// the guest is dead and reaped, or it never will be: any thread may reap it
		deadline := time.Now().Add(5 * time.Second)
		for {
			if wpid, err := syscall.Wait4(pid, &ws, syscall.WALL|syscall.WNOHANG, nil); err == nil && wpid == pid && (ws.Exited() || ws.Signaled()) {
				finished <- nil
				break
			}
			if time.Now().After(deadline) {
				finished <- errors.New("the killed guest is still wedged at its exit event")
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		<-release
	}()

	got := <-started
	if got.pid != 0 {
		t.Cleanup(func() { syscall.Kill(got.pid, syscall.SIGKILL) }) //nolint:errcheck // already gone is fine
	}
	if got.err != nil {
		t.Skip("cannot set up a traced guest here:", got.err)
	}
	err := <-finished
	close(release)
	if err != nil {
		t.Error(err)
	}
}
