//go:build linux

package ptrace

import (
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// A collector whose wait4 is a script: the first call to return an exit for each pid in exits, the next to block until the test is done (as a real one does while children live), and counts every call.
func scriptedCollector(t *testing.T, exits ...int) (c *collector, calls *atomic.Int32) {
	t.Helper()
	calls = new(atomic.Int32)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	c = newCollector()
	c.wait4 = func(pid int, wstatus *syscall.WaitStatus, options int, rusage *syscall.Rusage) (int, error) {
		n := int(calls.Add(1))
		if n <= len(exits) {
			*wstatus = 0 // exited with status 0
			return exits[n-1], nil
		}
		<-release
		return 0, syscall.ECHILD
	}
	return c, calls
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (c *collector) isRunning() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running
}

// Once a simulation's last task is reaped the loop must not wait again, as the next child that appears is not the simulation's: a test's compiler, which lost its exit status to it as "waitid: no child processes".
func TestCollectorDoesNotWaitOnceItsLastTaskIsReaped(t *testing.T) {
	c, calls := scriptedCollector(t, 4242)
	s := &supervisor{stopsReady: make(chan struct{}, 1)}
	c.join()
	c.claim(4242, s)
	select {
	case <-s.stopsReady:
	case <-time.After(3 * time.Second):
		t.Fatal("the exit of the owned task was not delivered")
	}
	c.leave()
	eventually(t, "the loop to finish", func() bool { return !c.isRunning() })
	if n := calls.Load(); n != 1 {
		t.Errorf("wait4 called %d times, want once: the loop waited again after its last task was reaped", n)
	}
	if got := s.takeStops(); len(got) != 1 || got[0].pid != 4242 {
		t.Errorf("delivered %v, want the exit of 4242", got)
	}
}

// Before the first task is claimed there is nothing the simulation could be waiting for, but its stops are kept by the kernel, so the loop starts when the claim comes.
func TestCollectorWaitsForNothingUntilATaskIsClaimed(t *testing.T) {
	c, calls := scriptedCollector(t, 7)
	s := &supervisor{stopsReady: make(chan struct{}, 1)}
	c.join()
	time.Sleep(50 * time.Millisecond)
	if n := calls.Load(); n != 0 {
		t.Fatalf("wait4 called %d times with no task owned", n)
	}
	c.claim(7, s)
	select {
	case <-s.stopsReady:
	case <-time.After(3 * time.Second):
		t.Fatal("the claimed task's stop was not collected")
	}
	c.leave()
	eventually(t, "the loop to finish", func() bool { return !c.isRunning() })
}

// A simulation that leaves with a task still unreaped, as when its guests were just killed, still has that task's exit collected: no zombie is left behind.
func TestCollectorStillReapsTheTasksOfASimulationThatLeft(t *testing.T) {
	c, calls := scriptedCollector(t, 9)
	s := &supervisor{stopsReady: make(chan struct{}, 1)}
	c.join()
	c.claim(9, s)
	c.leave()
	select {
	case <-s.stopsReady:
	case <-time.After(3 * time.Second):
		t.Fatal("the exit of a task owned by a simulation that left was not collected")
	}
	eventually(t, "the loop to finish", func() bool { return !c.isRunning() })
	if n := calls.Load(); n != 1 {
		t.Errorf("wait4 called %d times, want once", n)
	}
}
