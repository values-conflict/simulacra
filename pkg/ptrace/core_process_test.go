//go:build linux

package ptrace

import (
	"fmt"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A task is taken for another's only where its status says so: a status that does not say who traces it, or says it in words that are not an ID, is one that the supervisor cannot tell anything from, and it lets the task through (as it does for one that is gone), where a task with no tracer, or one that a thread outside this process traces, is refused.
func TestCoreTracerIsOurs(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status string
		want   bool
	}{
		{"a thread of this process", fmt.Sprintf("Name:\tx\nTracerPid:\t%d\nUid:\t0\n", unix.Gettid()), true},
		{"no tracer", "Name:\tx\nTracerPid:\t0\n", false},
		{"a thread of no task of this process", fmt.Sprintf("Name:\tx\nTracerPid:\t%d\n", coreGoneTask), false},
		{"a tracer that is not an ID", "Name:\tx\nTracerPid:\tsomeone\n", true},
		{"no line for the tracer", "Name:\tx\nTgid:\t7\n", true},
		{"nothing", "", true},
	} {
		if got := tracerIsOurs(tt.status); got != tt.want {
			t.Errorf("%s: tracerIsOurs = %t, want %t", tt.name, got, tt.want)
		}
	}
}

// A task that clones itself and is killed leaves a group whose other threads are looked at for the ones that nothing has a record of: of this process's own threads, none is traced, so none is taken, and the thread that asked is left out.
func TestCoreAdoptOrphansLeavesTasksThatAreNotTraced(t *testing.T) {
	s := &supervisor{}
	s.adoptOrphans(unix.Gettid())
	n := 0
	s.orphans.Range(func(_, _ any) bool { n++; return true })
	if n != 0 {
		t.Errorf("%d threads of an untraced process were taken for orphans", n)
	}
}

// A task that stops, is waited for, and that nothing claims is looked at for being one of this supervisor's, and is let alone if it is not: the task that the strays are told of here is the test's own.
func TestCoreAdoptStraysLeavesATaskThatIsNotOurs(t *testing.T) {
	pid := unix.Getpid()
	waits.mu.Lock()
	waits.unclaimed[pid] = []stop{{pid: pid, wstatus: 0x137f}} // stopped by SIGSTOP
	waits.firstSeen[pid] = time.Now().Add(-time.Hour)
	waits.mu.Unlock()
	t.Cleanup(func() {
		waits.mu.Lock()
		delete(waits.unclaimed, pid)
		delete(waits.firstSeen, pid)
		waits.mu.Unlock()
	})

	s := &supervisor{tracerTID: unix.Gettid()}
	s.adoptStrays()

	if _, adopted := s.orphans.Load(pid); adopted {
		t.Error("a task that nothing traces was adopted")
	}
	waits.mu.Lock()
	defer waits.mu.Unlock()
	if _, still := waits.owners[pid]; still {
		t.Error("a task that nothing traces was claimed")
	}
}
