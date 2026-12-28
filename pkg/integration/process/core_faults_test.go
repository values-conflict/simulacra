//go:build linux && !posix_trap

package process_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/internal/fault"
	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
)

// coreNoTasksLeft waits for the end of every task that this process traces, which the end of a run is for.
func coreNoTasksLeft(t *testing.T, what string) {
	t.Helper()
	var left []string
	for range 100 {
		if left = tracedTasks(); len(left) == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s, with tasks left:\n%s", what, strings.Join(left, "\n"))
}

// The goroutine that makes the requests of the kernel is the one that cannot be allowed to bring the process down with it: a panic in it ends the run with an error that says so, and the guests that it was tracing are gone with it, where a panic that was not recovered would take the embedder's whole process, and all the other runs in it, down.
func TestCoreTracerThatPanicsEndsTheRunWithAnError(t *testing.T) {
	supervisable.Require(t, "/bin/sh")
	var asked atomic.Int64
	defer fault.Use(func(p fault.Point, pid int, op uintptr) error {
		if p == fault.Ptrace && asked.Add(1) == 40 { // some way into the run of a guest that is still going
			panic("a request that the supervisor was not made for")
		}
		return nil
	})()
	rt := supervisor.New(simulation.Config{ReadOnly: true, UnknownSyscall: simulation.UnknownSyscallPassthrough})
	defer rt.Close()

	type ended struct {
		result *simulation.RunResult
		err    error
	}
	done := make(chan ended, 1)
	go func() {
		result, err := rt.Run(context.Background(), "/bin/sh", "-c", "sleep 30")
		done <- ended{result, err}
	}()
	select {
	case e := <-done:
		if !errors.Is(e.err, simulation.ErrSupervisorCrashed) || !strings.Contains(e.err.Error(), "a request that the supervisor was not made for") {
			t.Errorf("Run = %+v, %v; want an error of the crash that says what it was", e.result, e.err)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("the run does not end:\n%s", goroutines())
	}
	coreNoTasksLeft(t, "the run ended")
}

// A request that the kernel does not answer, for a reason that is not the task's being gone (a register set that it will not give, an option that it will not take), is not one that a guest can be waited for through, and the run is to end with the guest gone, and not wait for a task that the supervisor has not looked at.  No kernel that has what the supervisor needs fails these, but a host that refuses one (for want of a privilege, or of a request) is one that the run ends on.  Each kind of request is failed, at six of its occurrences spread over the run (the first, the middle, and so on: see spread), with an error that is not ESRCH, in a run of a guest that makes the threads, files and processes that the requests are for.  The resumes (PTRACE_SYSCALL, PTRACE_CONT) are left out: the kernel fails them for a task that is gone, which the sweep of the requests that fail with a task killed has covered.
func TestCoreRequestsOfOneKindThatFailEndTheRun(t *testing.T) {
	if testing.Short() {
		t.Skip("a run for each kind of request and each of its first occurrences")
	}
	binary := compileCGuest(t, sweepGuests[0].source, "-static")
	kinds := []struct {
		name string
		op   uintptr
	}{
		{"PTRACE_SETOPTIONS", unix.PTRACE_SETOPTIONS},
		{"PTRACE_GETEVENTMSG", unix.PTRACE_GETEVENTMSG},
		{"PTRACE_GETSIGINFO", unix.PTRACE_GETSIGINFO},
		{"PTRACE_GETSIGMASK", unix.PTRACE_GETSIGMASK},
		{"PTRACE_SETSIGMASK", unix.PTRACE_SETSIGMASK},
		{"PTRACE_GET_SYSCALL_INFO", unix.PTRACE_GET_SYSCALL_INFO},
		{"PTRACE_GETREGS", unix.PTRACE_GETREGS},
		{"PTRACE_SETREGS", unix.PTRACE_SETREGS},
		{"PTRACE_GETREGSET", unix.PTRACE_GETREGSET},
		{"PTRACE_SETREGSET", unix.PTRACE_SETREGSET},
	}

	var mu sync.Mutex
	seen := map[uintptr]int{} // how many requests of each kind the run has made
	var failOp uintptr
	var failAt int
	var failed atomic.Int64
	defer fault.Use(func(p fault.Point, pid int, op uintptr) error {
		if p != fault.Ptrace {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		seen[op]++
		if op == failOp && seen[op] == failAt {
			failed.Add(1)
			return syscall.EIO
		}
		return nil
	})()

	// run is a run in which the occurrence at of the requests of kind op fails (none, if op is 0)
	run := func(op uintptr, at int) {
		mu.Lock()
		clear(seen)
		failOp, failAt = op, at
		mu.Unlock()
		failed.Store(0)
		cfg := tmpfsConfig()
		cfg.Ulimits = []simulation.UlimitEntry{{Resource: simulation.RLIMIT_CORE}} // a guest that is run with its registers refused may crash, and leave a file of it in the directory of the test
		rt := supervisor.New(cfg)
		defer rt.Close()
		done := make(chan error, 1)
		go func() {
			_, err := rt.Run(context.Background(), binary)
			done <- err
		}()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Fatalf("the run with occurrence %d of request %d failing does not end:\n%s", at, op, goroutines())
		}
	}

	run(0, 0)
	mu.Lock()
	counts := maps.Clone(seen)
	mu.Unlock()
	for _, kind := range kinds {
		for _, at := range spread(int64(counts[kind.op]))[:min(counts[kind.op], 6)] {
			run(kind.op, int(at))
			if failed.Load() == 0 {
				t.Errorf("occurrence %d of %s was not reached by the run", at, kind.name)
			}
			coreNoTasksLeft(t, fmt.Sprintf("the run with occurrence %d of %s failing ended", at, kind.name))
		}
	}
}
