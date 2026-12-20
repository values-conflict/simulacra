//go:build linux && !posix_trap

package process_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
)

// tracedByThisProcess lists the live tasks that one of this process's threads is tracing.  A guest that is dead but not yet reaped is not one.
func tracedByThisProcess(t *testing.T) []string {
	t.Helper()
	tracers := map[string]bool{}
	tasks, _ := filepath.Glob("/proc/self/task/*")
	for _, task := range tasks {
		tracers[filepath.Base(task)] = true
	}
	statuses, _ := filepath.Glob("/proc/[0-9]*/status")
	var live []string
	for _, status := range statuses {
		data, err := os.ReadFile(status)
		if err != nil {
			continue // gone
		}
		var tracer, state string
		for _, line := range strings.Split(string(data), "\n") {
			if v, ok := strings.CutPrefix(line, "TracerPid:"); ok {
				tracer = strings.TrimSpace(v)
			}
			if v, ok := strings.CutPrefix(line, "State:"); ok {
				state = strings.TrimSpace(v)
			}
		}
		if _, err := strconv.Atoi(tracer); err == nil && tracers[tracer] && !strings.HasPrefix(state, "Z") {
			live = append(live, fmt.Sprintf("%s (tracer %s, %s)", filepath.Base(filepath.Dir(status)), tracer, state))
		}
	}
	return live
}

// Cancelling a simulation ends it: its guests die, and nothing of it is left running or waiting.  This is the smoke test for the whole path, and it can fail on a goroutine that leaks when the tracer goes.  It cannot reach the worse case, a tracer on the process's main thread where Go parks the thread instead of ending it, because an init function in process_test.go pins the main thread, so that no other goroutine runs there; that case is pinned down deterministically in pkg/ptrace (killing what is left and detaching it, and answering requests to a tracer that is gone).
func TestCancelledSimulationLeavesNothingBehind(t *testing.T) {
	supervisable.Require(t, "/bin/sleep")
	before := runtime.NumGoroutine()
	for i := range 10 {
		// cancelled at different moments in the guest's startup, which is when the tracer is busiest
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(150+3*i)*time.Millisecond)
		rt := supervisor.New(simulation.Config{ReadOnly: true, Environ: os.Environ()})
		if _, err := rt.Run(ctx, "/bin/sleep", "25"); err != nil {
			t.Fatal(err)
		}
		cancel()
		rt.Close()
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		live, extra := tracedByThisProcess(t), runtime.NumGoroutine()-before
		if len(live) == 0 && extra <= 3 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after 10 cancelled simulations: guests still alive under this process's tracers: %v; %d more goroutines than before", live, extra)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
