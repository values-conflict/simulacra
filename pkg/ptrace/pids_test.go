//go:build linux

package ptrace

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// a mapping left behind by an exited child must never lead to a process that merely has its old host PID
func TestTargetTaskAfterExit(t *testing.T) {
	tests := []struct {
		name    string
		command []string
		exited  bool // the process behind the host PID is a zombie
		parent  int  // host PID the simulation knows as supervised
		want    bool
	}{
		{"zombie of a supervised parent", []string{"true"}, true, os.Getpid(), true},
		{"zombie of a stranger", []string{"true"}, true, 1234567, false},
		{"recycled by a running process", []string{"sleep", "30"}, false, os.Getpid(), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command(tt.command[0], tt.command[1:]...)
			if err := cmd.Start(); err != nil {
				t.Skipf("cannot start %s: %v", tt.command[0], err)
			}
			t.Cleanup(func() {
				cmd.Process.Signal(syscall.SIGKILL) //nolint:errcheck // may be gone
				cmd.Wait()                          //nolint:errcheck // killed or already exited
			})
			if tt.exited {
				time.Sleep(200 * time.Millisecond) // not waited for: stays a zombie
			}

			sim, parent := newTestProc(t, tt.parent)
			child := simulation.NewChildProcess(cmd.Process.Pid, parent, 2, 0)
			sim.AddProcess(cmd.Process.Pid, child)
			sim.RemoveProcess(cmd.Process.Pid, child, syscall.Rusage{})

			s := &supervisor{sim: sim}
			if _, ok := s.targetTask(2); ok != tt.want {
				t.Errorf("targetTask = %v, want %v", ok, tt.want)
			}
		})
	}
}
