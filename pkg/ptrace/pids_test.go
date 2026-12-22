//go:build linux

package ptrace

import (
	"math/bits"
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

// The nice limit is 20 - nice compared as the unsigned numbers that they are, so that an unlimited limit allows any value and a limit above what an int of a 32-bit build holds is not a negative one.
func TestNiceWithinLimit(t *testing.T) {
	tests := []struct {
		name  string
		nice  int
		limit uint64
		want  bool
	}{
		{"no limit, no raise", 0, 0, false},
		{"a limit that is the number", -5, 25, true},
		{"one short of it", -6, 25, false},
		{"the lowest value, the highest limit that is a number", -20, 40, true},
		{"a nice value of 19, which any limit but none allows", 19, 1, true},
		{"unlimited allows the lowest", -20, ^uint64(0), true},
		{"a limit of 2^31", -20, 1 << 31, true},
		{"a limit of 2^32", -20, 1 << 32, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := niceWithinLimit(tt.nice, tt.limit); got != tt.want {
				t.Errorf("niceWithinLimit(%d, %d) = %t, want %t", tt.nice, tt.limit, got, tt.want)
			}
		})
	}
}

// An address that a guest gave in a field of 64 bits is the address on a build that has as many bits, and on one that has 32 is none if it has more.
func TestGuestPointer(t *testing.T) {
	if p, ok := guestPointer(0x1000); !ok || p != 0x1000 {
		t.Errorf("guestPointer(0x1000) = %#x, %t", p, ok)
	}
	_, ok := guestPointer(1 << 32)
	if want := bits.UintSize == 64; ok != want {
		t.Errorf("guestPointer(2^32) fits = %t, want %t on a build of %d bits", ok, want, bits.UintSize)
	}
}
