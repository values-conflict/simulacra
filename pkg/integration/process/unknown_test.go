//go:build linux && !posix_trap

package process_test

import (
	"bytes"
	"context"
	"log"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
)

// captureLog collects what is logged for the rest of the test.
func captureLog(t *testing.T) *bytes.Buffer {
	logger, writer, flags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(logger)
		log.SetOutput(writer) // which restoring the default logger leaves pointing at ours
		log.SetFlags(flags)
	})
	var buf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	return &buf
}

// unknownCall is a call that nothing classifies yet (getrandom) and that the kernel answers, so that a run that refuses it is seen from the guest's own status.  It stands for the calls that the census of the supervisor has not reached; the guest is static, so that its own start and the loader's are not what is looked at.
const unknownCallGuest = `
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int unclassified(void) {
	char buf[8];
	return syscall(SYS_getrandom, buf, sizeof buf, 0) == (long)sizeof buf ? 0 : 1;
}

int main(int argc, char **argv) {
	prctl(PR_SET_NAME, "named-parent");
	int status = unclassified();
	if (argc > 1) { /* a child of another name, which ends before its parent does */
		pid_t child = fork();
		if (child == 0) {
			prctl(PR_SET_NAME, "named-child");
			_exit(unclassified());
		}
		int st;
		waitpid(child, &st, 0);
	}
	return status;
}
`

// a virtual PID means little once its process has exited, so each line names the program as well
func TestUnknownSyscallsNameTheProgram(t *testing.T) {
	binary := compileCGuest(t, unknownCallGuest, "-static")
	logged := captureLog(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	rt := supervisor.New(simulation.Config{ReadOnly: true, UnknownSyscall: simulation.UnknownSyscallPassthroughLog})
	defer rt.Close()
	result, err := rt.Run(ctx, binary, "with-a-child")
	if err != nil || result.ExitCode != 0 {
		t.Fatalf("Run = %+v, %v", result, err)
	}
	lines := map[string]int{}
	for line := range strings.Lines(logged.String()) {
		if !strings.Contains(line, `msg="unknown syscall"`) {
			continue
		}
		_, after, _ := strings.Cut(line, " comm=")
		name, _, _ := strings.Cut(after, " ")
		lines[name]++
	}
	// the program is "guest" until it names itself, and a line of a task that has no name of its own is the kernel's
	for name := range lines {
		if name != "guest" && name != "named-parent" && name != "named-child" {
			t.Errorf("a line names %q, which is no program that ran:\n%s", name, logged)
		}
	}
	if lines["named-parent"] == 0 || lines["named-child"] == 0 {
		t.Errorf("lines by program = %v, want some for the parent and for the child:\n%s", lines, logged)
	}
}

// the unknown-syscall policy decides whether such a syscall is refused and, separately, whether it is logged
func TestUnknownSyscallPolicy(t *testing.T) {
	tests := []struct {
		name    string
		policy  simulation.UnknownSyscallPolicy
		refused bool
		logged  bool
	}{
		{"passthrough+log", simulation.UnknownSyscallPassthroughLog, false, true},
		{"enosys+log", simulation.UnknownSyscallEnosysLog, true, true},
		{"enosys", simulation.UnknownSyscallEnosys, true, false},
		{"passthrough", simulation.UnknownSyscallPassthrough, false, false},
	}
	binary := compileCGuest(t, unknownCallGuest, "-static")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logged := captureLog(t)
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			rt := supervisor.New(simulation.Config{ReadOnly: true, UnknownSyscall: tt.policy})
			defer rt.Close()
			result, err := rt.Run(ctx, binary)
			if err != nil {
				t.Fatal(err)
			}
			if refused := result.ExitCode != 0; refused != tt.refused {
				t.Errorf("guest exited %d, want refused=%t", result.ExitCode, tt.refused)
			}
			if got := strings.Contains(logged.String(), `msg="unknown syscall"`); got != tt.logged {
				t.Errorf("logged=%t, want %t:\n%s", got, tt.logged, logged)
			}
		})
	}
}
