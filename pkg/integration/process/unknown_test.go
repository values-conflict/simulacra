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

	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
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

// a virtual PID means little once its process has exited, so each line names the program as well
func TestUnknownSyscallsNameTheProgram(t *testing.T) {
	supervisable.Require(t, "/bin/sh")
	logged := captureLog(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	rt := newRT()
	defer rt.Close()
	// the trailing command keeps the shell from replacing itself with the first
	result, err := rt.Run(ctx, "/bin/sh", "-c", "/bin/true; :")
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
	if len(lines) != 2 || lines["sh"] == 0 || lines["true"] == 0 {
		t.Errorf("lines by program = %v, want some for sh and for true and none for any other:\n%s", lines, logged)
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
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			supervisable.Require(t, "/bin/true")
			logged := captureLog(t)
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			rt := supervisor.New(simulation.Config{ReadOnly: true, UnknownSyscall: tt.policy})
			defer rt.Close()
			// a dynamically linked program, whose loader needs syscalls nothing has classified yet
			result, err := rt.Run(ctx, "/bin/true")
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
