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
			logged := captureLog(t)
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			rt := supervisor.New(simulation.Config{UnknownSyscall: tt.policy})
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
