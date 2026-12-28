package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/values-conflict/simulacra/internal/covdir"
)

// asPtraceRun, in the environment of a copy of this test binary, makes it behave as the command: the command has no flag for a test to give it, and what it does at its start is what is tried.
const asPtraceRun = "SIMULACRA_TEST_AS_PTRACE_RUN"

func TestMain(m *testing.M) {
	if os.Getenv(asPtraceRun) != "" {
		os.Unsetenv(asPtraceRun)
		main()
		return
	}
	os.Exit(m.Run())
}

// A command line that the command cannot use ends with 125, as the startup errors of simulacra itself do, and says so: nothing to run, and a program that cannot be run (one that is not there, or a frontend that runs nothing yet).
func TestCLIPtraceRunStartupErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no program", nil, "usage: simulacra-ptrace-run BINARY [ARGS...]"},
		{"a program that cannot be run", []string{"/no/such/program"}, "simulacra-ptrace-run: "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			cmd := exec.CommandContext(t.Context(), os.Args[0], tt.args...)
			cmd.Env = covdir.Env(append(os.Environ(), asPtraceRun+"=1"))
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Run(); err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) {
					t.Fatal(err)
				}
			}
			if got := cmd.ProcessState.ExitCode(); got != 125 {
				t.Errorf("exit status %d, want 125\nstderr: %s", got, &stderr)
			}
			if !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("stderr %q, want it to say %q", &stderr, tt.want)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout %q, want nothing", &stdout)
			}
		})
	}
}
