package supervisor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/values-conflict/simulacra/internal/covdir"
	"github.com/values-conflict/simulacra/pkg/simulation"
)

func TestMain(m *testing.M) {
	Bootstrap()
	os.Exit(m.Run())
}

var (
	cliSucceeds = RegisterFunc("cli-succeeds", func() error {
		fmt.Println("cli-succeeds ran")
		return nil
	})
	cliFails = RegisterFunc("cli-fails", func() error {
		return errors.New("it did not work")
	})
)

// dispatched runs this test binary with _SIMULACRA_FUNC set to name, as a guest that is a registered function is run, and returns how it ended and what it wrote: Bootstrap, which TestMain calls first, takes it from there.
func dispatched(t *testing.T, name string) (status int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^$")
	cmd.Env = covdir.Env(append(os.Environ(), "_SIMULACRA_FUNC="+name))
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), out.String(), errOut.String()
}

// A process that is started with _SIMULACRA_FUNC runs the function of that name instead of what the binary does, and ends with its status: 0 if it returned nil, 1 and the error if it did not, and 125 for a name that nothing registered.
func TestCLIBootstrapRunsTheRegisteredFunction(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		stdout     string
		stderr     string
		stderrWant string
	}{
		{string(cliSucceeds), 0, "cli-succeeds ran\n", "", ""},
		{string(cliFails), 1, "", "", `simulacra func "cli-fails": it did not work`},
		{"cli-not-registered", 125, "", "", `simulacra: unknown func "cli-not-registered"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, stdout, stderr := dispatched(t, tt.name)
			if status != tt.status {
				t.Errorf("exit status %d, want %d\nstderr: %s", status, tt.status, stderr)
			}
			if stdout != tt.stdout {
				t.Errorf("stdout %q, want %q", stdout, tt.stdout)
			}
			if !strings.Contains(stderr, tt.stderrWant) || tt.stderrWant == "" && stderr != "" {
				t.Errorf("stderr %q, want %q", stderr, tt.stderrWant)
			}
		})
	}
}

// A name that is registered twice would have the second function run in place of the first in every process that dispatches by name, so it is refused where it is made.
func TestCLIRegisterFuncRefusesADuplicateName(t *testing.T) {
	defer func() {
		r := recover()
		if s, _ := r.(string); !strings.Contains(s, `duplicate RegisterFunc name "cli-succeeds"`) {
			t.Errorf("recovered %v, want a panic that names the duplicate", r)
		}
	}()
	RegisterFunc(string(cliSucceeds), func() error { return nil })
}

// A run that cannot make its simulation is not started, whichever way it is asked for, and says why.
func TestCLIRunRegisteredFuncStopsWhereTheSimulationCannotBeMade(t *testing.T) {
	rt := New(simulation.Config{CgroupMode: simulation.CgroupVirtual})
	defer rt.Close()
	if res, err := rt.RunRegisteredFunc(context.Background(), cliSucceeds); err == nil || res != nil || !strings.Contains(err.Error(), "CgroupVirtual") {
		t.Errorf("RunRegisteredFunc = %v, %v, want no result and the refusal of CgroupVirtual", res, err)
	}
	if res, err := rt.Run(context.Background(), "/bin/true"); err == nil || res != nil || !strings.Contains(err.Error(), "CgroupVirtual") {
		t.Errorf("Run = %v, %v, want no result and the refusal of CgroupVirtual", res, err)
	}
}
