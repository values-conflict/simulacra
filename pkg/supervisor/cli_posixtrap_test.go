//go:build linux && posix_trap

package supervisor

import (
	"context"
	"strings"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// The posix_trap frontend runs nothing yet, and says so to whatever asks it to, instead of looking as though a guest ran.
func TestCLIPosixTrapFrontendSaysItRunsNothing(t *testing.T) {
	rt := New(simulation.Config{ReadOnly: true})
	defer rt.Close()
	for name, run := range map[string]func() (*simulation.RunResult, error){
		"Run":               func() (*simulation.RunResult, error) { return rt.Run(context.Background(), "/bin/true") },
		"RunRegisteredFunc": func() (*simulation.RunResult, error) { return rt.RunRegisteredFunc(context.Background(), cliSucceeds) },
	} {
		res, err := run()
		if err == nil || res != nil || !strings.Contains(err.Error(), "not yet implemented") {
			t.Errorf("%s = %v, %v, want no result and the frontend's refusal", name, res, err)
		}
	}
}
