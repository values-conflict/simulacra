package main

import (
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// residual=on (or true) asks a bind mount to keep what the guest pretends of its files in the Residual that the mount holds, as the other two values ask for one that is read only and for none.
func TestCLIMountResidualOn(t *testing.T) {
	dir := t.TempDir()
	for _, value := range []string{"on", "true"} {
		ms, err := parseMountFlag("type=bind,src=" + dir + ",dst=/b,residual=" + value)
		if err != nil {
			t.Fatalf("residual=%s: %v", value, err)
		}
		if ms.Residual != simulation.ResidualModeOn {
			t.Errorf("residual=%s gave %v, want on", value, ms.Residual)
		}
	}
}
