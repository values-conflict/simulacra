package covdir

import (
	"flag"
	"slices"
	"testing"
)

func TestEnv(t *testing.T) {
	f := flag.Lookup("test.gocoverdir")
	if f == nil {
		t.Fatal("a test binary has no -test.gocoverdir")
	}
	old := f.Value.String()
	defer f.Value.Set(old) //nolint:errcheck // a flag of the test's own

	env := []string{"A=1", "GOCOVERDIR=/tmp/go-build/gocoverdir", "B=2"}
	f.Value.Set("") //nolint:errcheck // as above
	if got := Env(env); !slices.Equal(got, env) || Dir() != "" {
		t.Errorf("with no directory asked for, Env = %v and Dir = %q, want %v and none", got, Dir(), env)
	}
	f.Value.Set("/collected") //nolint:errcheck // as above
	if got, want := Env(env), []string{"A=1", "B=2", "GOCOVERDIR=/collected"}; !slices.Equal(got, want) || Dir() != "/collected" {
		t.Errorf("Env = %v and Dir = %q, want %v and /collected", got, Dir(), want)
	}
	if got, want := Env([]string{"A=1"}), []string{"A=1", "GOCOVERDIR=/collected"}; !slices.Equal(got, want) {
		t.Errorf("Env with none to replace = %v, want %v", got, want)
	}
}
