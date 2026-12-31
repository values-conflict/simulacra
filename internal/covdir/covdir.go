// Package covdir is for the tests that start a process that is built to collect coverage (the test binary again, or the command built from this tree), so that what it covers is counted where the run collects the rest.  go test puts GOCOVERDIR in the environment of a test as the name of a directory of its own, which it merges into its own report and into nothing else, and gives the directory that the run asked for (`-args -test.gocoverdir`) only as a flag.
package covdir

import (
	"flag"
	"strings"
)

// Dir is the directory that the run collects coverage in, or "" if it collects none.
func Dir() string {
	if f := flag.Lookup("test.gocoverdir"); f != nil {
		return f.Value.String()
	}
	return "" // coverage exception: the flag is a test binary's, and nothing but a test binary collects coverage
}

// Env is env with GOCOVERDIR the directory of the run, where there is one, in place of what it said.
func Env(env []string) []string {
	dir := Dir()
	if dir == "" {
		return env
	}
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, "GOCOVERDIR=") {
			out = append(out, kv)
		}
	}
	return append(out, "GOCOVERDIR="+dir)
}
