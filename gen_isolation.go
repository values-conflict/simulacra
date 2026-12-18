//go:build ignore

// gen_isolation writes ISOLATION.md from the `// ISOLATION:` comments of the code, and fails if one of them is missing a part or cites an invariant that DESIGN.md does not have (internal/isolation).  Run as `go generate .`, from the root of the module.

package main

import (
	"fmt"
	"os"

	"github.com/values-conflict/simulacra/internal/isolation"
)

func main() {
	design, err := os.ReadFile("DESIGN.md")
	if err != nil {
		fatal(err)
	}
	refs, err := isolation.References(design)
	if err != nil {
		fatal(err)
	}
	entries, problems := isolation.Scan(".", refs)
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, "gen_isolation:", p)
		}
		os.Exit(1)
	}
	if err := os.WriteFile("ISOLATION.md", isolation.Render(entries), 0o644); err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "gen_isolation:", err)
	os.Exit(1)
}
