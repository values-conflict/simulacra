package isolation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const design = `intro
### The Isolation Invariant

- **Hostname/domainname** (` + "`sethostname`" + `) -- shared.
- **` + "`/proc/sys/net/*`" + `**, **` + "`/proc/sys/kernel/*`" + `** -- sysctl.
- **Loop devices**: always virtual
  **This isolation gap is policy-dependent:** not an entry.
not a list item **Bold**

### Progressive enhancement security model
- **Outside** -- not in the section.
`

func TestReferences(t *testing.T) {
	refs, err := References([]byte(design))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"the isolation invariant", "the supervisor file access rule", "Hostname/domainname", "/proc/sys/net/*", "/proc/sys/kernel/*", "Loop devices"}
	if strings.Join(refs, "|") != strings.Join(want, "|") {
		t.Errorf("References = %q, want %q", refs, want)
	}
	if _, err := References([]byte("nothing")); err == nil {
		t.Error("a design with no such section is not an error")
	}
	if _, err := References([]byte("### The Isolation Invariant\nno entries\n")); err == nil {
		t.Error("a section with no entries is not an error")
	}
}

func write(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestScanAndRender(t *testing.T) {
	root := t.TempDir()
	write(t, root, "b/b.go", "package b\n\nfunc (s *S) Method() {\n\t// ISOLATION: read of /proc for one process.\n\t// Checked against: the supervisor file access rule -- the path is built\n\t// from an ID.\n\t// Safe because: nothing is modified.\n\t_ = 1\n}\n\ntype S struct{}\n")
	write(t, root, "a/a.go", "package a\n\n// ISOLATION: a signal 0.\n// Checked against: The isolation invariant -- nothing is delivered.\n// Safe because: it does nothing.\nfunc F() {}\n\n// ISOLATION: a hostname.\n// Checked against: \"Hostname/domainname\" in the table.\n// Safe because: it is read, not set.\nfunc G() {}\n")
	write(t, root, "a/a_test.go", "package a\n\n// ISOLATION: in a test, which is not read.\nfunc T() {}\n")
	write(t, root, ".hidden/h.go", "package h\n\n// ISOLATION: in a hidden directory.\nfunc H() {}\n")
	write(t, root, "d/d.go", "package d\n\ntype G[T any] struct{}\n\nfunc (g G[T]) M() {\n\t// ISOLATION: a generic receiver.\n\t// Checked against: the isolation invariant\n\t// Safe because: it is.\n\t_ = 1\n\t// ISOLATION: a second one in the same function.\n\t// Checked against: the isolation invariant -- again.\n\t// Safe because: it is.\n}\n\ntype P[K comparable, V any] struct{}\n\nfunc (p *P[K, V]) N() {\n\t// ISOLATION: two type parameters.\n\t// Checked against: the isolation invariant -- two.\n\t// Safe because: it is.\n}\n\n// ISOLATION: after every function.\n// Checked against: the isolation invariant -- the end.\n// Safe because: it is.\n")
	write(t, root, "c/prose.go", "package c\n\n// The ISOLATION: comments of the code say things.\nfunc P() {}\n")
	refs, _ := References([]byte(design))
	entries, problems := Scan(root, refs)
	if len(problems) != 0 {
		t.Fatalf("problems: %v", problems)
	}
	if len(entries) != 7 {
		t.Fatalf("%d entries, want 7: %+v", len(entries), entries)
	}
	got := string(Render(entries))
	for _, want := range []string{
		"7 places.",
		"- `d/d.go`, `P.N`: two type parameters.",
		"a generic receiver.\n  - Safe because: it is.\n\n- `d/d.go`, `G.M`: a second one in the same function.",
		"- `d/d.go`, `G.M`: a generic receiver.\n  - Safe because: it is.",
		"- `d/d.go`: after every function.\n  - Checked: the end.",
		"## Hostname/domainname\n\n- `a/a.go`, `G`: a hostname.",
		"## the isolation invariant\n\n- `a/a.go`, `F`: a signal 0.\n  - Checked: nothing is delivered.",
		"## the supervisor file access rule\n\n- `b/b.go`, `S.Method`: read of /proc for one process.\n  - Checked: the path is built from an ID.\n  - Safe because: nothing is modified.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the index lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "hidden") || strings.Contains(got, "in a test") {
		t.Errorf("the index has what it should not:\n%s", got)
	}
	if again := string(Render(entries)); again != got {
		t.Error("the index is not the same twice")
	}
}

func TestScanProblems(t *testing.T) {
	refs, _ := References([]byte(design))
	for name, src := range map[string]string{
		"no check":    "// ISOLATION: x.\n// Safe because: y.\n",
		"no safe":     "// ISOLATION: x.\n// Checked against: the isolation invariant -- y.\n",
		"no what":     "// ISOLATION:\n// Checked against: the isolation invariant -- y.\n// Safe because: z.\n",
		"bad ref":     "// ISOLATION: x.\n// Checked against: an invention -- y.\n// Safe because: z.\n",
		"field twice": "// ISOLATION: x.\n// Safe because: a.\n// Safe because: b.\n// Checked against: the isolation invariant.\n",
		"empty ref":   "// ISOLATION: x.\n// Checked against:\n// Safe because: z.\n",
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, "p.go", "package p\n\n"+src+"func F() {}\n")
			entries, problems := Scan(root, refs)
			if len(problems) != 1 || len(entries) != 0 {
				t.Fatalf("entries %v, problems %v: want one problem", entries, problems)
			}
			if !strings.Contains(problems[0].Error(), "p.go:3") {
				t.Errorf("the problem does not say where it is: %v", problems[0])
			}
		})
	}
	if _, problems := Scan(t.TempDir()+"/nowhere", refs); len(problems) == 0 {
		t.Error("a root that is not there is not a problem")
	}
	root := t.TempDir()
	write(t, root, "broken.go", "package p\nfunc (")
	if _, problems := Scan(root, refs); len(problems) == 0 {
		t.Error("a file that does not parse is not a problem")
	}
}
