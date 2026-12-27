package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	a = "example.com/m/a.go"
	b = "example.com/m/sub/b_amd64.go"
	c = "example.com/m/sub/b_arm64.go"
	d = "example.com/m/sub/d.go"
)

// what both legs build and run, which is most of what a build has, where the blocks that a build for another architecture has of its own are a few in a hundred
func body() string {
	var s strings.Builder
	for i := 1; i <= 20; i++ {
		fmt.Fprintf(&s, "example.com/m/e.go:%d.1,%d.9 1 1\n", i, i)
	}
	return s.String()
}

// Two legs for two architectures, which build the same a.go, d.go and e.go and a file of their own each, where each runs what the other does not in a.go, and neither runs d.go.
var (
	amd64 = "mode: atomic\n" + a + ":1.1,2.2 2 5\n" + a + ":3.1,4.2 1 0\n" + b + ":1.1,2.2 4 1\n" + d + ":1.1,2.2 5 0\n" + body()
	arm64 = "mode: atomic\n" + a + ":1.1,2.2 2 0\n" + a + ":3.1,4.2 1 1\n" + c + ":1.1,2.2 3 1\n" + d + ":1.1,2.2 5 0\n" + body()
	// the blocks of another version of Go: the same code, cut another way
	newer = "mode: atomic\n" + a + ":1.1,4.2 3 1\n" + d + ":1.1,2.2 5 0\n" + d + ":3.1,4.2 2 1\n"
)

func write(t *testing.T, dir, file, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, file)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParse(t *testing.T) {
	p, err := parse("amd64", strings.NewReader(amd64))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.ran) != 24 || !p.ran[block{a + ":1.1,2.2", 2}] || p.ran[block{a + ":3.1,4.2", 1}] {
		t.Errorf("blocks = %v", p.ran)
	}
	// a block that a profile lists twice ran if either ran
	p, err = parse("twice", strings.NewReader("mode: set\n"+a+":1.1,2.2 2 0\n"+a+":1.1,2.2 2 1\n"))
	if err != nil || len(p.ran) != 1 || !p.ran[block{a + ":1.1,2.2", 2}] {
		t.Errorf("a block listed twice: %v, %v", p, err)
	}
	for name, text := range map[string]string{
		"empty":             "",
		"no mode":           a + ":1.1,2.2 2 1\n",
		"too few fields":    "mode: set\n" + a + ":1.1,2.2 2\n",
		"statements":        "mode: set\n" + a + ":1.1,2.2 two 1\n",
		"negative":          "mode: set\n" + a + ":1.1,2.2 -2 1\n",
		"count":             "mode: set\n" + a + ":1.1,2.2 2 many\n",
		"no position":       "mode: set\n" + a + " 2 1\n",
		"a broken position": "mode: set\n" + a + ":1.1 2 1\n",
	} {
		if _, err := parse("x", strings.NewReader(text)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestTogether(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "coverage-amd64.out", amd64)
	write(t, dir, "coverage-arm64.out", arm64)
	merged := filepath.Join(dir, "merged.out")

	var out bytes.Buffer
	if err := run(&out, merged, "", 15, nil, []string{dir}); err != nil {
		t.Fatal(err)
	}
	// amd64 builds 32 statements and runs 26, arm64 builds 31 and runs 24; of the 35 that there are, the 5 of d.go that neither runs are left, and 30 are run
	for _, want := range []string{
		"### 2 legs: `amd64`, `arm64`",
		"Together they reach **85.71%** (30 of 35 statements); one leg alone reaches 77.42% (`arm64`) to 81.25% (`amd64`).",
		"| `.` | 23 | 100.00% | 95.65% |",
		"| `sub` | 12 | 58.33% | 44.44% |",
		"Statements that no leg ran: 5 (14.29%).",
		"| `sub/d.go` | 5 |",
		"| `amd64` | 4 | 2 |",
		"| `arm64` | 3 | 1 |",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report does not say %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "and 0 more") {
		t.Errorf("the report counts files that it lists as left out:\n%s", out.String())
	}

	// the profile reads as one, the same as what was reported
	text, err := os.ReadFile(merged)
	if err != nil {
		t.Fatal(err)
	}
	p, err := parse("merged", bytes.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	ran, stmts := 0, 0
	for blk, did := range p.ran {
		stmts += blk.stmts
		if did {
			ran += blk.stmts
		}
	}
	if !strings.HasPrefix(string(text), "mode: set\n") || stmts != 35 || ran != 30 {
		t.Errorf("the profile has %d of %d statements run:\n%s", ran, stmts, text)
	}
	// in the order of the file, where a line 10 is after a line 9
	if !strings.Contains(string(text), "e.go:9.1,9.9 1 1\nexample.com/m/e.go:10.1,10.9 1 1\n") {
		t.Errorf("the blocks of a file are not in order:\n%s", text)
	}

	// run again, the profile that it wrote is not a leg
	out.Reset()
	if err := run(&out, merged, "", 15, nil, []string{dir}); err != nil || !strings.Contains(out.String(), "### 2 legs") {
		t.Errorf("a second run: %v\n%s", err, out.String())
	}
}

func TestOnlyTheLegsThatAreNamed(t *testing.T) {
	dir := t.TempDir()
	// where the download puts each in a directory of its own, as where it puts them in one
	write(t, dir, "coverage-amd64.out/coverage-amd64.out", amd64)
	write(t, dir, "coverage-arm64.out", arm64)
	write(t, dir, "coverage-newer.out", newer)
	write(t, dir, "coverage-amd64.html", "<html>")

	var out bytes.Buffer
	if err := run(&out, "", "", 15, []string{"amd*", "arm64"}, []string{dir}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "### 2 legs: `amd64`, `arm64`") {
		t.Errorf("the legs are not those named:\n%s", out.String())
	}

	// a leg that another version of Go built is an error that names it, and not a leg that is left out
	out.Reset()
	err := run(&out, "", "", 15, nil, []string{dir})
	if err == nil || !strings.Contains(err.Error(), `"newer"`) || !strings.Contains(err.Error(), "same version of Go") {
		t.Errorf("run with a leg of another version of Go: %v", err)
	}
	if err := run(&out, "", "", 15, []string{"newer"}, []string{dir}); err != nil || !strings.Contains(out.String(), "### 1 leg: `newer`") || !strings.Contains(out.String(), "The leg reaches") {
		t.Errorf("run with the one leg: %v\n%s", err, out.String())
	}
}

func TestLoadFails(t *testing.T) {
	dir := t.TempDir()
	if _, err := load([]string{dir}, "", nil); err == nil || !strings.Contains(err.Error(), "no profile") {
		t.Errorf("a directory with none: %v", err)
	}
	if _, err := load([]string{filepath.Join(dir, "gone")}, "", nil); err == nil {
		t.Error("a path that is not there: no error")
	}
	write(t, dir, "coverage-amd64.out", amd64)
	if _, err := load([]string{dir}, "", []string{"nothing"}); err == nil || !strings.Contains(err.Error(), "no profile") {
		t.Errorf("a leg that is not there: %v", err)
	}
	write(t, dir, "one/coverage-amd64.out", amd64)
	if _, err := load([]string{dir}, "", nil); err == nil || !strings.Contains(err.Error(), `"amd64"`) {
		t.Errorf("two of one leg: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(dir, "one")); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "coverage-broken.out", "mode: set\nnot a block\n")
	if _, err := load([]string{dir}, "", nil); err == nil || !strings.Contains(err.Error(), "coverage-broken.out") {
		t.Errorf("a profile that cannot be read: %v", err)
	}
	// a file that is named is read whatever it is called
	if ps, err := load([]string{filepath.Join(dir, "coverage-amd64.out")}, "", nil); err != nil || len(ps) != 1 || ps[0].leg != "amd64" {
		t.Errorf("a file that is named: %v, %v", ps, err)
	}
}

func TestReportListsTheFilesWithTheMost(t *testing.T) {
	var text strings.Builder
	text.WriteString("mode: set\n")
	for i, n := range []int{9, 7, 5, 3} {
		text.WriteString("example.com/m/f" + string(rune('a'+i)) + ".go:1.1,2.2 " + string(rune('0'+n)) + " 0\n")
	}
	dir := t.TempDir()
	write(t, dir, "coverage-x.out", text.String())
	var out bytes.Buffer
	if err := run(&out, "", "", 2, nil, []string{dir}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Statements that no leg ran: 24 (100.00%).", "| `fa.go` | 9 |", "| `fb.go` | 7 |", "and 8 more in 2 other files."} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report does not say %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "`fc.go`") || strings.Contains(out.String(), "Where a leg stands alone") {
		t.Errorf("the report lists what it was told not to, or a leg that is alone in its set:\n%s", out.String())
	}
}
