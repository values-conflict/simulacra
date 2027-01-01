package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The comments are where the code has them: after the brace that opens a block, after the colon of a case, and after a statement, and on a line of their own, where they are prose.  A leg that has the first block run is of no use to the one after it, which a leg runs.
const excusedSource = `package m

func f() error {
	if err := g(); err != nil { // coverage exception: g does not fail
		return err
	}
	h() // coverage exception: it is a stub
	switch {
	case k(): // coverage exception: k is never true
		return nil
	}
	// coverage exception: on a line of its own, this is prose
	return nil // not one
}

func g() error { return nil } // coverage exception: there is no block for it

func k() {
	switch {
	case h(): // coverage exception: nothing is done, and a block of none has nothing to excuse
	}
}
`

// the blocks of that, as Go cuts them: a block starts at the first statement that it has, and the one before it ends at the brace
func excusedBlocks(runsH int) string {
	const x = "example.com/m/x.go:"
	return "mode: set\n" + body() +
		x + "4.2,4.28 1 1\n" +
		x + "5.3,6.1 1 0\n" +
		x + "7.2,8.9 2 " + string(rune('0'+runsH)) + "\n" +
		x + "10.3,11.1 1 0\n" +
		x + "13.2,13.12 1 0\n"
}

// What the comments say is in the report, which is written, with the profile, before the command fails for the comments that are out of date.
func TestReportSaysWhatTheCommentsExcuse(t *testing.T) {
	profiles, src := t.TempDir(), t.TempDir()
	write(t, profiles, "coverage-a.out", excusedBlocks(1))
	write(t, profiles, "coverage-b.out", excusedBlocks(0))
	write(t, src, "go.mod", "module example.com/m\n\ngo 1.26\n")
	write(t, src, "x.go", excusedSource)
	write(t, src, "e.go", "package m\n")

	var out bytes.Buffer
	merged := filepath.Join(t.TempDir(), "merged.out")
	if err := run(&out, merged, src, 15, nil, []string{profiles}); !errors.Is(err, errOutOfDate) || !strings.Contains(err.Error(), "2 of them") {
		t.Errorf("two comments are out of date: %v", err)
	}
	if _, err := os.Stat(merged); err != nil {
		t.Errorf("the profile is written whether comments are out of date or not: %v", err)
	}
	// 26 statements, 23 run (the 20 that they share, and the one before the if, and the two that a runs); of the 3 left, the body of the if and the body of the case are excused, and the last return is not
	for _, want := range []string{
		"Statements that no leg ran: 3 (11.54%).  Excused by a `coverage exception` comment, which says why no test is to run them: 2.  Open: 1 (3.85%).",
		"| File | Open | Excused |",
		"| `x.go` | 1 | 2 |",
		"| `x.go:7` | `a` |",
		"- `x.go:16`",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report does not say %q:\n%s", want, out.String())
		}
	}
	// the ones that are held by a block that no leg ran are the excused, and a comment on a line of its own is nothing, and one on a case that does nothing has nothing to say
	for _, not := range []string{"x.go:4`", "x.go:9`", "x.go:12`", "x.go:13`", "x.go:20`"} {
		if strings.Contains(out.String(), not) {
			t.Errorf("the report lists %s, which is not out of date:\n%s", not, out.String())
		}
	}

	// the same legs with no sources, and the same without a comment that is there
	out.Reset()
	if err := run(&out, "", "", 15, nil, []string{profiles}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Statements that no leg ran: 3 (11.54%).  The files with the most:") || strings.Contains(out.String(), "Excused") {
		t.Errorf("the report without the sources:\n%s", out.String())
	}
}

func TestExcusesNeedTheSources(t *testing.T) {
	profiles, src := t.TempDir(), t.TempDir()
	write(t, profiles, "coverage-a.out", excusedBlocks(1))
	var out bytes.Buffer
	if err := run(&out, "", src, 15, nil, []string{profiles}); err == nil || !strings.Contains(err.Error(), "go.mod") {
		t.Errorf("a directory with no go.mod: %v", err)
	}
	write(t, src, "go.mod", "module example.com/other\n")
	if err := run(&out, "", src, 15, nil, []string{profiles}); err == nil || !strings.Contains(err.Error(), "not a file of the module example.com/other") {
		t.Errorf("a module that is not the profiles': %v", err)
	}
	write(t, src, "go.mod", "module example.com/m\n")
	if err := run(&out, "", src, 15, nil, []string{profiles}); err == nil || !strings.Contains(err.Error(), "e.go") {
		t.Errorf("a source that is not there: %v", err)
	}
	write(t, src, "e.go", "package m\n")
	write(t, src, "x.go", "package m // coverage exception\nfunc (\n")
	if err := run(&out, "", src, 15, nil, []string{profiles}); err == nil {
		t.Error("a source that does not parse: no error")
	}
	write(t, src, "x.go", "package m // coverage exception: not where one goes\n")
	if err := run(&out, "", src, 15, nil, []string{profiles}); !errors.Is(err, errOutOfDate) || !strings.Contains(out.String(), "- `x.go:1`") {
		t.Errorf("a comment that is on no statement: %v\n%s", err, out.String())
	}
}

// A comment that says that a race reaches the code is not out of date when a leg ran it, and is when it is on no statement; the same comment on code that no leg ran excuses it as any does; and the command fails for the others, and for nothing else.
func TestTimingExcuses(t *testing.T) {
	profiles, src := t.TempDir(), t.TempDir()
	write(t, profiles, "coverage-a.out", excusedBlocks(1))
	write(t, profiles, "coverage-b.out", excusedBlocks(0))
	write(t, src, "go.mod", "module example.com/m\n\ngo 1.26\n")
	write(t, src, "e.go", "package m\n")

	// the comment on h, which a leg ran, and the one on the if, which none did, are for races; the one with no statement is prose
	timed := strings.NewReplacer(
		"h() // coverage exception: it is a stub", "h() // coverage exception (timing): a race runs it now and then",
		"err != nil { // coverage exception: g does not fail", "err != nil { // coverage exception (timing): g fails if a task is killed",
		"// coverage exception: there is no block for it", "// there is no block for it",
	).Replace(excusedSource)
	write(t, src, "x.go", timed)
	var out bytes.Buffer
	if err := run(&out, "", src, 15, nil, []string{profiles}); err != nil {
		t.Errorf("no comment is out of date: %v", err)
	}
	for _, want := range []string{"Excused by a `coverage exception` comment, which says why no test is to run them: 2.  Open: 1 (3.85%)."} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report does not say %q:\n%s", want, out.String())
		}
	}
	for _, not := range []string{"x.go:4`", "x.go:7`", "out of date", "so the excuse can go", "excuse nothing"} {
		if strings.Contains(out.String(), not) {
			t.Errorf("the report lists %s, which is not out of date:\n%s", not, out.String())
		}
	}

	// it is the code that a comment is about that makes it of use, whatever the comment says
	out.Reset()
	write(t, src, "x.go", strings.Replace(timed, "// there is no block for it", "// coverage exception (timing): there is no block for it", 1))
	if err := run(&out, "", src, 15, nil, []string{profiles}); !errors.Is(err, errOutOfDate) || !strings.Contains(err.Error(), "1 of them") || !strings.Contains(out.String(), "- `x.go:16`") {
		t.Errorf("a timing comment on no statement: %v\n%s", err, out.String())
	}
}
