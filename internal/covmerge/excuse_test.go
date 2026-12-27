package main

import (
	"bytes"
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

func TestReportSaysWhatTheCommentsExcuse(t *testing.T) {
	profiles, src := t.TempDir(), t.TempDir()
	write(t, profiles, "coverage-a.out", excusedBlocks(1))
	write(t, profiles, "coverage-b.out", excusedBlocks(0))
	write(t, src, "go.mod", "module example.com/m\n\ngo 1.26\n")
	write(t, src, "x.go", excusedSource)
	write(t, src, "e.go", "package m\n")

	var out bytes.Buffer
	if err := run(&out, "", src, 15, nil, []string{profiles}); err != nil {
		t.Fatal(err)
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
	if err := run(&out, "", src, 15, nil, []string{profiles}); err != nil || !strings.Contains(out.String(), "- `x.go:1`") {
		t.Errorf("a comment that is on no statement: %v\n%s", err, out.String())
	}
}
