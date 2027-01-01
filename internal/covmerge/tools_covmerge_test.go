package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/values-conflict/simulacra/internal/covdir"
)

// toolsArgsEnv, in the environment of a copy of this test binary, makes it run main with the arguments that it holds (one on each line), which is the only way to try a command that ends the process.
const toolsArgsEnv = "COVMERGE_TEST_MAIN_ARGS"

// TestToolsMainHelper is the command of the tests that start this binary again: it is main, with the arguments that the environment has.
func TestToolsMainHelper(t *testing.T) {
	args, ok := os.LookupEnv(toolsArgsEnv)
	if !ok {
		t.Skip("run by another test")
	}
	os.Args = append([]string{"covmerge"}, strings.Split(args, "\n")...)
	main()
	os.Exit(0) // what the process covers is written as it exits, which a test binary that was not asked for a profile does not do at the end of its tests
}

// toolsMain runs the command with args, and says what it printed and with what status.
func toolsMain(t *testing.T, args ...string) (stdout, stderr string, status int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestToolsMainHelper$")
	cmd.Env = covdir.Env(append(os.Environ(), toolsArgsEnv+"="+strings.Join(args, "\n")))
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	switch err := cmd.Run().(type) {
	case nil:
	case *exec.ExitError:
		status = err.ExitCode()
	default:
		t.Fatal(err)
	}
	return out.String(), errs.String(), status
}

// The command reads the legs and the flags that it is given, prints the report, and writes the profile that it is asked for.
func TestToolsMainReportsAndWrites(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "coverage-amd64.out", amd64)
	write(t, dir, "coverage-arm64.out", arm64)
	merged := filepath.Join(t.TempDir(), "merged.out")
	stdout, stderr, status := toolsMain(t, "-o", merged, "-top", "1", "-src", "", "-leg", "a*", dir)
	if status != 0 || stderr != "" {
		t.Fatalf("status %d, and it said %q", status, stderr)
	}
	for _, want := range []string{"## What the legs cover together", "### 2 legs: `amd64`, `arm64`", "Statements that no leg ran: 5 (14.29%)."} {
		if !strings.Contains(stdout, want) {
			t.Errorf("the report does not say %q:\n%s", want, stdout)
		}
	}
	text, err := os.ReadFile(merged)
	if err != nil || !strings.HasPrefix(string(text), "mode: set\n") {
		t.Errorf("the profile is %q, %v", text, err)
	}
	// only the legs that the globs name
	stdout, _, status = toolsMain(t, "-src", "", "-leg", "arm64", "-leg", "nothing", dir)
	if status != 0 || !strings.Contains(stdout, "### 1 leg: `arm64`") {
		t.Errorf("status %d, and the report is:\n%s", status, stdout)
	}
}

// A glob that cannot match is refused as a flag is, where the arguments are read, and a run that fails ends with its reason and the status 1.
func TestToolsMainFails(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "coverage-amd64.out", amd64)
	if stdout, stderr, status := toolsMain(t, "-leg", "[", dir); status != 2 || stdout != "" || !strings.Contains(stderr, "syntax error in pattern") {
		t.Errorf("a glob that is wrong: status %d, said %q and %q", status, stdout, stderr)
	}
	if stdout, stderr, status := toolsMain(t, "-src", "", filepath.Join(dir, "gone")); status != 1 || stdout != "" || !strings.HasPrefix(stderr, "covmerge: ") {
		t.Errorf("a profile that is not there: status %d, said %q and %q", status, stdout, stderr)
	}
}

// What stops a run is said by it, and not left to the caller to find: no profile, a file for the profile of the legs that cannot be made, one that cannot be written to.
func TestToolsRunFails(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	if err := run(&out, "", "", 15, nil, []string{dir}); err == nil || !strings.Contains(err.Error(), "no profile") {
		t.Errorf("a directory with none: %v", err)
	}
	write(t, dir, "coverage-amd64.out", amd64)
	if err := run(&out, filepath.Join(dir, "none", "merged.out"), "", 15, nil, []string{dir}); err == nil {
		t.Error("a profile in a directory that is not there: no error")
	}
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full, which a write fails on")
	}
	if err := run(&out, "/dev/full", "", 15, nil, []string{dir}); err == nil {
		t.Error("a profile that cannot be written: no error")
	}
}

// A profile that has blank lines is read as it is without them, and one that has a line that is too long for any block is an error and not a profile that stops there.
func TestToolsParseBlankAndLongLines(t *testing.T) {
	p, err := parse("x", strings.NewReader("mode: set\n\n"+a+":1.1,2.2 2 1\n\n"))
	if err != nil || len(p.ran) != 1 {
		t.Errorf("a profile with blank lines: %v, %v", p, err)
	}
	if _, err := parse("x", strings.NewReader("mode: set\n"+strings.Repeat("x", 2<<20)+"\n")); err == nil {
		t.Error("a line of two megabytes: no error")
	}
}

// The report's own profile, when it is given as a relative path, cannot be told from the legs' files while the working directory is gone, which is an error and not a guess.
func TestToolsLoadWithNoWorkingDirectory(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "coverage-amd64.out", amd64)
	gone := filepath.Join(t.TempDir(), "gone")
	if err := os.Mkdir(gone, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(gone)
	if err := os.Remove(gone); err != nil {
		t.Skipf("the working directory cannot be removed: %v", err)
	}
	if _, err := os.Getwd(); err == nil {
		t.Skip("a working directory that is gone is still known")
	}
	if _, err := load([]string{dir}, "merged.out", nil); err == nil {
		t.Error("a relative file for the report's profile, with no working directory: no error")
	}
}

// A file that is named like a profile and cannot be opened is an error that names no leg, and a link that leads nowhere is such a file.
func TestToolsLoadOfAFileThatCannotBeOpened(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("nowhere", filepath.Join(dir, "coverage-linked.out")); err != nil {
		t.Fatal(err)
	}
	if _, err := load([]string{dir}, "", nil); err == nil || !strings.Contains(err.Error(), "coverage-linked.out") {
		t.Errorf("a link to nowhere: %v", err)
	}
}

// A leg that builds blocks with no statements in them reaches nothing of nothing, which the report says as 0% and not as a division of zero by zero.
func TestToolsReportOfALegThatHasNoStatements(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "coverage-empty.out", "mode: set\n"+a+":1.1,2.2 0 0\n")
	var out bytes.Buffer
	if err := run(&out, "", "", 15, nil, []string{dir}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "The leg reaches **0.00%** (0 of 0 statements).") {
		t.Errorf("the report:\n%s", out.String())
	}
}

// The leg that reaches the most alone is named where it is not the first, as the one that reaches the least is where it is not the last.
func TestToolsReportNamesTheBestLeg(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "coverage-a.out", arm64)
	write(t, dir, "coverage-b.out", amd64)
	var out bytes.Buffer
	if err := run(&out, "", "", 15, nil, []string{dir}); err != nil {
		t.Fatal(err)
	}
	if want := "one leg alone reaches 77.42% (`a`) to 81.25% (`b`)."; !strings.Contains(out.String(), want) {
		t.Errorf("the report does not say %q:\n%s", want, out.String())
	}
}

// A go.mod that names no module is an error, and a comment on a case of a select is read as one on a case of a switch.
func TestToolsExcuseSources(t *testing.T) {
	profiles, src := t.TempDir(), t.TempDir()
	write(t, profiles, "coverage-a.out", "mode: set\nexample.com/m/x.go:6.3,7.1 1 0\nexample.com/m/x.go:8.3,9.1 1 1\n")
	write(t, src, "go.mod", "go 1.26\n")
	var out bytes.Buffer
	if err := run(&out, "", src, 15, nil, []string{profiles}); err == nil || !strings.Contains(err.Error(), "names no module") {
		t.Errorf("a go.mod with no module: %v", err)
	}
	write(t, src, "go.mod", "module example.com/m\n")
	write(t, src, "x.go", `package m

func f(c chan int) {
	select {
	case <-c: // coverage exception: nothing is sent
		g()
	default: // coverage exception: this one is run
		g()
	}
}
`)
	out.Reset()
	if err := run(&out, "", src, 15, nil, []string{profiles}); !errors.Is(err, errOutOfDate) { // the second comment is on a statement that the leg ran
		t.Fatalf("an excuse for a statement that a leg ran: %v", err)
	}
	for _, want := range []string{
		"Statements that no leg ran: 1 (50.00%).  Excused by a `coverage exception` comment, which says why no test is to run them: 1.  Open: 0 (0.00%).",
		"| `x.go:7` | `a` |",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report does not say %q:\n%s", want, out.String())
		}
	}
}
