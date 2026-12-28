// Package supervisable is what the integration tests ask of the host before they run a program under the supervisor: that this build of it can.  A 32-bit build supervises 32-bit programs only (the kernel does not let a 32-bit tracer read the registers of a 64-bit task, so the supervisor refuses a 64-bit image at exec), and the userland of the machine a test runs on, its shell and its C compiler's output, is often 64-bit.  It is the capability that decides, never the environment: a test is skipped when this build cannot supervise the program, and runs when it can.
package supervisable

import (
	"debug/elf"
	"fmt"
	"os/exec"
	"runtime"
	"testing"
)

// Require skips the test unless the program at path (a name is looked up on the PATH) is one this build can supervise: always, for a 64-bit build; an i386 or ARM program for the 32-bit build of that architecture.  A file that is not an ELF program, or is not there, is left for the test to find out about as it would.
func Require(t testing.TB, path string) {
	t.Helper()
	require(t, path, runtime.GOARCH)
}

// require is Require for a build for goarch, which a test can name to see what each 32-bit build does on any host.
func require(t testing.TB, path, goarch string) {
	t.Helper()
	if why := cannotSupervise(path, goarch); why != "" {
		t.Skip(why)
	}
}

// cannotSupervise says why a build for goarch cannot supervise the program at path, or is "" if it can.  The architecture is a parameter so that what each 32-bit build refuses is checked on any host.
func cannotSupervise(path, goarch string) string {
	want := map[string]elf.Machine{"386": elf.EM_386, "arm": elf.EM_ARM}[goarch]
	if want == 0 {
		return ""
	}
	if p, err := exec.LookPath(path); err == nil {
		path = p
	}
	f, err := elf.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close() //nolint:errcheck // read only
	if f.Machine != want && !(want == elf.EM_386 && f.Machine == elf.EM_486) {
		return fmt.Sprintf("%s is a %v program, which this %s build cannot supervise", path, f.Machine, goarch)
	}
	return ""
}
