package supervisable

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// cliELF writes the header of a 32-bit ELF program for machine to dir/name, which is all that debug/elf reads of a file to say what it is for, and returns its path.
func cliELF(t *testing.T, dir, name string, machine elf.Machine) string {
	t.Helper()
	h := make([]byte, 52)
	copy(h, "\x7fELF")
	h[elf.EI_CLASS] = byte(elf.ELFCLASS32)
	h[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	h[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	le := binary.LittleEndian
	le.PutUint16(h[16:], uint16(elf.ET_EXEC))
	le.PutUint16(h[18:], uint16(machine))
	le.PutUint32(h[20:], uint32(elf.EV_CURRENT))
	le.PutUint16(h[40:], 52) // the size of this header
	le.PutUint16(h[42:], 32) // of a program header
	le.PutUint16(h[46:], 40) // of a section header
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, h, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// A 32-bit build supervises the programs of its own architecture and refuses any other, and a 64-bit build refuses none, whichever architecture is the host's.
func TestCLIWhatEachBuildCanSupervise(t *testing.T) {
	dir := t.TempDir()
	i386 := cliELF(t, dir, "i386", elf.EM_386)
	i486 := cliELF(t, dir, "i486", elf.EM_486)
	arm := cliELF(t, dir, "arm", elf.EM_ARM)
	amd64 := cliELF(t, dir, "amd64", elf.EM_X86_64)
	text := filepath.Join(dir, "script")
	if err := os.WriteFile(text, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")

	tests := []struct {
		goarch string
		path   string
		refuse bool
	}{
		{"386", i386, false},
		{"386", i486, false}, // the same machine, by an older name
		{"386", arm, true},
		{"386", amd64, true},
		{"arm", arm, false},
		{"arm", i386, true},
		{"arm", i486, true}, // the older name is the 386's alone
		{"arm", amd64, true},
		// what is not an ELF program is left for the test to find out about
		{"386", text, false},
		{"arm", missing, false},
		// a 64-bit build supervises anything
		{"amd64", i386, false},
		{"arm64", arm, false},
		{"riscv64", text, false},
	}
	for _, tt := range tests {
		t.Run(tt.goarch+" "+filepath.Base(tt.path), func(t *testing.T) {
			why := cannotSupervise(tt.path, tt.goarch)
			if tt.refuse != (why != "") {
				t.Fatalf("cannotSupervise(%s, %q) = %q, want a refusal: %v", filepath.Base(tt.path), tt.goarch, why, tt.refuse)
			}
			if tt.refuse && (!strings.Contains(why, tt.path) || !strings.Contains(why, tt.goarch)) {
				t.Errorf("the reason %q names neither the program nor the build", why)
			}
		})
	}
}

// A name without a directory is looked up on the PATH, as the shell would, and the program that is found is the one that is judged.
func TestCLIAProgramNamedOnThePathIsJudgedWhereItIs(t *testing.T) {
	dir := t.TempDir()
	cliELF(t, dir, "cli-foreign-program", elf.EM_ARM)
	t.Setenv("PATH", dir)
	why := cannotSupervise("cli-foreign-program", "386")
	if !strings.Contains(why, filepath.Join(dir, "cli-foreign-program")) || !strings.Contains(why, "EM_ARM") {
		t.Errorf("cannotSupervise = %q, want the refusal of the program that the PATH holds", why)
	}
}

// Require leaves the test running for a program that this build can supervise and for a file it has no opinion of.
func TestCLIRequireLetsTheTestRun(t *testing.T) {
	Require(t, filepath.Join(t.TempDir(), "missing"))
	Require(t, os.Args[0]) // this test binary is of the build's own architecture
}

// A test that is asked for a program that its build cannot supervise stops there, skipped, and one that can goes on.
func TestCLIRequireSkipsWhatTheBuildCannotSupervise(t *testing.T) {
	dir := t.TempDir()
	arm := cliELF(t, dir, "arm", elf.EM_ARM)
	for _, tt := range []struct {
		goarch string
		skips  bool
	}{
		{"386", true},
		{"arm", false},
		{"amd64", false},
	} {
		t.Run(tt.goarch, func(t *testing.T) {
			continued := false
			t.Run("test", func(t *testing.T) {
				require(t, arm, tt.goarch)
				continued = true
			})
			if continued == tt.skips {
				t.Errorf("a test of the %s build that asks for an ARM program went on: %v, want %v", tt.goarch, continued, !tt.skips)
			}
		})
	}
}
