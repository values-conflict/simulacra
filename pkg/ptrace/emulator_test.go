//go:build linux

package ptrace

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// header is the least of an ELF header that says what an emulator is chosen by.
func header(class elf.Class, data elf.Data, typ elf.Type, machine elf.Machine, flags uint32) []byte {
	b := make([]byte, 64)
	copy(b, elf.ELFMAG)
	b[elf.EI_CLASS], b[elf.EI_DATA] = byte(class), byte(data)
	var bo binary.ByteOrder = binary.LittleEndian
	if data == elf.ELFDATA2MSB {
		bo = binary.BigEndian
	}
	bo.PutUint16(b[16:], uint16(typ))
	bo.PutUint16(b[18:], uint16(machine))
	if class == elf.ELFCLASS32 {
		bo.PutUint32(b[36:], flags)
	} else {
		bo.PutUint32(b[48:], flags)
	}
	return b
}

// What an emulator is chosen by is read from the header by the byte order it says, and only for a program the kernel would run if it could: an executable or shared object, of a machine that is not the supervised architecture's own.
func TestEmulable(t *testing.T) {
	foreign := elf.EM_S390
	tests := []struct {
		name string
		head []byte
		want *machine
	}{
		{"big-endian 64-bit", header(elf.ELFCLASS64, elf.ELFDATA2MSB, elf.ET_EXEC, foreign, 0), &machine{foreign, elf.ELFCLASS64, elf.ELFDATA2MSB, 0}},
		{"little-endian 32-bit, with flags", header(elf.ELFCLASS32, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_MIPS, 0x20), &machine{elf.EM_MIPS, elf.ELFCLASS32, elf.ELFDATA2LSB, 0x20}},
		{"a relocatable file is no program", header(elf.ELFCLASS64, elf.ELFDATA2MSB, elf.ET_REL, foreign, 0), nil},
		{"a core file is no program", header(elf.ELFCLASS64, elf.ELFDATA2MSB, elf.ET_CORE, foreign, 0), nil},
		{"no word size", header(0, elf.ELFDATA2LSB, elf.ET_EXEC, foreign, 0), nil},
		{"no byte order", header(elf.ELFCLASS64, 0, elf.ET_EXEC, foreign, 0), nil},
		{"the supervised architecture's own", header(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_EXEC, nativeMachine, 0), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := emulable(tt.head)
			switch {
			case tt.want == nil && got != nil, tt.want != nil && (got == nil || *got != *tt.want):
				t.Errorf("emulable = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// parseImage gives the emulator's key for a program of another architecture, and leaves the loader of the program, which is the emulator's to find, unread.
func TestParseImageOfAForeignProgram(t *testing.T) {
	file := append(header(elf.ELFCLASS64, elf.ELFDATA2MSB, elf.ET_EXEC, elf.EM_S390, 0), make([]byte, 64)...)
	got, errno := parseImage(bytesReaderAt(file))
	if errno != 0 || got.native || got.interp != "" || got.emu == nil || got.emu.machine != elf.EM_S390 {
		t.Errorf("parseImage = %+v, %v; want a program with no loader of its own and the machine for an emulator", got, errno)
	}
}

type bytesReaderAt []byte

func (b bytesReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(b)) {
		return 0, os.ErrNotExist
	}
	return copy(p, b[off:]), nil
}

// The names are qemu-user's, and a machine's word size, byte order and (for MIPS) ABI each select a different emulator.
func TestQemuName(t *testing.T) {
	tests := []struct {
		m    machine
		want string
	}{
		{machine{elf.EM_ARM, elf.ELFCLASS32, elf.ELFDATA2LSB, 0}, "arm"},
		{machine{elf.EM_ARM, elf.ELFCLASS32, elf.ELFDATA2MSB, 0}, "armeb"},
		{machine{elf.EM_AARCH64, elf.ELFCLASS64, elf.ELFDATA2LSB, 0}, "aarch64"},
		{machine{elf.EM_386, elf.ELFCLASS32, elf.ELFDATA2LSB, 0}, "i386"},
		{machine{elf.EM_486, elf.ELFCLASS32, elf.ELFDATA2LSB, 0}, "i386"},
		{machine{elf.EM_X86_64, elf.ELFCLASS64, elf.ELFDATA2LSB, 0}, "x86_64"},
		{machine{elf.EM_RISCV, elf.ELFCLASS32, elf.ELFDATA2LSB, 0}, "riscv32"},
		{machine{elf.EM_RISCV, elf.ELFCLASS64, elf.ELFDATA2LSB, 0}, "riscv64"},
		{machine{elf.EM_PPC64, elf.ELFCLASS64, elf.ELFDATA2MSB, 0}, "ppc64"},
		{machine{elf.EM_PPC64, elf.ELFCLASS64, elf.ELFDATA2LSB, 0}, "ppc64le"},
		{machine{elf.EM_S390, elf.ELFCLASS64, elf.ELFDATA2MSB, 0}, "s390x"},
		{machine{elf.EM_MIPS, elf.ELFCLASS32, elf.ELFDATA2MSB, 0}, "mips"},
		{machine{elf.EM_MIPS, elf.ELFCLASS32, elf.ELFDATA2LSB, 0}, "mipsel"},
		{machine{elf.EM_MIPS, elf.ELFCLASS32, elf.ELFDATA2MSB, mipsN32}, "mipsn32"},
		{machine{elf.EM_MIPS, elf.ELFCLASS32, elf.ELFDATA2LSB, mipsN32}, "mipsn32el"},
		{machine{elf.EM_MIPS, elf.ELFCLASS64, elf.ELFDATA2LSB, 0}, "mips64el"},
		{machine{elf.EM_LOONGARCH, elf.ELFCLASS64, elf.ELFDATA2LSB, 0}, "loongarch64"},
		{machine{elf.EM_MICROBLAZE, elf.ELFCLASS32, elf.ELFDATA2MSB, 0}, "microblaze"},
		{machine{emMicroblazeLE, elf.ELFCLASS32, elf.ELFDATA2LSB, 0}, "microblazeel"},
		{machine{elf.EM_ARM, elf.ELFCLASS64, elf.ELFDATA2LSB, 0}, ""}, // no such program
		{machine{elf.EM_NONE, elf.ELFCLASS32, elf.ELFDATA2LSB, 0}, ""},
	}
	for _, tt := range tests {
		if got := qemuName(&tt.m); got != tt.want {
			t.Errorf("qemuName(%+v) = %q, want %q", tt.m, got, tt.want)
		}
	}
}

// The emulator is the one on the supervisor's own PATH, the static name first, and not one a relative entry of the PATH would give.
func TestFindEmulator(t *testing.T) {
	m := &machine{elf.EM_S390, elf.ELFCLASS64, elf.ELFDATA2MSB, 0}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	if got, ok := findEmulator(m); ok {
		t.Fatalf("findEmulator with nothing on the PATH = %q", got)
	}
	for _, name := range []string{"qemu-s390x", "qemu-s390x-static"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if got, ok := findEmulator(m); !ok || got != filepath.Join(dir, "qemu-s390x-static") {
		t.Errorf("findEmulator = %q, %t; want the static one", got, ok)
	}

	t.Chdir(dir)
	t.Setenv("PATH", ".")
	if got, ok := findEmulator(m); ok {
		t.Errorf("findEmulator through a relative PATH entry = %q", got)
	}
}

// The emulator is run as `emulator -0 argv0 program args...`, with the program's guest path, and a script's head in place of the program's own vector; the process is to be seen as the program.
func TestPlanEmulation(t *testing.T) {
	if !canEmulate {
		t.Skip("a 32-bit build cannot supervise a 64-bit emulator, and plans none")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "qemu-s390x"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	m := &machine{elf.EM_S390, elf.ELFCLASS64, elf.ELFDATA2MSB, 0}
	emu := filepath.Join(dir, "qemu-s390x")

	got := planEmulation(m, "/bin/prog", "prog", execArg{guest: 0x1000}, nil)
	if got == nil || got.emulator != emu {
		t.Fatalf("planEmulation = %+v, want the emulator %s", got, emu)
	}
	want := []execArg{{text: emu}, {text: "-0"}, {guest: 0x1000}, {text: "/bin/prog"}}
	if len(got.argv) != len(want) {
		t.Fatalf("argv = %+v, want %+v", got.argv, want)
	}
	for i := range want {
		if got.argv[i] != want[i] {
			t.Errorf("argv[%d] = %+v, want %+v", i, got.argv[i], want[i])
		}
	}
	if wantExec := (simulation.PendingExec{Path: "/bin/prog", Exe: "/bin/prog", Comm: "prog"}); got.exec != wantExec {
		t.Errorf("exec = %+v, want %+v", got.exec, wantExec)
	}

	// a script, whose interpreter is the program: the interpreter's name is argv[0], and the script comes after it
	head := []execArg{{text: "/bin/prog"}, {text: "--flag"}, {text: "script"}}
	got = planEmulation(m, "/bin/prog", "script", execArg{text: "script"}, head)
	want = []execArg{{text: emu}, {text: "-0"}, {text: "/bin/prog"}, {text: "/bin/prog"}, {text: "--flag"}, {text: "script"}}
	if got == nil || len(got.argv) != len(want) {
		t.Fatalf("planEmulation of a script = %+v, want %+v", got, want)
	}
	for i := range want {
		if got.argv[i] != want[i] {
			t.Errorf("script argv[%d] = %+v, want %+v", i, got.argv[i], want[i])
		}
	}

	if planEmulation(&machine{elf.EM_NONE, elf.ELFCLASS32, elf.ELFDATA2LSB, 0}, "/bin/prog", "prog", execArg{}, nil) != nil {
		t.Error("planEmulation for a machine with no emulator is not nil")
	}
}
