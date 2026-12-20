//go:build linux && !posix_trap

package process_test

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
	"golang.org/x/sys/unix"
)

// Where the host has no emulator registered for a program of another architecture, the kernel answers ENOEXEC for it, which is how the supervisor learns that, and it runs the program in the emulator it finds on its own PATH (qemu-user's, named for the machine).  MicroBlaze is the machine these tests use, since qemu-user has an emulator for it that no registration list this was written against has, and so a host that runs it by itself is rare; where one does, the kernel takes the program first, and the tests that look at what only the supervisor's own emulator route does are skipped.

const emMicroblaze = 189

// bigEndianProgram writes an ELF32 executable of the big-endian machine at path, whose only segment holds code, and returns the path.
func bigEndianProgram(t *testing.T, path string, machine uint16, code []byte) string {
	t.Helper()
	const (
		base    = 0x10000
		headers = 52 + 32
	)
	be := binary.BigEndian
	total := headers + len(code)
	b := make([]byte, headers, total)
	copy(b, "\x7fELF\x01\x02\x01")
	be.PutUint16(b[16:], 2) // ET_EXEC
	be.PutUint16(b[18:], machine)
	be.PutUint32(b[20:], 1) // e_version
	be.PutUint32(b[24:], base+headers)
	be.PutUint32(b[28:], 52) // e_phoff
	be.PutUint16(b[40:], 52) // e_ehsize
	be.PutUint16(b[42:], 32) // e_phentsize
	be.PutUint16(b[44:], 1)  // e_phnum
	ph := b[52:]
	be.PutUint32(ph[0:], 1) // PT_LOAD
	be.PutUint32(ph[8:], base)
	be.PutUint32(ph[12:], base)
	be.PutUint32(ph[16:], uint32(total))
	be.PutUint32(ph[20:], uint32(total))
	be.PutUint32(ph[24:], 5) // PF_R | PF_X
	be.PutUint32(ph[28:], 0x1000)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, code...), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// microblazeExit7 is the code of a MicroBlaze program that calls exit(7): the number goes in r12 and the status in r5, and `brki r14, 8` enters the kernel.
var microblazeExit7 = []byte{
	0x31, 0x80, 0x00, 0x01, // addik r12, r0, 1
	0x30, 0xa0, 0x00, 0x07, // addik r5, r0, 7
	0xb9, 0xcc, 0x00, 0x08, // brki  r14, 8
}

// kernelRefuses reports whether the kernel answers ENOEXEC for the program at path, which is how it answers where no emulator is registered for the program's machine.  The program is started stopped, to be killed, never run.
func kernelRefuses(path string) bool {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd := exec.Command(path)
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	err := cmd.Start()
	if err == nil {
		cmd.Process.Kill() //nolint:errcheck
		cmd.Wait()         //nolint:errcheck
		return false
	}
	return errors.Is(err, syscall.ENOEXEC)
}

// requireEmulation skips the test where the supervisor cannot run programs in emulators at all (a 32-bit build cannot trace the 64-bit emulators), or where the kernel would take the program at path first.
func requireEmulation(t *testing.T, path string) {
	t.Helper()
	if unsafe.Sizeof(uintptr(0)) == 4 {
		t.Skip("a 32-bit build cannot supervise a 64-bit emulator")
	}
	if !kernelRefuses(path) {
		t.Skip("the kernel has an emulator registered for it, which takes it before the supervisor does")
	}
}

// fakeEmulator is an emulator that runs nothing: it checks the way it was run and says so by its exit status, 40 and the number of arguments the program was given if all is as the supervisor is to run it.  Run as qemu-user is (`qemu -0 argv0 program args...`), the program is named by the guest's path, which the emulator opens through the guest's own view, and the process's link to its executable is the program's.
const fakeEmulator = `package main

import (
	"fmt"
	"os"
)

func main() {
	a := os.Args
	fail := func(code int, format string, args ...any) {
		fmt.Fprintf(os.Stderr, "fake emulator: "+format+"\n", args...)
		os.Exit(code)
	}
	if len(a) < 4 || a[1] != "-0" {
		fail(10, "arguments %q: want -0 argv0 program...", a)
	}
	if a[2] != a[3] {
		fail(11, "argv[0] %q is not the program's name %q", a[2], a[3])
	}
	f, err := os.Open(a[3])
	if err != nil {
		fail(12, "cannot open the program %q: %v", a[3], err)
	}
	var magic [4]byte
	if _, err := f.Read(magic[:]); err != nil || string(magic[:]) != "\x7fELF" {
		fail(13, "the program %q does not start as an ELF file: %v", a[3], err)
	}
	if exe, err := os.Readlink("/proc/self/exe"); err != nil || exe != a[3] {
		fail(14, "/proc/self/exe is %q (%v), want the program %q", exe, err, a[3])
	}
	os.Exit(40 + len(a[4:]))
}
`

// pathWith returns what PATH is to be to find the programs in dir first.
func pathWith(dir string) string { return dir + string(os.PathListSeparator) + os.Getenv("PATH") }

// buildFakeEmulator builds the fake emulator as qemu-user names the one of MicroBlaze, in a directory of its own, and puts that directory first on the PATH the supervisor, which this test runs, searches.
func buildFakeEmulator(t *testing.T) {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no Go toolchain to build the fake emulator with")
	}
	src, bin := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte(fakeEmulator), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "go.mod"), []byte("module fake\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	build := exec.Command(goBin, "build", "-o", filepath.Join(bin, "qemu-microblaze-static"), ".")
	build.Dir = src
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("cannot build the fake emulator: %v\n%s", err, out)
	}
	t.Setenv("PATH", pathWith(bin))
}

// The program is run as the emulator is told to run it, by the guest's path and not the host's: a program in a root is /bin/prog to the guest, and the emulator opens it by that name, through the guest's view of the files, as it would any other.
func TestForeignProgramIsGivenToTheEmulatorByItsGuestPath(t *testing.T) {
	root := t.TempDir()
	host := bigEndianProgram(t, filepath.Join(root, "bin", "prog"), emMicroblaze, microblazeExit7)
	requireEmulation(t, host)
	buildFakeEmulator(t)

	rt := supervisor.New(simulation.Config{Mounts: []simulation.MountSpec{simulation.BindMount(root, "/").RO(), simulation.BindMount("/proc", "/proc").RO()}})
	defer rt.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	result, err := rt.Run(ctx, "/bin/prog", "a", "b")
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 42 {
		t.Errorf("exit status %d, want 42 (the emulator's own report of how it was run, which names what failed)", result.ExitCode)
	}
}

// A program that a guest runs, by the execve of one of its own processes, goes the same way: the kernel is asked first, answers ENOEXEC, and the call is run again with the emulator.  The guest sees nothing of the first.
func TestForeignProgramRunByAGuestRunsInTheEmulator(t *testing.T) {
	supervisable.Require(t, "/bin/sh")
	host := bigEndianProgram(t, filepath.Join(t.TempDir(), "prog"), emMicroblaze, microblazeExit7)
	requireEmulation(t, host)
	buildFakeEmulator(t)

	rt := newRT()
	defer rt.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	result, err := rt.Run(ctx, "/bin/sh", "-c", host+" x; exit $?")
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 41 {
		t.Errorf("exit status %d, want 41 (the emulator's own report of how it was run, with the program's one argument)", result.ExitCode)
	}
}

// A program of another architecture that the guest has made in a tmpfs is run in the emulator too, by the path the guest knows it by.  A program of a tmpfs is run from memory when the kernel runs it itself, but an emulator is told the program's path to open, and a descriptor handed to the guest for the first exec is closed by it; so this one is run from a copy on the supervisor's disk, which the emulator then finds by the guest's name.
func TestForeignProgramOfATmpfsRunsInTheEmulator(t *testing.T) {
	requireProgramsRunFromTmpfs(t)
	supervisable.Require(t, "/bin/sh")
	supervisable.Require(t, "/bin/cp")
	host := bigEndianProgram(t, filepath.Join(t.TempDir(), "prog"), emMicroblaze, microblazeExit7)
	requireEmulation(t, host)
	buildFakeEmulator(t)

	rt := supervisor.New(tmpfsConfig())
	defer rt.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	result, err := rt.Run(ctx, "/bin/sh", "-c", "cp "+host+" /mnt/prog && chmod 755 /mnt/prog && /mnt/prog x; exit $?")
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 41 {
		t.Errorf("exit status %d, want 41 (the emulator's own report of how it was run, with the program's one argument)", result.ExitCode)
	}
}

// Where there is no emulator on the PATH the program is what the kernel says it is: not executable.
func TestForeignProgramWithNoEmulatorIsNotExecutable(t *testing.T) {
	host := bigEndianProgram(t, filepath.Join(t.TempDir(), "prog"), emMicroblaze, microblazeExit7)
	requireEmulation(t, host)
	t.Setenv("PATH", t.TempDir())

	rt := newRT()
	defer rt.Close()
	if result, err := rt.Run(context.Background(), host); !errors.Is(err, syscall.ENOEXEC) {
		t.Errorf("Run = %+v, %v; want ENOEXEC", result, err)
	}
}

// With qemu-user's own emulator, if the host has it (as a PATH that holds one, by a package or a download, does), the program runs for real: the kernel's ENOEXEC for it is answered by the supervisor's own emulator route, or the host's registration has run it before that.
func TestForeignProgramRunsInQemu(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 4 {
		t.Skip("a 32-bit build cannot supervise a 64-bit emulator")
	}
	if _, err := exec.LookPath("qemu-microblaze-static"); err != nil {
		if _, err := exec.LookPath("qemu-microblaze"); err != nil {
			t.Skip("no qemu-user emulator for MicroBlaze on the PATH")
		}
	}
	host := bigEndianProgram(t, filepath.Join(t.TempDir(), "prog"), emMicroblaze, microblazeExit7)
	t.Logf("the kernel refuses it: %t", kernelRefuses(host))

	rt := newRT()
	defer rt.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	result, err := rt.Run(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 7 {
		t.Errorf("exit status %d, want 7", result.ExitCode)
	}
}

// A guest's execve of a program that qemu-user runs, with the real emulator and the real program, from the shell as any command is run.
func TestForeignProgramRunByAGuestRunsInQemu(t *testing.T) {
	supervisable.Require(t, "/bin/sh")
	if unsafe.Sizeof(uintptr(0)) == 4 {
		t.Skip("a 32-bit build cannot supervise a 64-bit emulator")
	}
	if _, err := exec.LookPath("qemu-microblaze-static"); err != nil {
		if _, err := exec.LookPath("qemu-microblaze"); err != nil {
			t.Skip("no qemu-user emulator for MicroBlaze on the PATH")
		}
	}
	host := bigEndianProgram(t, filepath.Join(t.TempDir(), "prog"), emMicroblaze, microblazeExit7)

	rt := newRT()
	defer rt.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	result, err := rt.Run(ctx, "/bin/sh", "-c", host+"; echo status $?; "+host+"; exit $?")
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 7 {
		t.Errorf("exit status %d, want 7", result.ExitCode)
	}
}

// runner is a guest that runs the program it is given and exits with its status.
const runner = `package main

import (
	"os"
	"os/exec"
)

func main() {
	err := exec.Command(os.Args[1], os.Args[2:]...).Run()
	if ee, ok := err.(*exec.ExitError); ok {
		os.Exit(ee.ExitCode())
	}
	if err != nil {
		println(err.Error())
		os.Exit(127)
	}
}
`

// goBuild builds the Go program source for goarch, as name in a directory of its own, and returns its path.
func goBuild(t *testing.T, source, goarch, name string) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no Go toolchain to build with")
	}
	src, bin := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "go.mod"), []byte("module built\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(bin, name)
	build := exec.Command(goBin, "build", "-o", out, ".")
	build.Dir = src
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goarch, "GOARM=7", "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("cannot build for %s: %v\n%s", goarch, err, output)
	}
	return out
}

// A 32-bit guest, whose registers the supervisor reads in its own ABI's layout, runs a foreign program by an execve of its own, and the emulator it is run in is a 64-bit program: the retry is made in the 32-bit task's registers, and the task's ABI changes with the exec.
func TestForeignProgramRunByA32BitGuestRunsInTheEmulator(t *testing.T) {
	goarch, arch := "386", uint32(unix.AUDIT_ARCH_I386)
	switch runtime.GOARCH {
	case "arm64":
		goarch, arch = "arm", unix.AUDIT_ARCH_ARM
	case "amd64":
	default:
		t.Skip("a 32-bit build cannot supervise a 64-bit emulator")
	}
	guest := goBuild(t, runner, goarch, "runner")
	if !hostEnters(t, guest, arch) {
		t.Skip("this host does not run 32-bit programs natively")
	}
	host := bigEndianProgram(t, filepath.Join(t.TempDir(), "prog"), emMicroblaze, microblazeExit7)
	requireEmulation(t, host)
	buildFakeEmulator(t)

	rt := newRT()
	defer rt.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	result, err := rt.Run(ctx, guest, host, "x", "y")
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 42 {
		t.Errorf("exit status %d, want 42 (the emulator's own report of how it was run, with the program's two arguments)", result.ExitCode)
	}
}
