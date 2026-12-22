//go:build linux && (amd64 || 386) && !posix_trap

package process_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// i386Program writes a static 32-bit i386 program, whose body is given the address its data will have.
func i386Program(t *testing.T, body func(data uint32) []byte, data string) string {
	t.Helper()
	return elf32Program(t, 3 /* EM_386 */, 0, 0, body, data)
}

// i386 machine code, by what each does
func movEAX(n uint32) []byte { return append([]byte{0xb8}, le32(n)...) }
func movEBX(n uint32) []byte { return append([]byte{0xbb}, le32(n)...) }
func movECX(n uint32) []byte { return append([]byte{0xb9}, le32(n)...) }
func movEDX(n uint32) []byte { return append([]byte{0xba}, le32(n)...) }

var (
	int80       = []byte{0xcd, 0x80}
	xorEBXEBX   = []byte{0x31, 0xdb}
	xorECXECX   = []byte{0x31, 0xc9}
	movESIEAX   = []byte{0x89, 0xc6}
	movEBXESI   = []byte{0x89, 0xf3}
	movEBXEAX   = []byte{0x89, 0xc3}
	negEAX      = []byte{0xf7, 0xd8}
	shlESI4     = []byte{0xc1, 0xe6, 0x04}
	addESIEAX   = []byte{0x01, 0xc6}
	exitGroupNR = uint32(252)
)

// runI386 runs the program under the supervisor and returns its exit status, skipping the test where the host does not run 32-bit programs as the i386 task they are.
func runI386(t *testing.T, path string) int {
	t.Helper()
	return runNarrow(t, path, unix.AUDIT_ARCH_I386)
}

// A 32-bit program is read through the i386 table: it is the guest's own process ID that getpid answers, write reaches the kernel as the program numbered it, and the status comes out of exit_group.
func TestI386ProgramRuns(t *testing.T) {
	path := i386Program(t, func(msg uint32) []byte {
		return join(
			movEAX(4), movEBX(1), movECX(msg), movEDX(3), int80, // write(1, "hi\n", 3)
			movESIEAX,
			movEAX(20), int80, // getpid
			shlESI4, addESIEAX, movEBXESI, // status: bytes written * 16 + PID
			movEAX(exitGroupNR), int80,
		)
	}, "hi\n")
	if got, want := runI386(t, path), 3*16+1; got != want {
		t.Errorf("exit status %d, want %d: three bytes written and virtual PID 1", got, want)
	}
}

// A call the supervisor has no row for is refused, where the kernel would have run it: sysfs(0, 0) would have failed EINVAL (the option is none), so ENOSYS shows it did not get there.  The same for a number that names nothing.  What acts on the host as a whole has a row, which refuses it with EPERM, where the kernel would have failed EINVAL (reboot's magic numbers are wrong) or asked for the privilege.
func TestI386CallsWithoutARowAreRefused(t *testing.T) {
	for _, tt := range []struct {
		name string
		nr   uint32
		want syscall.Errno
	}{
		{"sysfs", 135, syscall.ENOSYS},
		{"no such call", 1000, syscall.ENOSYS},
		{"reboot", 88, syscall.EPERM},
		{"kexec_load", 283, syscall.EPERM},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := i386Program(t, func(uint32) []byte {
				return join(
					movEAX(tt.nr), xorEBXEBX, xorECXECX, int80,
					negEAX, movEBXEAX, // status: the error
					movEAX(exitGroupNR), int80,
				)
			}, "")
			if got, want := runI386(t, path), int(tt.want); got != want {
				t.Errorf("exit status %d, want %v (%d)", got, tt.want, want)
			}
		})
	}
}

// The vDSO is hidden from a 32-bit program as from a 64-bit one, so that its time calls are the syscalls the supervisor sees: its stack is laid out in 4-byte words, which the code that zeroes AT_SYSINFO_EHDR must read as such.  The program walks its own auxiliary vector, and its status says what it found: 0 for the entry zeroed, 1 for a vDSO it could use, 2 for no entry at all.
func TestI386VDSOIsHidden(t *testing.T) {
	path := i386Program(t, func(uint32) []byte {
		return join(
			[]byte{0x89, 0xe3},             // mov ebx, esp
			[]byte{0x8b, 0x0b},             // mov ecx, [ebx]: argc
			[]byte{0x8d, 0x5c, 0x8b, 0x08}, // lea ebx, [ebx+ecx*4+8]: past argv
			[]byte{0x8b, 0x03},             // env: mov eax, [ebx]
			[]byte{0x83, 0xc3, 0x04},       // add ebx, 4
			[]byte{0x85, 0xc0},             // test eax, eax
			[]byte{0x75, 0xf7},             // jnz env
			[]byte{0x8b, 0x03},             // aux: mov eax, [ebx]
			[]byte{0x85, 0xc0},             // test eax, eax
			[]byte{0x74, 0x17},             // jz notfound
			[]byte{0x83, 0xf8, 0x21},       // cmp eax, 33: AT_SYSINFO_EHDR
			[]byte{0x74, 0x05},             // je found
			[]byte{0x83, 0xc3, 0x08},       // add ebx, 8
			[]byte{0xeb, 0xf0},             // jmp aux
			[]byte{0x8b, 0x43, 0x04},       // found: mov eax, [ebx+4]
			[]byte{0x85, 0xc0},             // test eax, eax
			[]byte{0x0f, 0x95, 0xc3},       // setne bl
			[]byte{0x0f, 0xb6, 0xdb},       // movzx ebx, bl
			[]byte{0xeb, 0x05},             // jmp exit
			movEBX(2),                      // notfound
			movEAX(exitGroupNR), int80,     // exit
		)
	}, "")
	// the same program, not supervised, is what shows that it finds a vDSO to hide
	if bare := exec.Command(path).Run(); bare == nil || bare.(*exec.ExitError).ExitCode() != 1 {
		t.Skipf("this host gives a 32-bit program no vDSO (%v), so there is nothing to hide", bare)
	}
	if got := runI386(t, path); got != 0 {
		t.Errorf("exit status %d, want 0: the vDSO entry zeroed", got)
	}
}

// A process changes ABI at execve: a 64-bit program that runs a 32-bit one is read through the i386 table from its first syscall, and the guest is still the same process, PID 1.
func TestExecFromNativeIntoI386(t *testing.T) {
	if runtime.GOARCH == "386" {
		t.Skip("a 386 build has no other ABI to change from")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	target := i386Program(t, func(uint32) []byte {
		return join(
			movEAX(20), int80, // getpid
			movEBXEAX,
			movEAX(exitGroupNR), int80,
		)
	}, "")
	if !hostEnters(t, target, unix.AUDIT_ARCH_I386) {
		t.Skip("this host does not run 32-bit programs natively (no 32-bit support, or an emulator takes them)")
	}
	dir := t.TempDir()
	source, launcher := filepath.Join(dir, "launcher.c"), filepath.Join(dir, "launcher")
	program := `#include <unistd.h>
int main(void) { execl("` + target + `", "` + target + `", (char *)0); return 99; }
`
	if err := os.WriteFile(source, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-o", launcher, source).CombinedOutput(); err != nil {
		t.Fatalf("cannot compile the launcher: %v\n%s", err, out)
	}
	rt := newRT()
	defer rt.Close()
	result, err := rt.Run(context.Background(), launcher)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 1 {
		t.Errorf("exit status %d, want 1: the 32-bit program's getpid, the guest's own PID", result.ExitCode)
	}
}

// A call with a row whose handler has not been reviewed for the ABI is refused too, where the kernel would have run it: getdents (the old call, whose entries hold the C library's `long`, which a 32-bit program's is half the width of) of descriptor 0 would have failed in the kernel, not with ENOSYS.
func TestI386UnreviewedHandlerIsRefused(t *testing.T) {
	path := i386Program(t, func(uint32) []byte {
		return join(
			movEAX(141), xorEBXEBX, xorECXECX, movEDX(0), int80, // getdents(0, NULL, 0)
			negEAX, movEBXEAX,
			movEAX(exitGroupNR), int80,
		)
	}, "")
	if got, want := runI386(t, path), int(syscall.ENOSYS); got != want {
		t.Errorf("exit status %d, want ENOSYS (%d)", got, want)
	}
}
