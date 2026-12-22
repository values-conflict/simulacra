//go:build linux && (arm64 || arm) && !posix_trap

package process_test

import (
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// the flags of an ARM ELF file that say its calls are the EABI's, the only ones the kernel runs
const eabi5 = 0x05000000

// armProgram writes a static 32-bit ARM program of A32 instructions.
func armProgram(t *testing.T, body func(data uint32) []uint32, data string) string {
	t.Helper()
	return elf32Program(t, 40 /* EM_ARM */, eabi5, 0, func(addr uint32) []byte {
		var code []byte
		for _, w := range body(addr) {
			code = binary.LittleEndian.AppendUint32(code, w)
		}
		return code
	}, data)
}

// thumbProgram writes one of Thumb instructions, which the kernel starts running as such when the entry address is odd.
func thumbProgram(t *testing.T, halfwords ...uint16) string {
	t.Helper()
	return elf32Program(t, 40, eabi5, 1, func(uint32) []byte {
		var code []byte
		for _, h := range halfwords {
			code = binary.LittleEndian.AppendUint16(code, h)
		}
		return code
	}, "")
}

// A32 instructions, by what each does
const (
	svc       = 0xef000000
	mov0      = 0xe3a00000 // mov r0, #n
	mov1      = 0xe3a01000
	mov2      = 0xe3a02000
	mov7      = 0xe3a07000
	rsbR0     = 0xe2600000 // rsb r0, r0, #0
	addR0R0R4 = 0xe0800204 // add r0, r0, r4, lsl #4
	movR4R0   = 0xe1a04000
	exitGroup = 248
)

func movw7(n uint32) uint32 { return 0xe3007000 | n>>12<<16 | n&0xfff } // movw r7, #n

// runArm32 runs the program under the supervisor and returns its exit status, skipping the test where the host does not run 32-bit ARM programs as the AArch32 tasks they are.
func runArm32(t *testing.T, path string) int {
	t.Helper()
	return runNarrow(t, path, unix.AUDIT_ARCH_ARM)
}

// A 32-bit program is read through the arm32 table: it is the guest's own process ID that getpid answers, write reaches the kernel as the program numbered it, and the status comes out of exit_group.
func TestArm32ProgramRuns(t *testing.T) {
	path := armProgram(t, func(uint32) []uint32 {
		return []uint32{
			mov0 | 1,
			0xe28f1000 | 32, // add r1, pc, #32: the message, after the 11 instructions
			mov2 | 3,
			mov7 | 4, svc, // write(1, "hi\n", 3)
			movR4R0,
			mov7 | 20, svc, // getpid
			addR0R0R4, // status: bytes written * 16 + PID
			mov7 | exitGroup, svc,
		}
	}, "hi\n")
	if got, want := runArm32(t, path), 3*16+1; got != want {
		t.Errorf("exit status %d, want %d: three bytes written and virtual PID 1", got, want)
	}
}

// the same in Thumb, whose syscall instruction is two bytes: the supervisor runs calls of its own in the new image by rewinding the task onto it, so a wrong length would send the task into the middle of an instruction
func TestArm32ThumbProgramRuns(t *testing.T) {
	path := thumbProgram(t,
		0x2714, 0xdf00, // movs r7, #20; svc 0: getpid
		0x27f8, 0xdf00, // movs r7, #248; svc 0: exit_group, with the PID as the status
	)
	if got := runArm32(t, path); got != 1 {
		t.Errorf("exit status %d, want 1: the guest's own PID", got)
	}
}

// A call the supervisor has no row for is refused, where the kernel would have run it: sysfs(0, 0) would have failed EINVAL (the option is none), so ENOSYS shows it did not get there.  The same for a number that names nothing.  What acts on the host as a whole has a row, which refuses it with EPERM, where the kernel would have failed EINVAL (reboot's magic numbers are wrong) or asked for the privilege.
func TestArm32CallsWithoutARowAreRefused(t *testing.T) {
	for _, tt := range []struct {
		name string
		nr   uint32
		want syscall.Errno
	}{
		{"sysfs", 135, syscall.ENOSYS},
		{"no such call", 1000, syscall.ENOSYS},
		{"reboot", 88, syscall.EPERM},
		{"kexec_load", 347, syscall.EPERM},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := armProgram(t, func(uint32) []uint32 {
				return []uint32{
					movw7(tt.nr), mov0, mov1, svc,
					rsbR0, // status: the error
					mov7 | exitGroup, svc,
				}
			}, "")
			if got, want := runArm32(t, path), int(tt.want); got != want {
				t.Errorf("exit status %d, want %v (%d)", got, tt.want, want)
			}
		})
	}
}

// The vDSO is hidden from a 32-bit program as from a 64-bit one: its stack is laid out in 4-byte words, which the code that zeroes AT_SYSINFO_EHDR must read as such.  The program walks its own auxiliary vector, and its status says what it found: 0 for the entry zeroed, 1 for a vDSO it could use, 2 for no entry at all.
func TestArm32VDSOIsHidden(t *testing.T) {
	path := armProgram(t, func(uint32) []uint32 {
		return []uint32{
			0xe1a0300d,            // mov r3, sp
			0xe5932000,            // ldr r2, [r3]: argc
			0xe0833102,            // add r3, r3, r2, lsl #2
			0xe2833008,            // add r3, r3, #8: past argv
			0xe4930004,            // env: ldr r0, [r3], #4
			0xe3500000,            // cmp r0, #0
			0x1afffffc,            // bne env
			0xe5930000,            // aux: ldr r0, [r3]
			0xe3500000,            // cmp r0, #0
			0x0a000007,            // beq notfound
			0xe3500021,            // cmp r0, #33: AT_SYSINFO_EHDR
			0x0a000001,            // beq found
			0xe2833008,            // add r3, r3, #8
			0xeafffff8,            // b aux
			0xe5930004,            // found: ldr r0, [r3, #4]
			0xe3500000,            // cmp r0, #0
			0x13a00001,            // movne r0, #1
			0xea000000,            // b exit
			0xe3a00002,            // notfound: mov r0, #2
			mov7 | exitGroup, svc, // exit
		}
	}, "")
	// the same program, not supervised, is what shows that it finds a vDSO to hide
	if bare := exec.Command(path).Run(); bare == nil || bare.(*exec.ExitError).ExitCode() != 1 {
		t.Skipf("this host gives a 32-bit program no vDSO (%v), so there is nothing to hide", bare)
	}
	if got := runArm32(t, path); got != 0 {
		t.Errorf("exit status %d, want 0: the vDSO entry zeroed", got)
	}
}

// A process changes ABI at execve: a 64-bit program that runs a 32-bit one is read through the arm32 table from its first syscall, and the guest is still the same process, PID 1.
func TestExecFromNativeIntoArm32(t *testing.T) {
	if runtime.GOARCH == "arm" {
		t.Skip("an arm build has no other ABI to change from")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	target := armProgram(t, func(uint32) []uint32 {
		return []uint32{mov7 | 20, svc, mov7 | exitGroup, svc} // exit with getpid's answer
	}, "")
	if !hostEnters(t, target, unix.AUDIT_ARCH_ARM) {
		t.Skip("this host does not run 32-bit ARM programs natively (no AArch32, or an emulator takes them)")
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
func TestArm32UnreviewedHandlerIsRefused(t *testing.T) {
	path := armProgram(t, func(uint32) []uint32 {
		return []uint32{
			mov0, mov1, mov2, // getdents(0, NULL, 0)
			mov7 | 141, svc,
			rsbR0,
			mov7 | exitGroup, svc,
		}
	}, "")
	if got, want := runArm32(t, path), int(syscall.ENOSYS); got != want {
		t.Errorf("exit status %d, want ENOSYS (%d)", got, want)
	}
}
