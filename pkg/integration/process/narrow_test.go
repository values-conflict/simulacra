//go:build linux && (amd64 || arm64) && !posix_trap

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
	"unsafe"

	"golang.org/x/sys/unix"
)

// elf32Program writes a static 32-bit program: a header, one segment, and the machine code of body, which is given the address its data (appended after it) will have.  No toolchain, and no C library to make calls the supervisor has no row for yet: the program makes the calls it means to.  entryBit is set in the entry address (ARM's Thumb).
func elf32Program(t *testing.T, machine uint16, flags, entryBit uint32, body func(data uint32) []byte, data string) string {
	t.Helper()
	const (
		base    = 0x08048000
		headers = 52 + 32
	)
	code := body(base + headers + uint32(len(body(0))))
	total := headers + len(code) + len(data)
	le := binary.LittleEndian
	b := make([]byte, headers, total)
	copy(b, "\x7fELF\x01\x01\x01")
	le.PutUint16(b[16:], 2) // ET_EXEC
	le.PutUint16(b[18:], machine)
	le.PutUint32(b[20:], 1) // e_version
	le.PutUint32(b[24:], base+headers|entryBit)
	le.PutUint32(b[28:], 52) // e_phoff
	le.PutUint32(b[36:], flags)
	le.PutUint16(b[40:], 52) // e_ehsize
	le.PutUint16(b[42:], 32) // e_phentsize
	le.PutUint16(b[44:], 1)  // e_phnum
	ph := b[52:]
	le.PutUint32(ph[0:], 1) // PT_LOAD
	le.PutUint32(ph[8:], base)
	le.PutUint32(ph[12:], base)
	le.PutUint32(ph[16:], uint32(total))
	le.PutUint32(ph[20:], uint32(total))
	le.PutUint32(ph[24:], 5) // PF_R | PF_X
	le.PutUint32(ph[28:], 0x1000)
	b = append(append(b, code...), data...)

	path := filepath.Join(t.TempDir(), "guest")
	if err := os.WriteFile(path, b, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func le32(n uint32) []byte { return binary.LittleEndian.AppendUint32(nil, n) }

func join(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// hostEnters reports whether the kernel runs path as the task it is, entering by the ABI whose AUDIT_ARCH_* is arch, as the supervisor's tables are made for, and not as the emulator that binfmt_misc may have for it: a native task's first syscall says so, and an emulator's, being a program of the host's own ABI, does not.
func hostEnters(t *testing.T, path string, arch uint32) bool {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	cmd := exec.Command(path)
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		return false // the kernel will not run it at all
	}
	pid := cmd.Process.Pid
	defer func() {
		cmd.Process.Kill() //nolint:errcheck
		cmd.Wait()         //nolint:errcheck
	}()
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil || !ws.Stopped() {
		return false
	}
	for range 64 {
		if err := unix.PtraceSyscall(pid, 0); err != nil {
			return false
		}
		if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil || !ws.Stopped() {
			return false
		}
		var info struct {
			op   uint8
			_    [3]uint8
			arch uint32
			_    [48]byte
		}
		if _, _, errno := syscall.Syscall6(syscall.SYS_PTRACE, 0x420e /* PTRACE_GET_SYSCALL_INFO */, uintptr(pid), unsafe.Sizeof(info), uintptr(unsafe.Pointer(&info)), 0, 0); errno != 0 {
			continue
		}
		return info.arch == arch
	}
	return false
}

// runNarrow runs the program under the supervisor and returns its exit status, skipping the test where the host does not run it as a task of the ABI arch.
func runNarrow(t *testing.T, path string, arch uint32) int {
	t.Helper()
	if !hostEnters(t, path, arch) {
		t.Skip("this host does not run such programs natively (no support for them, or an emulator takes them)")
	}
	rt := newRT()
	defer rt.Close()
	result, err := rt.Run(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	return result.ExitCode
}
