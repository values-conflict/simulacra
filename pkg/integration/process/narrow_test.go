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

// goProgram is a static Go program that needs what a real one does of its runtime and of the kernel: threads (a locked goroutine takes a thread of its own), signals, files, and the process ID it is given.  It exits with a status that says what failed.
const goProgram = `package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "child" {
		// the same program run by itself: a new process, with a virtual ID of its own that it tells its parent by its status
		direct := len(os.Args) == 3 && os.Args[2] == "with an argument"
		script := len(os.Args) == 4 && os.Args[2] == filepath.Join(filepath.Dir(os.Args[0]), "script") && os.Args[3] == "and another"
		if os.Getpid() <= 1 || os.Getpid() > 255 || !direct && !script {
			os.Exit(30)
		}
		os.Exit(os.Getpid())
	}
	if os.Getpid() != 1 {
		os.Exit(10)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread()
			if syscall.Gettid() <= 0 {
				os.Exit(11)
			}
			runtime.Gosched()
		}()
	}
	wg.Wait()
	f, err := os.Open(os.Args[0])
	if err != nil {
		os.Exit(12)
	}
	var magic [4]byte
	if _, err := f.Read(magic[:]); err != nil || string(magic[:]) != "\x7fELF" {
		os.Exit(13)
	}
	// what the supervisor says of a file, in the guest's own struct stat64: its size is the length of what is read, it is a regular file the owner may run, and the times, link count, inode and blocks are there
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		os.Exit(14)
	}
	fi, err := os.Stat(os.Args[0])
	if err != nil || fi.Size() != int64(len(self)) || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o100 == 0 || fi.ModTime().Year() < 2000 {
		os.Exit(15)
	}
	if st := fi.Sys().(*syscall.Stat_t); st.Nlink == 0 || st.Ino == 0 || st.Blocks == 0 {
		os.Exit(16)
	}
	if fi2, err := f.Stat(); err != nil || fi2.Size() != fi.Size() || !fi2.ModTime().Equal(fi.ModTime()) {
		os.Exit(17)
	}
	if root, err := os.Stat("/"); err != nil || !root.IsDir() {
		os.Exit(18)
	}
	if entries, err := os.ReadDir("/"); err != nil || len(entries) == 0 {
		os.Exit(19)
	}
	if err := os.Chdir("/"); err != nil {
		os.Exit(20)
	}
	if wd, err := os.Getwd(); err != nil || wd != "/" {
		os.Exit(21)
	}
	// a child that is waited for: started by the 32-bit ABI's clone and execve, with a vector of 4-byte pointers, and reaped by wait4
	child := exec.Command(os.Args[0], "child", "with an argument")
	child.Stderr = os.Stderr
	err = child.Run()
	if _, exited := err.(*exec.ExitError); err != nil && !exited {
		println(err.Error())
		os.Exit(22)
	}
	if code := child.ProcessState.ExitCode(); code != child.ProcessState.Pid() || code <= 1 {
		os.Exit(23)
	}
	// and a script, whose interpreter is this program: the supervisor builds its vector, of 4-byte pointers, from the guest's
	script := exec.Command(filepath.Join(filepath.Dir(os.Args[0]), "script"), "and another")
	script.Stderr = os.Stderr
	err = script.Run()
	if _, exited := err.(*exec.ExitError); err != nil && !exited {
		println(err.Error())
		os.Exit(24)
	}
	if code := script.ProcessState.ExitCode(); code != script.ProcessState.Pid() || code <= 1 {
		os.Exit(25)
	}
	os.Exit(0)
}
`

// A real static 32-bit Go program runs: its runtime starts threads, installs a handler for every signal, reads files, and asks for its process ID, all through the 32-bit ABI's table and the handlers that serve it.
func TestStaticGoProgram32(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no Go toolchain to build the guest with")
	}
	goarch, arch := "386", uint32(unix.AUDIT_ARCH_I386)
	if runtime.GOARCH == "arm64" {
		goarch, arch = "arm", unix.AUDIT_ARCH_ARM
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(goProgram), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module guest\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "guest")
	build := exec.Command(goBin, "build", "-o", path, ".")
	build.Dir = dir
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goarch, "GOARM=7", "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("cannot build the guest: %v\n%s", err, out)
	}
	script := filepath.Join(dir, "script")
	if err := os.WriteFile(script, []byte("#!"+path+" child\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := runNarrow(t, path, arch); got != 0 {
		t.Errorf("exit status %d, want 0 (10: process ID, 11: thread ID, 12: open, 13: read, 14 to 17: stat of a file, 18 and 19: a directory, 20 and 21: the working directory, 22 to 25: a child, and a script, that are run and waited for; others: the runtime itself)", got)
	}
}
