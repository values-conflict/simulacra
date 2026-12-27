//go:build linux && !posix_trap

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
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// sysGetdents is the number of the old getdents on i386 and on ARM, the architectures that it is made for: it is not on every one that this program is built for, and its entries are of the width of the program's long.
const sysGetdents = 141

// oldGetdents lists dir by the old getdents, whose entries hold a long of 4 bytes in this program: d_ino and d_off of 4 bytes each, d_reclen at 8, the name from 10, and the type in the last byte.  It returns the names, without . and .., each with whether it is a directory.
func oldGetdents(dir string) (map[string]bool, bool) {
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, false
	}
	defer syscall.Close(fd)
	found := map[string]bool{}
	buf := make([]byte, 4096)
	for {
		n, _, errno := syscall.Syscall(sysGetdents, uintptr(fd), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if errno != 0 {
			return nil, false
		}
		if n == 0 {
			return found, true
		}
		for off := 0; off < int(n); {
			reclen := int(binary.LittleEndian.Uint16(buf[off+8:]))
			if reclen < 12 || reclen%4 != 0 || off+reclen > int(n) {
				return nil, false
			}
			name := buf[off+10 : off+reclen-1]
			if i := bytes.IndexByte(name, 0); i >= 0 {
				name = name[:i]
			}
			if s := string(name); s != "." && s != ".." {
				found[s] = buf[off+reclen-1] == 4 // DT_DIR
			}
			off += reclen
		}
	}
}

// robustLockReleased makes a thread hold a robust lock, ends the thread, and reports whether the kernel released the lock (it sets FUTEX_OWNER_DIED in the word), as it does only for a thread whose ID the lock holds as the kernel knows it.  The list head is the 32-bit ABI's: three words of 4 bytes.
func robustLockReleased(mem []byte) bool {
	base := uintptr(unsafe.Pointer(&mem[0]))
	put := func(off int, v uint32) { binary.LittleEndian.PutUint32(mem[off:], v) }
	tid := make(chan uint32)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with this goroutine
		id := uint32(syscall.Gettid())
		// the head (the list, the offset of a lock word from its entry, and the one being taken), the entry that the list holds, and the lock word 4 bytes after it
		put(0, uint32(base+16))
		put(4, 4)
		put(8, 0)
		put(16, uint32(base))
		put(20, id)
		syscall.RawSyscall(syscall.SYS_SET_ROBUST_LIST, base, 12, 0)
		tid <- id
	}()
	<-tid
	// until the bit is set, and not until the word is no longer the guest's ID: the supervisor puts the host's in at the thread's exit stop, and the kernel sets the bit after, which on a slow machine is long enough to be seen between
	for i := 0; i < 300 && binary.LittleEndian.Uint32(mem[20:])&0x40000000 == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	return binary.LittleEndian.Uint32(mem[20:])&0x40000000 != 0 // FUTEX_OWNER_DIED
}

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
	entries, err := os.ReadDir("/")
	if err != nil || len(entries) == 0 {
		os.Exit(19)
	}
	// the same listing by the old call, which the library does not make: the names, and which are directories
	if runtime.GOARCH == "386" || runtime.GOARCH == "arm" {
		old, ok := oldGetdents("/")
		if !ok || len(old) != len(entries) {
			os.Exit(26)
		}
		for _, e := range entries {
			if isDir, there := old[e.Name()]; !there || isDir != e.IsDir() {
				os.Exit(27)
			}
		}
	}
	if err := os.Chdir("/"); err != nil {
		os.Exit(20)
	}
	if wd, err := os.Getwd(); err != nil || wd != "/" {
		os.Exit(21)
	}
	// a thread's robust list: the lock it holds, which it names by its virtual thread ID, is released by the kernel when the thread dies, and the kernel looks for the host's ID, which the supervisor must have put there.  An emulator keeps its own, and does not give the kernel the guest's, so a program the test says is emulated (by a file beside it) leaves it out.
	mem, err := syscall.Mmap(-1, 0, 4096, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		os.Exit(40)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(os.Args[0]), "emulated")); err != nil && !robustLockReleased(mem) {
		os.Exit(41)
	}
	// what would change the tree is refused as it is for a 64-bit guest, by the same handler: the paths are the same in every ABI
	program := os.Args[0]
	for i, err := range []error{
		os.Mkdir(filepath.Join(filepath.Dir(program), "new"), 0o755),
		os.Chmod(program, 0o600),
		os.Truncate(program, 0),
		os.Remove(program),
		os.Chtimes(program, time.Now(), time.Now()),
		os.Rename(program, program+"2"),
	} {
		if !errors.Is(err, syscall.EROFS) {
			println("change", i, "answered", err.Error())
			os.Exit(60 + i)
		}
	}
	// sockets, whose message header and control messages are laid out as the ABI does: the credentials sent are the guest's own, virtual, and arrive as such, though the kernel was given and reports the real ones
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		os.Exit(50)
	}
	if err := syscall.SetsockoptInt(fds[1], syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1); err != nil {
		os.Exit(51)
	}
	sent := syscall.Ucred{Pid: int32(os.Getpid()), Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid())}
	if err := syscall.Sendmsg(fds[0], []byte("x"), syscall.UnixCredentials(&sent), nil, 0); err != nil {
		os.Exit(52)
	}
	oob := make([]byte, 128)
	_, oobn, _, _, err := syscall.Recvmsg(fds[1], make([]byte, 1), oob, 0)
	if err != nil {
		os.Exit(53)
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) != 1 {
		os.Exit(54)
	}
	if got, err := syscall.ParseUnixCredentials(&msgs[0]); err != nil || *got != sent {
		os.Exit(55)
	}
	// pipe, the call that a C library which has no use for flags makes (musl's pipe), as the 32-bit ABIs have it (it is 42 in both; the program is run by emulators as other architectures too, where 42 is another call)
	if runtime.GOARCH == "386" || runtime.GOARCH == "arm" {
		var pipe [2]int32
		if _, _, e := syscall.RawSyscall(42, uintptr(unsafe.Pointer(&pipe[0])), 0, 0); e != 0 || pipe[0] <= 2 || pipe[1] <= 2 || pipe[0] == pipe[1] {
			os.Exit(74)
		}
	}
	// what only i386 has, as a program that has not gone through a C library would ask for it: the getrlimit whose limits are signed words (arm has only the one with unsigned), and a socketcall that is not one of the calls, or whose arguments are not there
	if runtime.GOARCH == "386" {
		var old [2]uint32
		if _, _, e := syscall.RawSyscall(76, syscall.RLIMIT_NOFILE, uintptr(unsafe.Pointer(&old[0])), 0); e != 0 || old[0] == 0 || old[0] > 0x7fffffff || old[1] > 0x7fffffff {
			os.Exit(70)
		}
		if _, _, e := syscall.RawSyscall(76, 99, uintptr(unsafe.Pointer(&old[0])), 0); e != syscall.EINVAL {
			os.Exit(71)
		}
		if _, _, e := syscall.RawSyscall(102, 0, 0, 0); e != syscall.EINVAL {
			os.Exit(72)
		}
		if _, _, e := syscall.RawSyscall(102, 1, 1, 0); e != syscall.EFAULT {
			os.Exit(73)
		}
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

// buildGoGuest builds the Go guest for goarch in a directory of its own, with a script beside it whose interpreter it is, and returns its path.  The guest says what failed by its exit status: 10 the process ID, 11 the thread ID, 12 open, 13 read, 14 to 17 stat of a file, 18 and 19 a directory, 20 and 21 the working directory, 26 and 27 the old getdents, 22 to 25 a child, and a script, that are run and waited for, 40 and 41 a robust lock released when its thread ends, 50 to 55 credentials sent through a socket, 60 to 65 a change of the tree, refused, 70 to 73 the calls that only i386 has (the old getrlimit, and a socketcall that is not one or has no arguments), 74 pipe; others are the runtime itself.
func buildGoGuest(t *testing.T, goarch string) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no Go toolchain to build the guest with")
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
		t.Fatalf("cannot build the guest for %s: %v\n%s", goarch, err, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "script"), []byte("#!"+path+" child\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

// A real static 32-bit Go program runs: its runtime starts threads, installs a handler for every signal, reads files, and asks for its process ID, all through the 32-bit ABI's table and the handlers that serve it.
func TestStaticGoProgram32(t *testing.T) {
	goarch, arch := "386", uint32(unix.AUDIT_ARCH_I386)
	if runtime.GOARCH == "arm64" || runtime.GOARCH == "arm" {
		goarch, arch = "arm", unix.AUDIT_ARCH_ARM
	}
	if got := runNarrow(t, buildGoGuest(t, goarch), arch); got != 0 {
		t.Errorf("exit status %d, want 0 (see buildGoGuest for what each means)", got)
	}
}

// hostAudit is the arch the host's own syscalls enter by: what a program run by an emulator makes them as, since the emulator is a native process.
var hostAudit = map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64, "386": unix.AUDIT_ARCH_I386, "arm": unix.AUDIT_ARCH_ARM}[runtime.GOARCH]

// qemuOnPath reports whether qemu-user's emulator for programs of the Go architecture goarch is on the PATH, which is where the supervisor looks for one of its own.
func qemuOnPath(goarch string) bool {
	name := map[string]string{"arm": "arm", "arm64": "aarch64", "386": "i386", "amd64": "x86_64", "riscv64": "riscv64", "ppc64le": "ppc64le"}[goarch]
	for _, candidate := range []string{"qemu-" + name + "-static", "qemu-" + name} {
		if _, err := exec.LookPath(candidate); err == nil {
			return true
		}
	}
	return false
}

// A program of another architecture is supervised as the emulator it runs in, which is a native process whose syscalls are the host's and read through the host's table, with the guest's own memory and layouts translated by the emulator.  Where the host has an emulator registered for it with binfmt_misc, the kernel runs it, and that needs nothing of the supervisor's; where it has none and the supervisor finds one on its PATH, the kernel's refusal is answered by running the program in that.  Either way the same guest passes every check it does as a native 64-bit one, bar the one the emulator cannot give the kernel (a robust list), which the test leaves out.  Each architecture that neither route serves is skipped, as is the whole test where none is.
func TestStaticGoProgramEmulated(t *testing.T) {
	ran := 0
	for _, goarch := range []string{"arm", "arm64", "386", "amd64", "riscv64", "ppc64le"} {
		if goarch == runtime.GOARCH {
			continue
		}
		t.Run(goarch, func(t *testing.T) {
			path := buildGoGuest(t, goarch)
			switch {
			case hostEnters(t, path, hostAudit):
				t.Log("run by the emulator the host has registered for it")
			case unsafe.Sizeof(uintptr(0)) == 8 && kernelRefuses(path) && qemuOnPath(goarch):
				t.Log("refused by the kernel, and run by the supervisor in the emulator on its PATH")
			default:
				t.Skip("this host does not run such programs through an emulator (natively, or not at all), and the supervisor has none on its PATH to run them in")
			}
			if err := os.WriteFile(filepath.Join(filepath.Dir(path), "emulated"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			ran++
			rt := newRT()
			defer rt.Close()
			result, err := rt.Run(context.Background(), path)
			if err != nil {
				t.Fatal(err)
			}
			if result.ExitCode != 0 {
				t.Errorf("exit status %d, want 0 (see buildGoGuest for what each means)", result.ExitCode)
			}
		})
	}
	if ran == 0 {
		t.Skip("this host runs no program of another architecture through an emulator")
	}
}

// siginfoPID is where this build's siginfo_t holds si_pid: after the three ints of its header, at the next boundary a pointer is aligned to.
var siginfoPID = int(unsafe.Sizeof(uintptr(0))) + 8
