//go:build linux

package ptrace

import (
	"bytes"
	"debug/elf"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// execsCreds is the identity of the user running the test, which the files it makes are the owner's of.
func execsCreds() *vfs.Creds {
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	c := &vfs.Creds{RUID: uid, EUID: uid, RGID: gid, EGID: gid}
	if uid == 0 {
		c.Caps = uint64(simulation.AllCaps)
	}
	return c
}

// execsTree is an in-memory tree with the file name in it (of mode 0755, holding data), which the supervisor can run a program from.
func execsTree(t *testing.T, name string, data []byte) *mem.Backend {
	t.Helper()
	tree, err := mem.New(mem.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tree.Close() }) //nolint:errcheck
	h, _, err := tree.Create(name, 0o755, uint32(os.Geteuid()), uint32(os.Getegid()), true)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close() //nolint:errcheck
	if _, err := h.WriteAt(data, 0); err != nil {
		t.Fatal(err)
	}
	return tree
}

// execsNoCopies makes the supervisor unable to make a copy of a program of a tree anywhere: the host will not run one from memory, and the directory it would put a copy in cannot be made.
func execsNoCopies(t *testing.T, s *supervisor) {
	t.Helper()
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "nowhere"))
	s.backings.noMemory = true
	t.Cleanup(s.backings.close)
}

// execsArena makes the scratch mapping of a task out of a memory file of this process, which the supervisor keeps for the task hostPID.
func execsArena(t *testing.T, s *supervisor, hostPID int) *scratchArena {
	t.Helper()
	fd, err := unix.MemfdCreate("arena", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Skipf("no memory file: %v", err)
	}
	defer unix.Close(fd) //nolint:errcheck // the mapping keeps it
	a, err := newScratchArena(os.Getpid(), fd)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.unmap)
	s.arenas.Store(hostPID, a)
	return a
}

// execsContext is the context of a syscall of a task that this process stands in for, whose memory is read by read.
func execsContext(hostPID int, read func(uintptr, []byte) error) *simulation.SyscallCtx {
	return &simulation.SyscallCtx{HostPID: hostPID, Thread: &simulation.TracedThread{}, ReadMem: read}
}

// A file of a tree that cannot be copied anywhere is refused to whatever runs it, a program or an interpreter, with the error that the copy had.
func TestExecsMaterializeNeedsACopy(t *testing.T) {
	s := &supervisor{}
	execsNoCopies(t, s)
	tree := execsTree(t, "/p", []byte("#!/bin/sh\n"))
	r := &vfs.Resolved{Mem: tree, Rel: "/p", Mode: unix.S_IFREG | 0o755}
	if err := s.materialize(r, &execPlan{}, false); err == nil {
		t.Error("a program was made a copy that cannot be made")
	}
	if r.HostPath != "" {
		t.Errorf("the file was given the host path %q", r.HostPath)
	}
	// the other files are what they are
	for name, other := range map[string]*vfs.Resolved{
		"a directory":          {Mem: tree, Rel: "/", Mode: unix.S_IFDIR | 0o755},
		"one with a host path": {Mem: tree, Rel: "/p", HostPath: "/x", Mode: unix.S_IFREG | 0o755},
		"a host file":          {Mode: unix.S_IFREG | 0o755},
	} {
		if err := s.materialize(other, &execPlan{}, false); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What a program is run by, and how, is worked out before the guest's call is touched, and a copy that cannot be made is the guest's error whichever file it is for: the program, its interpreter, or a program of another architecture that an emulator opens by path.
func TestExecsPlanNeedsACopy(t *testing.T) {
	creds := execsCreds()
	opts := vfs.ResolveOpts{Follow: true, Creds: creds}

	t.Run("program", func(t *testing.T) {
		s := &supervisor{}
		execsNoCopies(t, s)
		tree := execsTree(t, "/p", []byte("text"))
		target := &vfs.Resolved{Mem: tree, Rel: "/p", VPath: "/mnt/p", Mode: unix.S_IFREG | 0o755, UID: creds.EUID, GID: creds.EGID}
		if _, err := s.planExec(target, "/mnt/p", "/", execArg{text: "/mnt/p"}, opts, false, false); err == nil {
			t.Error("planExec made a plan for a program that has no copy")
		}
	})

	t.Run("program of another architecture", func(t *testing.T) {
		// run from memory when the kernel runs it, but an emulator is given a path to open, and a descriptor is closed by the exec: so it is a copy on disk
		s := &supervisor{}
		t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "nowhere"))
		t.Cleanup(s.backings.close)
		tree := execsTree(t, "/p", header(elf.ELFCLASS64, elf.ELFDATA2MSB, elf.ET_EXEC, elf.EM_S390, 0))
		target := &vfs.Resolved{Mem: tree, Rel: "/p", VPath: "/mnt/p", Mode: unix.S_IFREG | 0o755, UID: creds.EUID, GID: creds.EGID}
		plan, err := s.planExec(target, "/mnt/p", "/", execArg{text: "/mnt/p"}, opts, false, false)
		if err == nil {
			if plan.run != nil {
				t.Skip("this host did not make the program a copy in memory")
			}
			t.Skip("this host runs no program from memory, and the copy on disk could be made")
		}
		if plan.run != nil || len(plan.memory) != 0 {
			t.Errorf("a plan that failed holds a copy in memory: %+v", plan)
		}
		plan.release()
	})

	t.Run("interpreter", func(t *testing.T) {
		sim, err := simulation.NewSimulation(simulation.Config{ReadOnly: true, TmpfsBackend: simulation.TmpfsBackendBuiltin, Mounts: []simulation.MountSpec{simulation.TmpfsMount("/mnt")}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sim.VFS.Close() }) //nolint:errcheck
		var tree *mem.Backend
		for _, m := range sim.VFS.Mounts() {
			for _, l := range m.Layers {
				if m.Target == "/mnt" && l.Mem != nil {
					tree = l.Mem
				}
			}
		}
		if tree == nil {
			t.Fatal("the tmpfs has no tree")
		}
		h, _, err := tree.Create("/interp", 0o755, creds.EUID, creds.EGID, true)
		if err != nil {
			t.Fatal(err)
		}
		h.Close() //nolint:errcheck
		script := filepath.Join(t.TempDir(), "script")
		if err := os.WriteFile(script, []byte("#!/mnt/interp\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		s := &supervisor{sim: sim}
		execsNoCopies(t, s)
		target := &vfs.Resolved{HostPath: script, VPath: "/script", Mode: unix.S_IFREG | 0o755, UID: creds.EUID, GID: creds.EGID}
		_, err = s.planExec(target, "/script", "/", execArg{text: "/script"}, opts, false, false)
		if err == nil || !strings.Contains(err.Error(), "interpreter /mnt/interp") {
			t.Errorf("planExec = %v, want the error to be the interpreter's", err)
		}
	})
}

// A script that is run by a name that its interpreter cannot open again is refused, as the kernel refuses it, before its interpreter is looked for.
func TestExecsScriptRunByANameThatClosesOnExec(t *testing.T) {
	creds := execsCreds()
	script := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(script, []byte("#!/nonexistent/interpreter\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sim, err := simulation.NewSimulation(simulation.Config{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	s := &supervisor{sim: sim}
	target := &vfs.Resolved{HostPath: script, VPath: script, Mode: unix.S_IFREG | 0o755, UID: creds.EUID, GID: creds.EGID}
	for _, gone := range []bool{false, true} {
		_, err := s.planExec(target, script, "/", execArg{text: script}, vfs.ResolveOpts{Follow: true, Creds: creds}, false, gone)
		want := syscall.ENOENT // the interpreter is not there, or the name is not to be opened again: both are this
		if !errors.Is(err, want) {
			t.Errorf("gone=%t: planExec = %v, want %v", gone, err, want)
		}
		if gone && err != nil && strings.Contains(err.Error(), "interpreter") {
			t.Errorf("gone=%t: the interpreter was looked for: %v", gone, err)
		}
	}
}

// A descriptor that closes on exec says so in /proc, and one that does not, or is not there, does not.
func TestExecsClosesOnExec(t *testing.T) {
	plain, err := unix.Open("/dev/null", unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(plain) //nolint:errcheck
	closing, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(closing) //nolint:errcheck
	pid := os.Getpid()
	if closesOnExec(pid, int32(plain)) {
		t.Error("a descriptor that is inherited closes on exec")
	}
	if !closesOnExec(pid, int32(closing)) {
		t.Error("a descriptor that closes on exec does not")
	}
	if closesOnExec(pid, 1<<20) {
		t.Error("a descriptor that is not there closes on exec")
	}
}

// What a descriptor holds that is not a regular file is no program: the kernel is left to refuse it.
func TestExecsHeldProgram(t *testing.T) {
	pid := os.Getpid()
	file, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close() //nolint:errcheck
	if r, ok := heldProgram(pid, int32(file.Fd()), "/dev/fd/x"); !ok || r.Mode&unix.S_IFMT != unix.S_IFREG || !r.Magic {
		t.Errorf("heldProgram of a file = %+v, %t", r, ok)
	}
	dir, err := os.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close() //nolint:errcheck
	null, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close() //nolint:errcheck
	var p [2]int
	if err := unix.Pipe(p[:]); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(p[0]) //nolint:errcheck
	defer unix.Close(p[1]) //nolint:errcheck
	for name, fd := range map[string]int{"a directory": int(dir.Fd()), "a device": int(null.Fd()), "a pipe": p[0], "nothing": 1 << 20} {
		if r, ok := heldProgram(pid, int32(fd), "/dev/fd/x"); ok {
			t.Errorf("heldProgram of %s = %+v, want none", name, r)
		}
	}
}

// A program the supervisor cannot read is one it cannot say how to run, and a loader that has less than a header is a read that fails.
func TestExecsReadImage(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := readImage(filepath.Join(dir, "nowhere"), 0); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("readImage of a file that is not there = %v", err)
	}
	if os.Geteuid() != 0 {
		if _, err := readImage(write("execonly", []byte("#!/bin/sh\n"), 0o111), 0); !errors.Is(err, syscall.EACCES) {
			t.Errorf("readImage of a file that may not be read = %v", err)
		}
	}
	if _, err := readImage(write("short", []byte("text"), 0o755), elfHeaderLeast); !errors.Is(err, syscall.EIO) {
		t.Errorf("readImage of a file shorter than a header = %v, want EIO", err)
	}
	if img, err := readImage(write("scripted", []byte("#!/bin/sh\n"), 0o755), 0); err != nil || !img.script {
		t.Errorf("readImage of a script = %+v, %v", img, err)
	}
	if _, err := readImage(write("empty-line", []byte("#!\n"), 0o755), 0); !errors.Is(err, syscall.ENOEXEC) {
		t.Errorf("readImage of a script that names nothing = %v, want ENOEXEC", err)
	}
	// what is no regular file
	if _, _, err := openProgram(dir); !errors.Is(err, syscall.EACCES) {
		t.Errorf("openProgram of a directory = %v, want EACCES", err)
	}
	if takesArgv0(filepath.Join(dir, "nowhere")) {
		t.Error("takesArgv0 of a file that is not there")
	}
	if !takesArgv0(write("loader", []byte("\x7fELF--argv0--"), 0o755)) || takesArgv0(write("not-a-loader", []byte("\x7fELF"), 0o755)) {
		t.Error("takesArgv0 does not tell a loader that names the option from one that does not")
	}
	// a file that is not an absolute name is not the one that the kernel would find
	if sameHostFile("relative/ld.so", "/anything") || sameHostFile(filepath.Join(dir, "nowhere"), "/anything") {
		t.Error("sameHostFile of a name that leads nowhere")
	}
}

// A file that cannot be read at all, or whose loader's name is not in it, is an I/O error, as it is for the kernel; and one whose name does not end is not a program that the kernel would run.
func TestExecsParseImageErrors(t *testing.T) {
	if _, errno := parseImage(execsFailingReader{}); errno != syscall.EIO {
		t.Errorf("parseImage of a file that cannot be read = %v, want EIO", errno)
	}
	interp := "/lib/ld.so\x00"
	whole := elfWithLoader(nativeMachine, phdr64Size, interp)
	if _, errno := parseImage(bytes.NewReader(whole)); errno != 0 {
		t.Fatalf("parseImage of a program with a loader = %v", errno)
	}
	if _, errno := parseImage(bytes.NewReader(whole[:len(whole)-3])); errno != syscall.EIO {
		t.Errorf("parseImage of a program whose loader's name is cut short = %v, want EIO", errno)
	}
	if _, errno := parseImage(bytes.NewReader(elfWithLoader(nativeMachine, phdr64Size, "/lib/ld.so"))); errno != syscall.ENOEXEC {
		t.Errorf("parseImage of a program whose loader's name has no end = %v, want ENOEXEC", errno)
	}
}

type execsFailingReader struct{}

func (execsFailingReader) ReadAt([]byte, int64) (int, error) { return 0, errors.New("read failed") }

var _ io.ReaderAt = execsFailingReader{}

// With no descriptor to be had for it, scratch memory is not set up, and what asks for it is told so in the one way that it can be told: the call fails.  A slot is the guest's for as long as its call is in flight.
func TestExecsScratchSlots(t *testing.T) {
	s := &supervisor{}
	a := execsArena(t, s, 4242)
	var held []func()
	for range argvSlots {
		_, _, release, err := a.alloc(scratchArgv, 1)
		if err != nil {
			t.Fatalf("a slot of %d: %v", argvSlots, err)
		}
		held = append(held, release)
	}
	if _, _, _, err := a.alloc(scratchArgv, 1); err == nil || errors.As(err, new(syscall.Errno)) {
		t.Errorf("alloc with no slot free = %v, want an error that is not an errno", err)
	}
	if _, _, _, err := a.alloc(scratchArgv, argvSlotSize+1); err != syscall.E2BIG {
		t.Errorf("alloc of more than a slot holds = %v, want E2BIG", err)
	}
	// the task is told ENOMEM, and the call is made a harmless one that is answered with it
	ctx := execsContext(4242, nil)
	regs := &ptraceRegs{}
	if _, _, ok := s.scratch(ctx, regs, scratchArgv, 1); ok {
		t.Error("scratch gave a slot that is not free")
	}
	if !ctx.Thread.HasPendingRaxRewrite || ctx.Thread.PendingRax != negErrno(syscall.ENOMEM) {
		t.Errorf("the call was left as %t, %#x: want ENOMEM", ctx.Thread.HasPendingRaxRewrite, ctx.Thread.PendingRax)
	}
	if _, _, err := s.tryScratch(ctx, scratchArgv, 1); err == nil {
		t.Error("tryScratch gave a slot that is not free")
	}
	for _, release := range held {
		release()
	}
	view, guest, release, err := a.alloc(scratchArgv, 10)
	if err != nil || len(view) != 10 || guest < a.guest {
		t.Errorf("alloc after the slots were given back = %d bytes at %#x, %v", len(view), guest, err)
	}
	release()
	// a task that has none made is told so too
	if _, _, err := s.tryScratch(execsContext(1, nil), scratchPath, 1); err != syscall.ENOMEM {
		t.Errorf("tryScratch of a task with no scratch memory = %v, want ENOMEM", err)
	}
}

// A host path of as many bytes as a path may hold is too long to give the kernel, though the name the guest gave was not.
func TestExecsRedirectPathTooLong(t *testing.T) {
	s := &supervisor{}
	execsArena(t, s, 4242)
	ctx := execsContext(4242, nil)
	regs := &ptraceRegs{}
	if s.redirectPath(ctx, regs, 0, "/"+strings.Repeat("a", pathMax)) {
		t.Fatal("redirectPath of a path that is too long")
	}
	if !ctx.Thread.HasPendingRaxRewrite || ctx.Thread.PendingRax != negErrno(syscall.ENAMETOOLONG) {
		t.Errorf("the call was left as %t, %#x: want ENAMETOOLONG", ctx.Thread.HasPendingRaxRewrite, ctx.Thread.PendingRax)
	}
}

// The mapping of scratch memory is made of a description that the guest was given, and the supervisor says why when it cannot be: the description is not there, or is not the size it is to be, or cannot be mapped or sealed.
func TestExecsNewScratchArenaFailures(t *testing.T) {
	pid := os.Getpid()
	memfd := func(flags int) int {
		fd, err := unix.MemfdCreate("scratch", flags|unix.MFD_CLOEXEC)
		if err != nil {
			t.Skipf("no memory file: %v", err)
		}
		t.Cleanup(func() { unix.Close(fd) }) //nolint:errcheck
		return fd
	}
	if _, err := newScratchArena(pid, 1<<20); err == nil {
		t.Error("newScratchArena of a descriptor that is not there")
	}
	// one that is sealed against the size that it is to be
	small := memfd(unix.MFD_ALLOW_SEALING)
	if _, err := unix.FcntlInt(uintptr(small), unix.F_ADD_SEALS, unix.F_SEAL_GROW|unix.F_SEAL_SHRINK); err != nil {
		t.Fatal(err)
	}
	if _, err := newScratchArena(pid, small); err == nil {
		t.Error("newScratchArena of a description that cannot be made the size")
	}
	// one that cannot be written through a mapping
	readonly := memfd(unix.MFD_ALLOW_SEALING)
	if err := unix.Ftruncate(readonly, scratchSize); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.FcntlInt(uintptr(readonly), unix.F_ADD_SEALS, unix.F_SEAL_WRITE); err != nil {
		t.Fatal(err)
	}
	if _, err := newScratchArena(pid, readonly); err == nil {
		t.Error("newScratchArena of a description that cannot be mapped to write")
	}
	// and one that cannot be sealed
	unsealable := memfd(0)
	if _, err := newScratchArena(pid, unsealable); err == nil || !strings.Contains(err.Error(), "seal") {
		t.Errorf("newScratchArena of a description that cannot be sealed = %v", err)
	}
}

// A range that wraps round the end of the address space reaches to the end of it.
func TestExecsOverlapsWrapsAround(t *testing.T) {
	a := &scratchArena{guest: 0x7000_0000}
	last := ^uintptr(0)
	tests := []struct {
		name         string
		addr, length uintptr
		want         bool
	}{
		{"before the arena", 0x1000, 0x1000, false},
		{"over the arena", a.guest - 0x1000, 0x2000, true},
		{"a length that wraps from below the arena", 0x1000, last - 0x800, true},
		{"a length that wraps from above the arena", a.guest + scratchSize + 0x1000, last - 0x800, false},
		{"no length", a.guest, 0, false},
	}
	for _, tt := range tests {
		if got := a.overlaps(tt.addr, tt.length); got != tt.want {
			t.Errorf("%s: overlaps(%#x, %#x) = %t, want %t", tt.name, tt.addr, tt.length, got, tt.want)
		}
	}
}

// With no scratch memory a rewritten argument vector cannot be made, and the call is failed with what that says.
func TestExecsArgumentVectorNeedsScratch(t *testing.T) {
	s := &supervisor{}
	read := func(addr uintptr, buf []byte) error { return errors.New("not mapped") }
	head := []execArg{{text: "/bin/interp"}, {text: "script"}}

	t.Run("none made", func(t *testing.T) {
		ctx := execsContext(4242, nil)
		ctx.Args[1] = 0 // a null vector, which holds nothing to read
		if s.redirectArgv(ctx, &ptraceRegs{}, 1, head) {
			t.Error("redirectArgv made a vector with no scratch memory")
		}
		if ctx.Thread.PendingRax != negErrno(syscall.ENOMEM) {
			t.Errorf("the call was left as %#x, want ENOMEM", ctx.Thread.PendingRax)
		}
	})
	t.Run("a vector that is not there", func(t *testing.T) {
		execsArena(t, s, 4242)
		ctx := execsContext(4242, read)
		ctx.Args[1] = 0x1000
		if s.redirectArgv(ctx, &ptraceRegs{}, 1, head) {
			t.Error("redirectArgv of a vector that cannot be read")
		}
		if ctx.Thread.PendingRax != negErrno(syscall.EFAULT) {
			t.Errorf("the call was left as %#x, want EFAULT", ctx.Thread.PendingRax)
		}
	})
	t.Run("no memory for the vector", func(t *testing.T) {
		ctx := execsContext(4242, nil)
		ctx.Args[1] = 0
		_, _, ok := s.layoutArgv(ctx, 1, head, func(kind, n int) ([]byte, uintptr, bool) { return nil, 0, false })
		if ok {
			t.Error("layoutArgv made a vector in memory that it was not given")
		}
	})
}

// An emulator that cannot be given a name or arguments in scratch memory is not run, and the guest gets the kernel's own answer.
func TestExecsEmulationNeedsScratch(t *testing.T) {
	e := &emulation{emulator: "/usr/bin/qemu-test", argv: []execArg{{text: "/usr/bin/qemu-test"}, {text: "-0"}, {text: "prog"}, {text: "/prog"}}}
	t.Run("no scratch memory", func(t *testing.T) {
		s := &supervisor{}
		ctx := execsContext(4242, nil)
		s.prepareEmulation(ctx, 0, e)
		if ctx.Thread.ExecRetry != nil {
			t.Error("an emulator was prepared with no scratch memory")
		}
	})
	t.Run("a vector that is not there", func(t *testing.T) {
		s := &supervisor{}
		execsArena(t, s, 4242)
		ctx := execsContext(4242, func(uintptr, []byte) error { return errors.New("not mapped") })
		ctx.Args[1] = 0x1000
		s.prepareEmulation(ctx, 0, e)
		if ctx.Thread.ExecRetry != nil {
			t.Error("an emulator was prepared for a vector that cannot be read")
		}
	})
	t.Run("a vector that is read", func(t *testing.T) {
		s := &supervisor{}
		execsArena(t, s, 4242)
		ctx := execsContext(4242, func(uintptr, []byte) error { return errors.New("not mapped") })
		ctx.Args[1] = 0
		s.prepareEmulation(ctx, 0, e)
		if ctx.Thread.ExecRetry == nil {
			t.Error("no emulator was prepared for a null vector")
		}
	})
}

// A program of a tree that is to be run from memory is refused to the guest, whole, when there is no scratch memory to name an empty path in; and the descriptor that was made for a program that failed to run is left alone when the guest has closed it.
func TestExecsRunFromMemoryNeedsScratchAndTheDescriptor(t *testing.T) {
	s := &supervisor{}
	ctx := execsContext(4242, nil)
	s.runFromMemory(ctx, &ptraceRegs{}, 0, &execPlan{})
	if ctx.Thread.PendingRax != negErrno(syscall.ENOMEM) {
		t.Errorf("runFromMemory with no scratch memory left the call as %#x, want ENOMEM", ctx.Thread.PendingRax)
	}

	pd := &simulation.ProgramDescriptor{FD: 1 << 20}
	if holdsDescriptor(os.Getpid(), pd) {
		t.Error("holdsDescriptor of a descriptor that is not there")
	}
	null, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(null) //nolint:errcheck
	var st unix.Stat_t
	if err := unix.Fstat(null, &st); err != nil {
		t.Fatal(err)
	}
	if !holdsDescriptor(os.Getpid(), &simulation.ProgramDescriptor{FD: int32(null), Dev: uint64(st.Dev), Ino: uint64(st.Ino)}) {
		t.Error("holdsDescriptor of the file that the descriptor holds")
	}
	if holdsDescriptor(os.Getpid(), &simulation.ProgramDescriptor{FD: int32(null), Dev: uint64(st.Dev), Ino: uint64(st.Ino) + 1}) {
		t.Error("holdsDescriptor of a descriptor that holds another file")
	}

	// the guest has closed the descriptor that the supervisor made for the exec that failed: the call is answered as it was, and nothing is closed
	thread := &simulation.TracedThread{ProgramFD: pd}
	regs := &ptraceRegs{}
	regs.setResult(negErrno(syscall.ENOEXEC))
	if s.closeProgramFD(os.Getpid(), thread, regs) {
		t.Error("closeProgramFD began to close a descriptor that is not there")
	}
	if thread.ProgramFD != nil || thread.HasPendingRaxRewrite {
		t.Errorf("closeProgramFD left the thread as %+v", thread)
	}
}

// The initial program is found as a shell finds a command: an empty entry of the PATH is the directory it is run in, a relative one is relative to it, and what is not found is not a program.
func TestExecsPlanCommand(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"bin", "elsewhere"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script := func(path, interp string) {
		if err := os.WriteFile(path, []byte("#!"+interp+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// the interpreter is a program of the build's own kind, which is the test: a 32-bit build refuses to run a 64-bit program
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	script(filepath.Join(dir, "here"), self)
	script(filepath.Join(dir, "bin", "there"), self)
	script(filepath.Join(dir, "broken"), "/nonexistent/interpreter")
	if err := os.WriteFile(filepath.Join(dir, "elsewhere", "private"), []byte("text"), 0o644); err != nil {
		t.Fatal(err)
	}

	newSupervisor := func(path string) *supervisor {
		sim, err := simulation.NewSimulation(simulation.Config{ReadOnly: true, Environ: []string{"PATH=" + path}})
		if err != nil {
			t.Fatal(err)
		}
		return &supervisor{sim: sim}
	}
	tests := []struct {
		name, command, path string
		want                error // nil: found
	}{
		{"an empty entry is the directory it is run in", "here", ":/nonexistent", nil},
		{"a relative entry is relative to it", "there", "nowhere:bin", nil},
		{"a command that is in no entry", "missing", "bin::elsewhere", syscall.ENOENT},
		{"a file that may not be run is not the command", "private", "elsewhere", syscall.EACCES},
		{"a command whose interpreter is not there", "./broken", "bin", syscall.ENOENT},
		{"a name with a directory is not searched for", "bin/there", "elsewhere", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plan, err := newSupervisor(tt.path).planCommand(tt.command, dir)
			defer plan.release()
			if tt.want == nil && err != nil || tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("planCommand(%q) on PATH=%q = %v, want %v", tt.command, tt.path, err, tt.want)
			}
		})
	}
}

// A thread of this process stands in for a task of the guest that has registered a list of robust futexes, one of whose locks is in memory that cannot be written: the supervisor, which rewrites the owner of a lock the guest holds so that the kernel finds the task's own number in it, leaves what it cannot write, as the kernel does.
func TestExecsRobustLockThatCannotBeWritten(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tid := unix.Gettid()
	sim, proc := newTestProc(t, tid)
	s := &supervisor{sim: sim}
	owner := uint32(proc.VirtualTID())

	// the lock is the first word of a file that is mapped to be read, which no write of the supervisor's reaches
	fd, err := unix.MemfdCreate("lock", unix.MFD_CLOEXEC)
	if err != nil {
		t.Skipf("no memory file: %v", err)
	}
	defer unix.Close(fd) //nolint:errcheck
	if _, err := unix.Pwrite(fd, []byte{byte(owner), byte(owner >> 8), byte(owner >> 16), byte(owner >> 24)}, 0); err != nil {
		t.Fatal(err)
	}
	lock, err := unix.Mmap(fd, 0, pageSize, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(lock) //nolint:errcheck
	// the list is in memory of the process's own, with one entry whose lock is at the offset that leads to the word
	list, err := unix.Mmap(-1, 0, pageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(list) //nolint:errcheck
	head := uintptr(unsafe.Pointer(&list[0]))
	entry := head + 64
	lockAddr := uintptr(unsafe.Pointer(&lock[0]))
	putWord := func(at uintptr, v uintptr) {
		for i := range unsafe.Sizeof(v) {
			list[at-head+i] = byte(v >> (8 * i))
		}
	}
	putWord(head, entry)                              // the first entry
	putWord(head+unsafe.Sizeof(head), lockAddr-entry) // from an entry to its lock
	putWord(head+2*unsafe.Sizeof(head), 0)            // none being taken
	putWord(entry, head)                              // the entry after it is the head: the end of the list
	if _, _, errno := unix.Syscall(unix.SYS_SET_ROBUST_LIST, head, 3*unsafe.Sizeof(head), 0); errno != 0 {
		t.Skipf("set_robust_list: %v", errno)
	}
	defer unix.Syscall(unix.SYS_SET_ROBUST_LIST, 0, 3*unsafe.Sizeof(head), 0) //nolint:errcheck // before the memory goes

	if locks := s.ownedRobustLocks(tid, proc.VirtualTID(), 0); len(locks) != 1 || locks[0] != lockAddr {
		t.Fatalf("the locks of the task are %#x, want the one at %#x", locks, lockAddr)
	}
	s.releaseRobustOnExit(tid, proc, &simulation.TracedThread{})
	ctx := &simulation.SyscallCtx{
		Process: proc, HostPID: tid, Thread: &simulation.TracedThread{},
		ReadMem:  func(addr uintptr, buf []byte) error { return s.readMem(tid, addr, buf) },
		WriteMem: func(addr uintptr, buf []byte) error { return s.writeMem(tid, addr, buf) },
	}
	s.releaseRobustOnExec(ctx)
	if len(ctx.Thread.SavedMem) != 0 {
		t.Errorf("a lock that could not be written was remembered to be put back: %+v", ctx.Thread.SavedMem)
	}
	if got := uint32(lock[0]) | uint32(lock[1])<<8 | uint32(lock[2])<<16 | uint32(lock[3])<<24; got != owner {
		t.Errorf("the lock holds %d, want the guest's own %d", got, owner)
	}
}
