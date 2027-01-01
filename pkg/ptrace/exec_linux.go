//go:build linux

// Running programs.  The kernel looks up two paths of its own accord when it runs a program, a script's interpreter and an ELF program's loader, and would look them up on the host.  The supervisor resolves them in the guest's view instead: it builds a script's argument vector as the kernel would, and where the guest's loader is not the very file the host holds at that path, it runs the guest's loader on the program.

package ptrace

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// maxInterpreters is the kernel's limit on scripts whose interpreters are scripts.
const maxInterpreters = 5

// execArg is an argument of a rewritten vector: the guest's own string at guest, or else text.
type execArg struct {
	text  string
	guest uintptr
}

// execPlan is how the kernel is to be asked to run a program the guest named.
type execPlan struct {
	host string    // the file for the kernel to run
	argv []execArg // replaces the guest's argv[0]; nil leaves the vector as it is
	exec simulation.PendingExec

	emulation *emulation // how to run the program in an emulator, if the kernel will not; nil where none applies

	// run is the description of a file of memory that the kernel is to run in place of the path host, which is only the way the supervisor reads it by (nil where host is a file of the host's, or of the store's directory); the plan owns it until it hands it to the guest.
	run *os.File
	// memory are the files of memory that the plan has read programs from, by the path they were read by (the one that is run is moved to run).
	memory map[string]*os.File
}

// release closes what the plan opened and did not hand on.
func (p *execPlan) release() {
	for _, f := range p.memory {
		f.Close() //nolint:errcheck // only read
	}
	p.memory = nil
	p.run.Close() //nolint:errcheck // nil if it was handed on
	p.run = nil
}

// materialize gives a regular file of an in-memory tree a host path to be read from, and run from, which is a copy of it that the supervisor keeps (backing_linux.go): a file of memory, which is read by the supervisor's own descriptor of it and run through a description given to the guest, or a file of the store's directory (disk, or where the host will not run one of memory); any other file has its own.
func (s *supervisor) materialize(r *vfs.Resolved, plan *execPlan, disk bool) error {
	if r.Mem == nil || r.HostPath != "" || r.Magic || r.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil
	}
	host, f, err := s.backings.program(r.Mem, r.Rel, disk)
	if err != nil {
		return vfs.ErrnoOf(err)
	}
	r.HostPath = host
	if f != nil {
		if plan.memory == nil {
			plan.memory = map[string]*os.File{}
		}
		plan.memory[host] = f
	}
	return nil
}

// planExec decides how to run target, which the guest named as named.  cwd anchors relative interpreter names.  held is a descriptor of the guest's own with no virtual path, whose permissions are the kernel's business.  gone is that the guest ran target by a name that closes on exec (a descriptor, or a directory that a relative name is of), which a script's interpreter could not open it by, so that the kernel refuses to run a script that way.
func (s *supervisor) planExec(target *vfs.Resolved, named, cwd string, argv0 execArg, opts vfs.ResolveOpts, held, gone bool) (execPlan, error) {
	var plan execPlan
	cur, name := target, named
	opts.Follow = true
	lookup := func(interp string) (*vfs.Resolved, error) {
		r, err := s.sim.VFS.Resolve(guestJoin(opts, cwd, interp), opts)
		if err != nil {
			return nil, fmt.Errorf("interpreter %s: %w", interp, vfs.ErrnoOf(err))
		}
		if err := s.materialize(r, &plan, false); err != nil {
			return nil, fmt.Errorf("interpreter %s: %w", interp, err)
		}
		return r, nil
	}
	if err := s.materialize(target, &plan, false); err != nil {
		return plan, err
	}
	var img image
	for depth := 0; ; depth++ {
		if depth > maxInterpreters {
			return plan, syscall.ELOOP
		}
		if depth > 0 || !held {
			if errno := executeErrno(cur, opts.Creds); errno != 0 {
				return plan, errno
			}
		}
		var err error
		if img, err = readImage(cur.HostPath, 0); err != nil {
			return plan, err
		}
		if f := plan.memory[cur.HostPath]; f != nil && img.emu != nil && !img.native {
			// a program that the kernel does not run itself (not even as a 32-bit one) is run by an emulator that the kernel chooses (binfmt_misc) or that the supervisor runs it in, which is given its path to open: a descriptor is closed by the exec before the emulator could
			delete(plan.memory, cur.HostPath)
			f.Close() //nolint:errcheck // only read
			cur.HostPath = ""
			if err := s.materialize(cur, &plan, true); err != nil {
				return plan, err
			}
		}
		if !img.script {
			break
		}
		if depth == 0 && gone {
			return plan, syscall.ENOENT // before the interpreter is looked for, as the kernel does
		}
		// the interpreter, its argument, and the script's name take the place of argv[0]
		head := []execArg{{text: img.interp}}
		if img.arg != "" {
			head = append(head, execArg{text: img.arg})
		}
		head = append(head, execArg{text: name})
		if plan.argv != nil {
			head = append(head, plan.argv[1:]...)
		}
		plan.argv, name = head, img.interp
		if cur, err = lookup(img.interp); err != nil {
			return plan, err
		}
	}

	plan.host = cur.HostPath
	if img.emu != nil && !cur.Magic {
		plan.emulation = planEmulation(img.emu, cur.VPath, named, argv0, plan.argv)
	}
	loaded := false
	if img.native && img.interp != "" {
		loader, err := lookup(img.interp)
		if err != nil {
			return plan, err
		}
		if !sameHostFile(img.interp, loader.HostPath) {
			if cur.Magic {
				return plan, fmt.Errorf("the guest's loader %s cannot be run on a program with no path: %w", img.interp, syscall.ENOENT)
			}
			if err := checkLoader(loader, opts.Creds); err != nil {
				return plan, fmt.Errorf("loader %s: %w", img.interp, err)
			}
			first, rest := argv0, []execArg(nil)
			if plan.argv != nil {
				first, rest = plan.argv[0], plan.argv[1:]
			}
			head := []execArg{first}
			if takesArgv0(loader.HostPath) {
				head = append(head, execArg{text: "--argv0"}, first)
			}
			plan.argv = append(append(head, execArg{text: cur.VPath}), rest...)
			plan.host, loaded = loader.HostPath, true
		}
	}

	if f := plan.memory[plan.host]; f != nil {
		plan.run = f // what the kernel runs is a description of it, since the path is only for the supervisor
		delete(plan.memory, plan.host)
	}

	plan.exec.Path = cur.VPath
	if !cur.Magic && (loaded || cur.HostPath != cur.VPath) {
		plan.exec.Exe = cur.VPath
	}
	// the kernel names a task from the path it runs, and from a descriptor that is its number
	if comm := path.Base(named); plan.run != nil || truncateComm(comm) != truncateComm(path.Base(plan.host)) {
		plan.exec.Comm = comm
	}
	return plan, nil
}

func truncateComm(name string) string { return name[:min(len(name), commLen)] }

// executeErrno is why r may not be executed by creds, if it may not.
func executeErrno(r *vfs.Resolved, creds *vfs.Creds) syscall.Errno {
	if r.Mode&unix.S_IFMT != unix.S_IFREG || r.NobodyMayExecute() || !r.HasAccessPerm(creds, 0o111) || r.Mount != nil && r.Mount.NoExec {
		return syscall.EACCES
	}
	return 0
}

// handleMmap refuses to map a file of a noexec mount as code, as execve refuses to run it.  Other mappings are the kernel's: one that is shared and writable needs a descriptor open for writing.
func (s *supervisor) handleMmap(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	if ctx.Args[2]&unix.PROT_EXEC == 0 || ctx.Args[3]&unix.MAP_ANONYMOUS != 0 {
		return
	}
	e, ok := ctx.Process.GetFD(simulation.VirtualFD(int32(ctx.Args[4])))
	if !ok || e.VFSPath == "" {
		return
	}
	if r, err := s.sim.VFS.Resolve(e.VFSPath, resolveOpts(ctx.Process, true)); err == nil && r.Mount.NoExec {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EPERM))
	}
}

// openProgram opens the host file of a program the guest is about to run, and says how long it is.
func openProgram(host string) (*os.File, int64, error) {
	// ISOLATION: open of a program file.
	// Checked against: the supervisor file access rule -- host is what the VFS resolved, or one of the calling task's own descriptors.
	// Safe because: opened read-only, without blocking, and only a regular file is read.
	f, err := os.OpenFile(host, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, 0, vfs.ErrnoOf(err) // a program the supervisor cannot read cannot be supervised either
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close() //nolint:errcheck // read only
		return nil, 0, syscall.EACCES
	}
	return f, info.Size(), nil
}

// readImage reads what the program file at host says about how to run it.  A file shorter than least bytes is an I/O error, as it is to the kernel where it reads a header of that size whole.
func readImage(host string, least int64) (image, error) {
	f, size, err := openProgram(host)
	if err != nil {
		return image{}, err
	}
	defer f.Close() //nolint:errcheck // read only
	if size < least {
		return image{}, syscall.EIO
	}
	img, errno := parseImage(f)
	if errno != 0 {
		return image{}, errno
	}
	return img, nil
}

// checkLoader reports why the guest's file cannot be run as an ELF loader.  Run directly, a script or a program with a loader of its own would have the kernel look names up on the host.
func checkLoader(r *vfs.Resolved, creds *vfs.Creds) error {
	if errno := executeErrno(r, creds); errno != 0 {
		return errno
	}
	img, err := readImage(r.HostPath, elfHeaderLeast)
	if err != nil {
		return err
	}
	if !img.native || img.interp != "" {
		return syscall.ELIBBAD
	}
	return nil
}

// takesArgv0 reports whether the loader at host can be told the program's argv[0] (glibc since 2.33, and musl).  Both spell the option's name out in their binaries.
func takesArgv0(host string) bool {
	f, _, err := openProgram(host)
	if err != nil {
		return false
	}
	defer f.Close() //nolint:errcheck // read only
	var content bytes.Buffer
	if _, err := content.ReadFrom(f); err != nil { // coverage exception: checkLoader has read the same file a moment ago, and a regular file that was opened is read to its end
		return false
	}
	return bytes.Contains(content.Bytes(), []byte("argv0"))
}

// sameHostFile reports whether the kernel, looking name up on the host, would find the file at resolved.
func sameHostFile(name, resolved string) bool {
	if !path.IsAbs(name) {
		return false
	}
	// ISOLATION: stat of a host path that a guest program names as its ELF loader.
	// Checked against: the supervisor file access rule -- nothing is read; the answer only decides whether the kernel's own lookup of the name would reach the file the guest's view holds.
	// Safe because: when it would not, the kernel is never given that name to look up.
	named, err := os.Stat(name)
	if err != nil {
		return false
	}
	// ISOLATION: stat of the resolved loader.
	// Checked against: the supervisor file access rule -- resolved is what the VFS resolved.
	// Safe because: only metadata is read.
	held, err := os.Stat(resolved)
	return err == nil && os.SameFile(named, held)
}

// ---- execve ------------------------------------------------------------------

// handleExecve substitutes into execve(2) the program the kernel is to run, with the argument vector that takes, and records what the new image will be for its PTRACE_EVENT_EXEC stop.
func (s *supervisor) handleExecve(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	ctx.Thread.Exec = simulation.PendingExec{} // a failed execve must not leave its target to a later one
	dirfd, pathArg, flags := atFDCWD, 0, uintptr(0)
	if ctx.Nr == unix.SYS_EXECVEAT {
		dirfd, pathArg, flags = ctx.Args[0], 1, ctx.Args[4]
		if uint32(flags)&^(unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW) != 0 { // before the kernel looks at the name
			s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
			return
		}
	}
	vpath, byFD, ok := s.virtualPath(ctx, regs, dirfd, ctx.Args[pathArg], flags&unix.AT_EMPTY_PATH != 0)
	if !ok {
		return
	}

	var target *vfs.Resolved
	named, held, pathOnly := vpath, false, false
	// viaFD is that the name is relative to a descriptor, which a script's interpreter would have to find it by
	viaFD := byFD
	if byFD { // runs the descriptor the guest already holds
		fd := int32(dirfd)
		named = fmt.Sprintf("/dev/fd/%d", fd)
		e, found := ctx.Process.GetFD(simulation.VirtualFD(fd))
		byName, name := found && e.VFSPath != "", e.VFSPath
		if byName && e.Hold == nil { // a file of a tree is held by itself, and the rest are found by the name that they have now
			var state heldName
			if name, state = s.heldNameOf(ctx, dirfd, e); state == heldNone {
				byName = false // it has none (it was removed, or replaced): the kernel runs the file the descriptor holds
			}
		}
		if byName {
			pathOnly = e.PathOnly
			if target, ok = s.resolve(ctx, regs, name, false); !ok {
				return
			}
		} else if target, ok = heldProgram(ctx.HostPID, fd, named); ok {
			held = true
		} else {
			return // the kernel's to refuse
		}
	} else {
		if target, ok = s.resolve(ctx, regs, vpath, flags&unix.AT_SYMLINK_NOFOLLOW == 0); !ok {
			return
		}
		if target.IsSymlink {
			s.intercept(ctx.Thread, regs, negErrno(syscall.ELOOP))
			return
		}
		// a script's interpreter is given the name as the guest wrote it, where that means the same to it
		raw, errno := readPath(ctx.ReadMem, ctx.Args[pathArg])
		if errno == 0 && raw != "" && (atCWD(dirfd) || raw[0] == '/') {
			named = raw
		}
		viaFD = errno == 0 && raw != "" && !atCWD(dirfd) && raw[0] != '/'
	}

	w := ptrSize(abi(ctx.Thread.ABI))
	argv0, errno := argvHead(ctx.ReadMem, ctx.Args[pathArg+1], w)
	if errno != 0 {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return
	}
	gone := viaFD && closesOnExec(ctx.HostPID, int32(dirfd))
	plan, err := s.planExec(target, named, ctx.Process.CWD(), argv0, resolveOpts(ctx.Process, true), held, gone)
	defer plan.release() // what the guest was not given
	if err != nil {
		s.intercept(ctx.Thread, regs, negErrno(vfs.ErrnoOf(err)))
		return
	}
	if byFD && plan.argv == nil && !(pathOnly && plan.run != nil) { // an O_PATH descriptor of a file of memory is a name that the kernel has no file for
		plan.exec.Comm = "" // the kernel names it from the descriptor
		ctx.Thread.Exec = plan.exec
		return
	}
	if plan.argv != nil && !s.redirectArgv(ctx, regs, pathArg+1, plan.argv) {
		return
	}
	if plan.run != nil {
		ctx.Thread.Exec = plan.exec
		s.runFromMemory(ctx, regs, pathArg, &plan)
		return
	}
	if s.redirectPath(ctx, regs, pathArg, plan.host) {
		ctx.Thread.Exec = plan.exec
		if plan.emulation != nil && !byFD {
			s.prepareEmulation(ctx, pathArg, plan.emulation)
		}
	}
}

// closesOnExec reports whether the descriptor fd of the task hostPID closes when the task runs another program.
func closesOnExec(hostPID int, fd int32) bool {
	// ISOLATION: read of the host's /proc for one descriptor of one supervised task.
	// Checked against: the supervisor file access rule -- the path is built from the ID of a supervised task and one of its descriptors.
	// Safe because: nothing is modified, and what is read, the open flags, decides only whether a script that is run by that descriptor is refused, as the kernel refuses it.
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/fdinfo/%d", hostPID, fd))
	if err != nil {
		return false
	}
	_, rest, found := strings.Cut(string(data), "flags:")
	flags, _, _ := strings.Cut(rest, "\n")
	n, err := strconv.ParseUint(strings.TrimSpace(flags), 8, 32)
	return found && err == nil && n&unix.O_CLOEXEC != 0
}

// heldProgram describes the file open as fd in the task hostPID, which the VFS did not open.
func heldProgram(hostPID int, fd int32, vpath string) (*vfs.Resolved, bool) {
	host := fmt.Sprintf("/proc/%d/fd/%d", hostPID, fd)
	// ISOLATION: stat of a guest descriptor through the host's /proc.
	// Checked against: the supervisor file access rule -- the path is built from a supervised task ID and a number.
	// Safe because: it leads only to what the guest already holds open.
	info, err := os.Stat(host)
	if err != nil {
		return nil, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() {
		return nil, false // what is no regular file (a directory, a pipe, a socket, a device) is the kernel's to refuse, with EACCES
	}
	return &vfs.Resolved{VPath: vpath, HostPath: host, Magic: true, Info: info, Mode: st.Mode, UID: st.Uid, GID: st.Gid}, true
}

// ptrSize is the width of a pointer of the ABI: 8 bytes, or 4 for a 32-bit one.
func ptrSize(a abi) uintptr {
	if a == abiNarrow {
		return 4
	}
	return 8
}

// word reads a pointer of w bytes (4 or 8) from the start of b.
func word(b []byte, w uintptr) uintptr {
	if w == 4 {
		return uintptr(binary.LittleEndian.Uint32(b))
	}
	return uintptr(binary.LittleEndian.Uint64(b))
}

// appendWord appends the pointer p as w bytes (4 or 8).
func appendWord(b []byte, p uintptr, w uintptr) []byte {
	if w == 4 {
		return binary.LittleEndian.AppendUint32(b, uint32(p))
	}
	return binary.LittleEndian.AppendUint64(b, uint64(p))
}

// argvHead returns argv[0] of the vector at addr of pointers w bytes wide, which may be null or empty.
func argvHead(read func(uintptr, []byte) error, addr, w uintptr) (execArg, syscall.Errno) {
	if addr == 0 {
		return execArg{}, 0
	}
	var buf [8]byte
	if err := read(addr, buf[:w]); err != nil {
		return execArg{}, syscall.EFAULT
	}
	return execArg{guest: word(buf[:], w)}, 0
}

// readPointers reads the null-terminated array of pointers w bytes wide at addr (null itself being empty), E2BIG beyond limit entries.
func readPointers(read func(uintptr, []byte) error, addr uintptr, limit int, w uintptr) ([]uintptr, syscall.Errno) {
	var out []uintptr
	var chunk [512]byte
	for addr != 0 {
		at := addr + w*uintptr(len(out))
		// never past the page the terminator might end in, though one entry may straddle two
		n := max(int(w), min(len(chunk), int(pageSize-at%pageSize))&^int(w-1))
		if err := read(at, chunk[:n]); err != nil {
			return nil, syscall.EFAULT
		}
		for b := chunk[:n]; len(b) > 0; b = b[w:] {
			p := word(b, w)
			if p == 0 {
				return out, 0
			}
			if len(out) == limit {
				return nil, syscall.E2BIG
			}
			out = append(out, p)
		}
	}
	return out, 0
}

// redirectArgv points argument i of the current syscall at a copy of the vector it names, with head in place of the first entry.
func (s *supervisor) redirectArgv(ctx *simulation.SyscallCtx, regs *ptraceRegs, i int, head []execArg) bool {
	alloc := func(kind, n int) ([]byte, uintptr, bool) { return s.scratch(ctx, regs, kind, n) }
	addr, errno, ok := s.layoutArgv(ctx, i, head, alloc)
	if errno != 0 {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return false
	}
	if !ok {
		return false
	}
	setArg(ctx.Thread, regs, i, uint64(addr))
	return true
}

// layoutArgv builds in memory that alloc gives (the kind and size it is asked for) the argument vector whose first arguments are head, followed by the guest's own from its second, which the vector at argument i of the syscall holds.  It gives the guest address of the vector.  An errno is the guest's own vector being unreadable; ok is false when alloc gave no memory, which it has dealt with itself.
func (s *supervisor) layoutArgv(ctx *simulation.SyscallCtx, i int, head []execArg, alloc func(kind, n int) ([]byte, uintptr, bool)) (addr uintptr, errno syscall.Errno, ok bool) {
	w := ptrSize(abi(ctx.Thread.ABI))
	rest, errno := readPointers(ctx.ReadMem, ctx.Args[i], argvSlotSize/int(w), w)
	if errno != 0 {
		return 0, errno, false
	}
	if len(rest) > 0 {
		rest = rest[1:]
	}
	strings := int(w) * (len(head) + len(rest) + 1) // where the new strings start, after the array
	size := strings
	for _, a := range head {
		if a.guest == 0 {
			size += len(a.text) + 1
		}
	}
	kind := scratchArgv
	if size <= pathSlotSize { // as nearly all are: spare the few large slots, which many threads spawning at once would exhaust
		kind = scratchPath
	}
	view, addr, ok := alloc(kind, size)
	if !ok {
		return 0, 0, false
	}
	pointers := make([]byte, 0, strings)
	for _, a := range head {
		p := a.guest
		if p == 0 {
			p = addr + uintptr(strings)
			strings += copy(view[strings:], a.text)
			view[strings] = 0
			strings++
		}
		pointers = appendWord(pointers, p, w)
	}
	for _, p := range rest {
		pointers = appendWord(pointers, p, w)
	}
	copy(view, appendWord(pointers, 0, w))
	return addr, 0, true
}

// applyExecTransition applies what execve does to a process's identity for the program at the virtual path name ("" if it has none): SUID sets euid = file uid; SGID on a regular file sets egid = file gid; and the saved and file-system IDs become the effective ones, whatever the file is, with the capability sets that an exec gives (which the first program of a simulation, atStart, has only if the bits of its file changed the identity: it has the sets that the flags made).  nosuid mounts suppress the bits.  The new image is dumpable unless its identity changed.
func (s *supervisor) applyExecTransition(proc *simulation.Process, name string, atStart bool) {
	var uid, gid uint32
	var setuid, setgid bool
	proc.SetExeFile(0, 0, false)
	if name != "" {
		if r, err := s.sim.VFS.Resolve(name, resolveOpts(proc, true)); err == nil {
			if st, err := r.StatT(); err == nil { // what the process runs, which nobody may open for writing while it does
				proc.SetExeFile(uint64(st.Dev), uint64(st.Ino), true)
			}
			if !r.Mount.NoSUID {
				uid, gid = r.UID, r.GID
				setuid, setgid = r.Mode&unix.S_ISUID != 0, r.Mode&unix.S_ISGID != 0 && r.Mode&unix.S_IFMT == unix.S_IFREG
			}
		}
	}
	dumpable := 1
	exec := proc.Creds().Exec
	if atStart {
		exec = proc.Creds().ExecAtStart
	}
	if exec(uid, gid, setuid, setgid) {
		dumpable = 0
	}
	proc.SetDumpable(dumpable)
}
