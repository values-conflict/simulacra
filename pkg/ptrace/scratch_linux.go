//go:build linux

// Scratch memory: where the supervisor puts what it substitutes into guest syscalls: paths, argument vectors, and socket addresses.  The guest's own strings are never written, and the guest cannot change a substitute before the kernel reads it: each image maps a sealed memfd read-only and shared, which no write, mprotect, or /proc/PID/mem can alter, while the supervisor writes through a mapping it made before sealing.  The one remaining way to change what is at that address is to map over it, and the supervisor sees and refuses those syscalls.

package ptrace

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"sync"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// the kinds of thing put in scratch memory, each with slots of its own
const (
	scratchPath    = iota // a host path
	scratchAddress        // a socket address, and the message header pointing at it
	scratchArgv           // an argument vector
	scratchKinds
)

const (
	pathSlotSize, pathSlots       = 2 * pathMax, 256 // room for the two paths of a rename or link
	addressSlotSize, addressSlots = 256, 1024        // sends block, sometimes for good, so there are many
	argvSlotSize, argvSlots       = 256 << 10, 8     // some thirty thousand arguments

	scratchSize = pathSlotSize*pathSlots + addressSlotSize*addressSlots + argvSlotSize*argvSlots

	shmRemap = 0o40000 // SHM_REMAP
)

// scratchShapes is the size and number of each kind's slots: the number bounds the syscalls using that kind in flight at once among the tasks sharing an image.
var scratchShapes = [scratchKinds]struct{ size, slots int }{
	scratchPath:    {pathSlotSize, pathSlots},
	scratchAddress: {addressSlotSize, addressSlots},
	scratchArgv:    {argvSlotSize, argvSlots},
}

// scratchArena is one scratch mapping.  Tasks that share it, whether by sharing the address space or by inheriting the mapping across fork, take slots of their own for the duration of a syscall.
type scratchArena struct {
	guest uintptr // address of the guest's read-only view
	view  []byte  // the supervisor's writable view of the same pages

	mu    sync.Mutex
	free  [scratchKinds][]int // offsets of the free slots
	tasks int
	unmap func()
}

// newScratchArena sizes, maps, and seals the memfd open as fd in the process pid.
func newScratchArena(pid, fd int) (*scratchArena, error) {
	// ISOLATION: open of a guest descriptor through the host's /proc.
	// Checked against: the supervisor file access rule -- the path is built from a supervised PID and the descriptor an injected memfd_create just returned, not from guest input.
	// Safe because: the file is the anonymous memfd the supervisor itself created.
	f, err := os.OpenFile(fmt.Sprintf("/proc/%d/fd/%d", pid, fd), os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()                                 //nolint:errcheck // the mapping keeps the memfd alive
	if err := f.Truncate(scratchSize); err != nil { // here rather than in the guest, whose RLIMIT_FSIZE would apply
		return nil, err
	}
	view, err := unix.Mmap(int(f.Fd()), 0, scratchSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, err
	}
	a := &scratchArena{view: view}
	a.unmap = sync.OnceFunc(func() { unix.Munmap(view) }) //nolint:errcheck // nothing to do about it
	// from here on, nobody else can obtain a writable view
	if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_FUTURE_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); err != nil {
		a.unmap()
		return nil, fmt.Errorf("seal scratch memfd: %w", err)
	}
	offset := 0
	for kind, shape := range scratchShapes {
		for range shape.slots {
			a.free[kind] = append(a.free[kind], offset)
			offset += shape.size
		}
	}
	runtime.AddCleanup(a, func(unmap func()) { unmap() }, a.unmap) // for tasks that die with the tracer
	return a, nil
}

// alloc takes a free slot of the kind for n bytes, returning the supervisor's view of them, their address in the guest, and the function that frees the slot.
func (a *scratchArena) alloc(kind, n int) (view []byte, guest uintptr, release func(), err error) {
	if n > scratchShapes[kind].size {
		return nil, 0, nil, syscall.E2BIG
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	last := len(a.free[kind]) - 1
	if last < 0 {
		return nil, 0, nil, errors.New("no free scratch slot")
	}
	offset := a.free[kind][last]
	a.free[kind] = a.free[kind][:last]
	release = func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.free[kind] = append(a.free[kind], offset)
	}
	return a.view[offset : offset+n], a.guest + uintptr(offset), release, nil
}

// overlaps reports whether the guest range [addr, addr+length) touches the guest's view.
func (a *scratchArena) overlaps(addr, length uintptr) bool {
	end := addr + length
	if end < addr {
		end = ^uintptr(0)
	}
	return length != 0 && addr < a.guest+scratchSize && end > a.guest
}

// scratchCalls returns the injected syscalls that give a new image its scratch mapping.
func (s *supervisor) scratchCalls(hostPID int, proc *simulation.Process) []injectedCall {
	var (
		fd      = -1
		arena   *scratchArena
		restore func() error
	)
	failed := func(step string, err error) {
		slog.Error("cannot set up scratch memory; syscalls that need a substitution will fail", "pid", proc.VirtualPID(), "step", step, "err", err)
	}
	return []injectedCall{{
		prepare: func(regs *ptraceRegs) (uintptr, [6]uint64, bool) {
			addr, undo, err := s.stackString(hostPID, regs, "scratch")
			if err != nil {
				failed("memfd name", err)
				return 0, [6]uint64{}, false
			}
			restore = undo
			return unix.SYS_MEMFD_CREATE, [6]uint64{uint64(addr), unix.MFD_CLOEXEC | unix.MFD_ALLOW_SEALING}, true
		},
		finish: func(result int64) {
			if err := restore(); err != nil {
				failed("restore stack", err)
			}
			if result < 0 {
				failed("memfd_create", syscall.Errno(-result))
				return
			}
			fd = int(result)
			a, err := newScratchArena(proc.HostTGID(), fd)
			if err != nil { // coverage exception: the memory file was made a moment ago by a task that is stopped, so that only one that is gone since, or one that is not dumpable (which a program that the supervisor has read to run is not), fails it; every other way that the arena fails is its own function's
				failed("map", err)
				return
			}
			arena = a
		},
	}, {
		prepare: func(*ptraceRegs) (uintptr, [6]uint64, bool) {
			if arena == nil {
				return 0, [6]uint64{}, false
			}
			return sysMmap, [6]uint64{0, scratchSize, unix.PROT_READ, unix.MAP_SHARED, uint64(fd), 0}, true
		},
		finish: func(result int64) {
			if result < 0 && result > -4096 {
				failed("mmap", syscall.Errno(-result))
				arena.unmap()
				return
			}
			arena.guest = uintptr(result)
			s.attachArena(hostPID, arena)
		},
	}, {
		prepare: func(*ptraceRegs) (uintptr, [6]uint64, bool) {
			return unix.SYS_CLOSE, [6]uint64{uint64(fd)}, fd >= 0
		},
		finish: func(int64) {},
	}}
}

// attachArena records that the task hostPID uses a.
func (s *supervisor) attachArena(hostPID int, a *scratchArena) {
	a.mu.Lock()
	a.tasks++
	a.mu.Unlock()
	s.arenas.Store(hostPID, a)
}

// inheritArena gives a new task its creator's mapping, which it shares or has a copy of at the same address.
func (s *supervisor) inheritArena(parentHostPID, childHostPID int) {
	if a, ok := s.arenas.Load(parentHostPID); ok {
		s.attachArena(childHostPID, a.(*scratchArena))
	}
}

// detachArena forgets a task's mapping, when it exits or its image is replaced.
func (s *supervisor) detachArena(hostPID int) {
	v, ok := s.arenas.LoadAndDelete(hostPID)
	if !ok {
		return
	}
	a := v.(*scratchArena)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tasks--; a.tasks == 0 {
		a.unmap()
	}
}

// scratch takes n bytes of scratch memory of the kind for the syscall at this entry stop, until its exit stop.  When it cannot, the syscall is failed, never passed through with what the guest wrote, and ok is false.
func (s *supervisor) scratch(ctx *simulation.SyscallCtx, regs *ptraceRegs, kind, n int) (view []byte, guest uintptr, ok bool) {
	view, guest, err := s.tryScratch(ctx, kind, n)
	if err == nil {
		return view, guest, true
	}
	errno, isErrno := err.(syscall.Errno)
	if !isErrno {
		errno = syscall.ENOMEM
	}
	slog.Debug("no scratch memory for a substitution", "pid", ctx.VirtualPID, "nr", ctx.Nr, "bytes", n, "err", err)
	s.intercept(ctx.Thread, regs, negErrno(errno))
	return nil, 0, false
}

// tryScratch is scratch for a caller that can do without: the syscall is left as it is when there is none.
func (s *supervisor) tryScratch(ctx *simulation.SyscallCtx, kind, n int) (view []byte, guest uintptr, err error) {
	v, found := s.arenas.Load(ctx.HostPID)
	if !found {
		return nil, 0, syscall.ENOMEM
	}
	view, guest, release, err := v.(*scratchArena).alloc(kind, n)
	if err != nil {
		return nil, 0, err
	}
	keepScratch(ctx.Thread, release)
	return view, guest, nil
}

// redirectPath points argument i of the current syscall at hostPath for the duration of the syscall, reporting false after failing the syscall when that cannot be done.
func (s *supervisor) redirectPath(ctx *simulation.SyscallCtx, regs *ptraceRegs, i int, hostPath string) bool {
	if len(hostPath) >= pathMax {
		s.intercept(ctx.Thread, regs, negErrno(syscall.ENAMETOOLONG))
		return false
	}
	view, addr, ok := s.scratch(ctx, regs, scratchPath, len(hostPath)+1)
	if !ok {
		return false
	}
	view[copy(view, hostPath)] = 0
	setArg(ctx.Thread, regs, i, uint64(addr))
	return true
}

// keepScratch adds release to what frees the scratch memory of the syscall in flight.
func keepScratch(thread *simulation.TracedThread, release func()) {
	earlier := thread.ScratchRelease
	if earlier == nil {
		thread.ScratchRelease = release
		return
	}
	thread.ScratchRelease = func() {
		release()
		earlier()
	}
}

// releaseScratch frees the scratch memory held for the syscall that was in flight, if any.
func releaseScratch(thread *simulation.TracedThread) {
	if thread.ScratchRelease != nil {
		thread.ScratchRelease()
		thread.ScratchRelease = nil
	}
}

// guardScratch refuses the syscalls that would put other memory where the task's scratch mapping is, reporting whether it did.
func (s *supervisor) guardScratch(ctx *simulation.SyscallCtx, regs *ptraceRegs) bool {
	v, ok := s.arenas.Load(ctx.HostPID)
	if !ok {
		return false
	}
	a, args := v.(*scratchArena), ctx.Args
	var hit bool
	switch ctx.Nr {
	case sysMmap:
		hit = args[3]&unix.MAP_FIXED != 0 && a.overlaps(args[0], args[1])
	case unix.SYS_MUNMAP, unix.SYS_REMAP_FILE_PAGES:
		hit = a.overlaps(args[0], args[1])
	case unix.SYS_MREMAP:
		hit = a.overlaps(args[0], max(args[1], 1)) || args[3]&unix.MREMAP_FIXED != 0 && a.overlaps(args[4], args[2])
	case unix.SYS_SHMAT:
		hit = args[2]&shmRemap != 0 && args[1] < a.guest+scratchSize // the segment's size is not an argument
	}
	if hit {
		slog.Warn("refused a mapping over supervisor memory", "pid", ctx.VirtualPID, "nr", ctx.Nr)
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
	}
	return hit
}
