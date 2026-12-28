//go:build linux

package ptrace

import (
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// A process that cannot be listed through /proc has handed nothing over, and a descriptor that cannot be examined is not one that the guest may change.
func TestStoresChangesOfWhatCannotBeExamined(t *testing.T) {
	s := &supervisor{}
	s.recordHandedFiles(storesNoDescriptor) // no such process
	count := 0
	s.handed.Range(func(any, any) bool { count++; return true })
	if count != 0 {
		t.Errorf("recordHandedFiles of a process that is not there recorded %d files", count)
	}
	if s.changeable(storesNoDescriptor) {
		t.Error("changeable of a descriptor that is not open says that the guest may change it")
	}

	// the same process, which is there, hands over what it has open for writing
	out, err := os.Create(t.TempDir() + "/handed")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close() //nolint:errcheck
	s.recordHandedFiles(os.Getpid())
	handed := false
	s.handed.Range(func(any, any) bool { handed = true; return false })
	if !handed {
		t.Error("recordHandedFiles of this process recorded none of its files that are open for writing")
	}
}

// storesChangeCall makes the supervisor serve the call nr on the descriptor that is a file of memory of this process (a file that no tree holds, which a guest may change), as it is at the entry stop, with the arena of scratch memory that a task has when it has one, and says how the call was left: the registers it will go to the kernel with, and the answer that was put in its place, if any.
func storesChangeCall(t *testing.T, nr uintptr, args [6]uintptr, arena bool) (regs ptraceRegs, view []byte, errno syscall.Errno, answered bool) {
	t.Helper()
	fd, err := unix.MemfdCreate("stores", unix.MFD_CLOEXEC)
	if err != nil {
		t.Skipf("no file of memory: %v", err)
	}
	defer unix.Close(fd) //nolint:errcheck
	sim, proc := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	if arena {
		view = make([]byte, 2*pathMax)
		a := &scratchArena{view: view, guest: 0x10000}
		a.free[scratchPath] = []int{0}
		s.arenas.Store(os.Getpid(), a)
	}
	thread := proc.Thread()
	args[0] = uintptr(fd)
	regs.setNr(regs.numberOf(uint64(nr)))
	for i, a := range args {
		*argReg(&regs, i) = uint64(a)
	}
	ctx := &simulation.SyscallCtx{Sim: sim, Process: proc, Thread: thread, HostPID: os.Getpid(), Nr: nr, Args: args}
	s.changeDescriptor(ctx, &regs, uintptr(fd))
	releaseScratch(thread) // the file that the supervisor pinned
	if thread.HasPendingRaxRewrite {
		errno, answered = syscall.Errno(-int64(thread.PendingRax)), true
	}
	return regs, view, errno, answered
}

// The calls that change the file open as a descriptor, for a file that a guest may change (a file of memory, a pipe, what it was handed to write), are made on the very file that the supervisor pinned, by the path of the pin: fsetxattr and fremovexattr as the calls by path that take the same arguments.
func TestStoresChangeDescriptorByTheNameOfThePin(t *testing.T) {
	for _, tt := range []struct{ from, to uintptr }{
		{unix.SYS_FSETXATTR, unix.SYS_SETXATTR},
		{unix.SYS_FREMOVEXATTR, unix.SYS_REMOVEXATTR},
	} {
		regs, view, errno, answered := storesChangeCall(t, tt.from, [6]uintptr{0, 0x2000, 0x3000, 1}, true)
		if answered {
			t.Fatalf("call %d on a file that the guest may change was answered with %v", tt.from, errno)
		}
		var regsOf ptraceRegs
		regsOf.setNr(regsOf.numberOf(uint64(tt.to)))
		if regs.nr() != regsOf.nr() {
			t.Errorf("call %d goes on as %d, want %d", tt.from, regs.nr(), regsOf.nr())
		}
		if got := *argReg(&regs, 0); got != 0x10000 {
			t.Errorf("call %d has its path at %#x, want the scratch memory's %#x", tt.from, got, 0x10000)
		}
		if path, _, _ := strings.Cut(string(view), "\x00"); !strings.HasPrefix(path, "/proc/") || !strings.Contains(path, "/fd/") {
			t.Errorf("call %d is given the path %q, want one of a descriptor of the supervisor's own", tt.from, path)
		}
		if got := *argReg(&regs, 1); got != 0x2000 || *argReg(&regs, 3) != 1 {
			t.Errorf("call %d has its other arguments changed: %#x, %d", tt.from, got, *argReg(&regs, 3))
		}
	}
}

// A task with no scratch memory to put the path in has the call failed, as every call that needs a substitute is, and never passed on as the guest wrote it; so has a call that is not one that changes a file by descriptor, which is refused as a read-only tree refuses a change.
func TestStoresChangeDescriptorWhereTheCallCannotBeMade(t *testing.T) {
	for name, nr := range map[string]uintptr{
		"fsetxattr":        unix.SYS_FSETXATTR,
		"fchmod":           unix.SYS_FCHMOD,
		"fchown":           unix.SYS_FCHOWN,
		"utimensat":        unix.SYS_UTIMENSAT,
		"fchownat with fd": unix.SYS_FCHOWNAT,
		"fremovexattr":     unix.SYS_FREMOVEXATTR,
	} {
		_, _, errno, answered := storesChangeCall(t, nr, [6]uintptr{}, false)
		if !answered || errno != syscall.ENOMEM {
			t.Errorf("%s with no scratch memory: answered %v with %v, want ENOMEM", name, answered, errno)
		}
	}
	// a call that this is not for: the answer is the one of a read-only tree
	if _, _, errno, answered := storesChangeCall(t, unix.SYS_GETPID, [6]uintptr{}, true); !answered || errno != syscall.EROFS {
		t.Errorf("a call that changes nothing, given to changeDescriptor: answered %v with %v, want EROFS", answered, errno)
	}
}

// A request that a filesystem does not number is an ioctl of the descriptor's own device, which a file of the tree is not: a descriptor that is not open is EBADF as it is for any call, and not the ENOTTY of one that is open and is of the tree.
func TestStoresIoctlOfADescriptorThatIsNotOpen(t *testing.T) {
	sim, proc := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	thread := proc.Thread()
	var regs ptraceRegs
	ctx := &simulation.SyscallCtx{Sim: sim, Process: proc, Thread: thread, HostPID: os.Getpid(), Nr: unix.SYS_IOCTL, Args: [6]uintptr{storesNoDescriptor, 0x4004bc00}}
	s.handleIoctl(ctx, &regs)
	if !thread.HasPendingRaxRewrite || syscall.Errno(-int64(thread.PendingRax)) != syscall.EBADF {
		t.Errorf("ioctl of a descriptor that is not open: answered %v with %v, want EBADF", thread.HasPendingRaxRewrite, syscall.Errno(-int64(thread.PendingRax)))
	}
}
