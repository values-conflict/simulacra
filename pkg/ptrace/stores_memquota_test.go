//go:build linux

package ptrace

import (
	"os"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// storesQuotaDescriptor is the descriptor that the file is open as, in the process of a test.
const storesQuotaDescriptor = 5

// storesQuotaCall is a write by descriptor to the one file of an in-memory tree that has a size limit of 100 bytes, which holds held of them.
type storesQuotaCall struct {
	nr     uintptr
	args   [6]uintptr // the arguments after the descriptor, which is put in the first
	held   int
	narrow bool // the task is a 32-bit one
	// asked is whether the process is one that the kernel can be asked the offset of the descriptor of (this one), and not one that is not there
	asked bool
}

// storesQuotaRun hands the call to the supervisor as it stands at the entry stop, and returns what the supervisor did of it: errno is what it answered in place of the kernel (none if it let the call run), and count the third argument as the kernel is to have it.
func storesQuotaRun(t *testing.T, c storesQuotaCall) (errno syscall.Errno, count uint64) {
	t.Helper()
	tree, err := mem.New(mem.Options{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close() //nolint:errcheck
	h, _, err := tree.Create("/f", 0o644, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if c.held > 0 {
		if _, err := h.WriteAt(make([]byte, c.held), 0); err != nil {
			t.Fatal(err)
		}
	}
	hold := simulation.NewMemHold(h, tree, nil, 0)
	defer hold.Release()

	pid := os.Getpid()
	if !c.asked {
		pid = storesNoDescriptor // no such process, whose descriptors cannot be read
	}
	sim, proc := newTestProc(t, pid)
	proc.SetFD(storesQuotaDescriptor, simulation.FDEntry{Hold: hold})
	thread := proc.Thread()
	if c.narrow {
		thread.ABI = uint8(abiNarrow)
	}
	args := c.args
	args[0] = storesQuotaDescriptor
	ctx := &simulation.SyscallCtx{Sim: sim, Process: proc, Thread: thread, HostPID: pid, Nr: c.nr, Args: args}
	var regs ptraceRegs
	for i, a := range args {
		*argReg(&regs, i) = uint64(a)
	}
	(&supervisor{sim: sim}).handleMemWrite(ctx, &regs)
	if thread.HasPendingRaxRewrite {
		errno = syscall.Errno(-int64(thread.PendingRax))
	}
	return errno, *argReg(&regs, 2)
}

// The offset of a pwritev is two longs, which no ABI pads (arguments 3 and 4 of the call, and of its second form), so a vector that starts at the end of a full file is refused, and one that starts inside it, or at the end of a file that has room, is not.
func TestStoresMemWriteOfAVector(t *testing.T) {
	for _, nr := range []uintptr{unix.SYS_PWRITEV, unix.SYS_PWRITEV2} {
		if errno, _ := storesQuotaRun(t, storesQuotaCall{nr: nr, args: [6]uintptr{0, 0, 1, 100}, held: 100}); errno != syscall.ENOSPC {
			t.Errorf("call %d at the end of a full file: %v, want ENOSPC", nr, errno)
		}
		if errno, _ := storesQuotaRun(t, storesQuotaCall{nr: nr, args: [6]uintptr{0, 0, 1, 40}, held: 100}); errno != 0 {
			t.Errorf("call %d inside a full file: %v, want it to run (a write in place needs no room)", nr, errno)
		}
		if errno, _ := storesQuotaRun(t, storesQuotaCall{nr: nr, args: [6]uintptr{0, 0, 1, 100}, held: 60}); errno != 0 {
			t.Errorf("call %d at the end of a file with room left: %v, want it to run", nr, errno)
		}
	}
}

// Where a write goes is the kernel's to say when the descriptor's offset is what it is written at, and a process that cannot be asked leaves it unsaid: the write is then judged by whether there is any room at all, and let run if there is, since the size that it grows the file to is taken after.
func TestStoresMemWriteAtAnOffsetThatCannotBeTold(t *testing.T) {
	for _, nr := range []uintptr{unix.SYS_WRITE, unix.SYS_WRITEV} {
		if errno, _ := storesQuotaRun(t, storesQuotaCall{nr: nr, args: [6]uintptr{0, 10, 10}, held: 100}); errno != syscall.ENOSPC {
			t.Errorf("call %d to a full tree: %v, want ENOSPC", nr, errno)
		}
		if errno, count := storesQuotaRun(t, storesQuotaCall{nr: nr, args: [6]uintptr{0, 10, 10}, held: 60}); errno != 0 || count != 10 {
			t.Errorf("call %d to a tree with room: answered %v with a count of %d, want it to run as it was", nr, errno, count)
		}
	}
}

// A pwrite of a 32-bit task has its offset in two registers, which the ABIs that pad a 64-bit argument to an even register start one later: the offset that is read is where the call put it, which shows in how much of a write that goes beyond the room is let run.
func TestStoresMemWritePwriteOfANarrowTask(t *testing.T) {
	first := 3
	if narrowPadsWideArgs {
		first = 4
	}
	at := func(offset uint64) [6]uintptr {
		var a [6]uintptr
		a[2] = 60 // the count
		a[first] = uintptr(uint32(offset))
		a[first+1] = uintptr(uint32(offset >> 32))
		return a
	}
	// the file holds 50 of the 100 bytes, so that the file may grow to the 100th
	for _, tt := range []struct {
		offset uint64
		errno  syscall.Errno
		count  uint64
	}{
		{0, 0, 60},                    // the write grows the file by 10, which fits
		{90, 0, 10},                   // what fits of it is written
		{100, syscall.ENOSPC, 60},     // none of it does
		{1 << 32, syscall.ENOSPC, 60}, // an offset that only its high half says
	} {
		errno, count := storesQuotaRun(t, storesQuotaCall{nr: unix.SYS_PWRITE64, args: at(tt.offset), held: 50, narrow: true, asked: true})
		if errno != tt.errno || count != tt.count {
			t.Errorf("a narrow pwrite64 at %d: answered %v with a count of %d, want %v and %d", tt.offset, errno, count, tt.errno, tt.count)
		}
	}
}

// A file whose hold has been let go of is not asked about, since the descriptor it was written by has been closed (which another thread of the guest may do while this one is stopped at its write): the call is the kernel's, and so is a truncate of it.
func TestStoresMemWriteOfAFileThatHasBeenReleased(t *testing.T) {
	tree, err := mem.New(mem.Options{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close() //nolint:errcheck
	h, _, err := tree.Create("/f", 0o644, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	hold := simulation.NewMemHold(h, tree, nil, 0)
	hold.Release() // the last descriptor: the file is closed

	sim, proc := newTestProc(t, os.Getpid())
	proc.SetFD(storesQuotaDescriptor, simulation.FDEntry{Hold: hold})
	thread := proc.Thread()
	s := &supervisor{sim: sim}
	var regs ptraceRegs
	ctx := &simulation.SyscallCtx{Sim: sim, Process: proc, Thread: thread, HostPID: os.Getpid(), Nr: unix.SYS_WRITE, Args: [6]uintptr{storesQuotaDescriptor, 0, 500}}
	s.handleMemWrite(ctx, &regs)
	if thread.HasPendingRaxRewrite || thread.MemSyncHold != nil {
		t.Errorf("a write to a file that was let go of was answered (%v) or noted to be asked of again", thread.HasPendingRaxRewrite)
	}

	ctx.Nr, ctx.Args = unix.SYS_FTRUNCATE, [6]uintptr{storesQuotaDescriptor, 500}
	if s.limitTruncate(ctx, &regs, hold) || thread.HasPendingRaxRewrite || thread.MemSyncHold != nil {
		t.Error("a truncate of a file that was let go of was answered or noted to be asked of again")
	}
}
