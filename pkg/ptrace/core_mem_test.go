//go:build linux

package ptrace

import (
	"bytes"
	"errors"
	"os"
	"syscall"
	"testing"
	"unsafe"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// coreTwoPages maps two pages of this process's memory, the second of them past the end of the file that they are mapped from, so that a read or a write that starts in the first and runs on into the second comes up short, as one does for a guest that has unmapped what the supervisor is about to touch (the kernel cannot fetch the page, and gives up on it as it does for one that is not there).  It returns the address of the first page, and the size of a page.  The second page is not unmapped, which would leave a gap for any other thread of the process to map something in, and the next read to succeed.
func coreTwoPages(t *testing.T) (addr uintptr, page int) {
	t.Helper()
	page = os.Getpagesize()
	f, err := os.CreateTemp(t.TempDir(), "pages")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(int64(page)); err != nil {
		t.Fatal(err)
	}
	mem, err := syscall.Mmap(int(f.Fd()), 0, 2*page, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Munmap(mem) }) //nolint:errcheck // the pages are ours
	return uintptr(unsafe.Pointer(&mem[0])), page
}

// coreMemAccess is a way of reading and writing a task's memory: the two that the supervisor has, each with the pair of functions that does it.
var coreMemAccess = []struct {
	name  string
	read  func(pid int, addr uintptr, buf []byte) error
	write func(pid int, addr uintptr, buf []byte) error
}{
	{"process_vm", readMemProcessVM, writeMemProcessVM},
	{"procfs", readMemProcfs, writeMemProcfs},
}

// Whichever way memory is read and written, a request for no bytes is answered without a look at the task, and a request that runs into memory that is not there is an error and not a short answer that would be taken for the whole.
func TestCoreMemoryAccessEdges(t *testing.T) {
	addr, page := coreTwoPages(t)
	pid := os.Getpid()
	for _, access := range coreMemAccess {
		t.Run(access.name, func(t *testing.T) {
			// nothing to move, and a task that is not there to move it for
			if err := access.read(-1, 0, nil); err != nil {
				t.Errorf("read of no bytes: %v", err)
			}
			if err := access.write(-1, 0, nil); err != nil {
				t.Errorf("write of no bytes: %v", err)
			}

			// what is written is what is read
			want := []byte("a word of memory")
			if err := access.write(pid, addr, want); err != nil {
				t.Fatalf("write: %v", err)
			}
			got := make([]byte, len(want))
			if err := access.read(pid, addr, got); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("read back %q, %v; want %q", got, err, want)
			}

			// across the end of what is mapped: the first page is there, the second is not
			span := make([]byte, 16)
			start := addr + uintptr(page) - 8
			if err := access.read(pid, start, span); err == nil {
				t.Error("a read that runs into unmapped memory succeeded")
			}
			if err := access.write(pid, start, span); err == nil {
				t.Error("a write that runs into unmapped memory succeeded")
			}
			// and at an address that nothing is mapped at
			if err := access.read(pid, 0, span); err == nil {
				t.Error("a read of address 0 succeeded")
			}
			if err := access.write(pid, 0, span); err == nil {
				t.Error("a write at address 0 succeeded")
			}
		})
	}
}

// A task whose memory cannot be opened is an error of the open, for the read and for the write.
func TestCoreProcfsMemoryOfNoTaskIsAnError(t *testing.T) {
	buf := make([]byte, 4)
	if err := readMemProcfs(-1, 0, buf); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("read of a task that is not there: %v", err)
	}
	if err := writeMemProcfs(-1, 0, buf); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("write to a task that is not there: %v", err)
	}
}

// A process_vm call that moves some of the bytes and not all is EIO, which is what the supervisor makes of a short answer: process_vm_readv gives the count that it moved, and no error, where it stopped for a page that is not there.
func TestCoreProcessVMShortAnswerIsEIO(t *testing.T) {
	addr, page := coreTwoPages(t)
	span := make([]byte, 16)
	start := addr + uintptr(page) - 8
	if err := readMemProcessVM(os.Getpid(), start, span); !errors.Is(err, syscall.EIO) {
		t.Errorf("read: %v, want EIO", err)
	}
	if err := writeMemProcessVM(os.Getpid(), start, span); !errors.Is(err, syscall.EIO) {
		t.Errorf("write: %v, want EIO", err)
	}
}

// Where process_vm_readv is not there (a kernel built without it), the probe says so and the supervisor reads and writes through /proc.
func TestCoreMemoryFallsBackToProcfsWhereProcessVMIsNot(t *testing.T) {
	if crossMemAttachWorks(-1) {
		t.Error("process_vm_readv through a task that is not there is said to work")
	}

	was := probeCrossMemAttach() // the real probe has run, so that the answer set below is not overwritten by it
	crossMemAttachAvailable.Store(false)
	t.Cleanup(func() { crossMemAttachAvailable.Store(was) })

	sim, err := simulation.NewSimulation(simulation.Config{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	s := &supervisor{sim: sim}
	addr, _ := coreTwoPages(t)
	want := []byte("by way of /proc")
	if err := s.writeMem(os.Getpid(), addr, want); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(want))
	if err := s.readMem(os.Getpid(), addr, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("read back %q, %v; want %q", got, err, want)
	}
	// /proc/PID/mem of a task that is not there fails on the open, which process_vm_readv would not (it answers ESRCH, or EINVAL): the error is the open's
	if err := s.readMem(-1, 0, got); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("read through /proc of a task that is not there: %v", err)
	}
	if err := s.writeMem(-1, 0, got); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("write through /proc of a task that is not there: %v", err)
	}
}
