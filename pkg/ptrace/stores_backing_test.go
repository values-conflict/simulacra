//go:build linux

package ptrace

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// storesFailure is a call that a thread of the test is made to fail: nr is the call, errno what it is answered, and where mask is not zero, only a call whose argument number arg, masked, is value (the flags of an open, say).
type storesFailure struct {
	nr    uintptr
	errno syscall.Errno
	arg   int
	mask  uint32
	value uint32
}

// storesOnAFailingThread runs fn on a thread of its own, which a seccomp filter makes fail the calls that are listed: the answer of a host that refuses what the supervisor asks of it (a kernel that has no file of memory to run, one that does not mount /proc, a process with no descriptors left), which no test is to arrange by changing the host.  The filter is the thread's alone, and cannot be taken off it, so the thread ends with fn: a goroutine that exits while it holds its thread ends the thread as well.  The calls are of the build's own ABI (the filter does not look at the architecture).
func storesOnAFailingThread(t *testing.T, failures []storesFailure, fn func()) {
	t.Helper()
	// each failure is a block of instructions, which ends with a return of the errno, and which a call that is not the one it is for, or whose argument is not the one it is for, skips to the next of
	const (
		load = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jump = unix.BPF_JMP | unix.BPF_K
	)
	var prog []unix.SockFilter
	for _, f := range failures {
		fail := unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(f.errno)}
		if f.mask == 0 {
			prog = append(prog,
				unix.SockFilter{Code: load, K: 0}, // the number of the call
				unix.SockFilter{Code: jump | unix.BPF_JEQ, K: uint32(f.nr), Jt: 0, Jf: 1},
				fail)
			continue
		}
		prog = append(prog,
			unix.SockFilter{Code: load, K: 0},
			unix.SockFilter{Code: jump | unix.BPF_JEQ, K: uint32(f.nr), Jt: 0, Jf: 4},
			unix.SockFilter{Code: load, K: uint32(16 + 8*f.arg)}, // the low half of the argument, on a little-endian machine
			unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: f.mask},
			unix.SockFilter{Code: jump | unix.BPF_JEQ, K: f.value, Jt: 0, Jf: 1},
			fail)
	}
	prog = append(prog, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW})

	skipped := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // and never unlocked, so that the thread goes with the goroutine
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			skipped <- "no_new_privs: " + err.Error()
			return
		}
		fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
		if _, _, errno := unix.Syscall(unix.SYS_PRCTL, unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&fprog))); errno != 0 {
			skipped <- "seccomp: " + errno.Error()
			return
		}
		fn()
	}()
	<-done
	select {
	case why := <-skipped:
		t.Skip("this host does not let a test fail its own calls:", why)
	default:
	}
}

// storesTreeWithProgram makes an in-memory tree that holds a file /prog of a few bytes (and a directory /dir), for the backing store to copy.
func storesTreeWithProgram(t *testing.T) *mem.Backend {
	t.Helper()
	tree, err := mem.New(mem.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tree.Close() }) //nolint:errcheck
	h, _, err := tree.Create("/prog", 0o755, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() }) //nolint:errcheck
	if _, err := h.WriteAt([]byte("#!/bin/true\n"), 0); err != nil {
		t.Fatal(err)
	}
	if err := tree.Mkdir("/dir", 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	return tree
}

// storesRequireMemoryPrograms skips the test where the host does not run programs from memory, which a test of what is done with a copy in memory cannot show.
func storesRequireMemoryPrograms(t *testing.T) {
	t.Helper()
	t.Setenv("TMPDIR", t.TempDir())
	var b backingStore
	defer b.close()
	_, f, err := b.program(storesTreeWithProgram(t), "/prog", false)
	if errors.Is(err, errNoMemoryPrograms) || err == nil && f == nil {
		t.Skip("this host does not run programs from memory")
	}
	if f != nil {
		f.Close() //nolint:errcheck
	}
}

// A host that will not make a file of memory that may be run (vm.memfd_noexec=2 answers EACCES) is given a copy in the store's directory instead, and is not asked again; a kernel before 6.3, which does not know the flag that says that the file is to be run, is asked again without it, and runs the copy from memory.
func TestStoresProgramWhereMemoryIsRefused(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	tree := storesTreeWithProgram(t)
	const mfdExec = unix.MFD_EXEC

	t.Run("the host refuses every file of memory", func(t *testing.T) {
		var b backingStore
		defer b.close()
		var host string
		var file *os.File
		var err error
		storesOnAFailingThread(t, []storesFailure{{nr: unix.SYS_MEMFD_CREATE, errno: syscall.EACCES}}, func() {
			host, file, err = b.program(tree, "/prog", false)
		})
		if err != nil || file != nil || strings.HasPrefix(host, "/proc/") {
			t.Fatalf("program where memory is refused = %q, %v, %v; want a file of the store's directory", host, file, err)
		}
		if got, err := os.ReadFile(host); err != nil || string(got) != "#!/bin/true\n" {
			t.Errorf("the copy on disk holds %q, %v", got, err)
		}
		if !b.noMemory {
			t.Error("the store does not remember that the host refused, and will ask again")
		}
	})

	t.Run("the kernel does not know the flag", func(t *testing.T) {
		storesRequireMemoryPrograms(t)
		var b backingStore
		defer b.close()
		var host string
		var file *os.File
		var err error
		storesOnAFailingThread(t, []storesFailure{{nr: unix.SYS_MEMFD_CREATE, errno: syscall.EINVAL, arg: 1, mask: mfdExec, value: mfdExec}}, func() {
			host, file, err = b.program(tree, "/prog", false)
		})
		if err != nil || file == nil || !strings.HasPrefix(host, "/proc/self/fd/") {
			t.Fatalf("program on a kernel without the flag = %q, %v, %v; want a file of memory", host, file, err)
		}
		defer file.Close() //nolint:errcheck
		if b.noMemory {
			t.Error("a kernel that only lacks the flag is taken for one that runs nothing from memory")
		}
		got := make([]byte, 12)
		if _, err := file.ReadAt(got, 0); err != nil || string(got) != "#!/bin/true\n" {
			t.Errorf("the copy in memory holds %q, %v", got, err)
		}
	})

	t.Run("there is no /proc to open the file by", func(t *testing.T) {
		var b backingStore
		defer b.close()
		var host string
		var file *os.File
		var err error
		// what is read and not made (no O_CREAT) is refused: the copy on disk is made, and read by the test after
		storesOnAFailingThread(t, []storesFailure{{nr: unix.SYS_OPENAT, errno: syscall.ENOENT, arg: 2, mask: unix.O_ACCMODE | unix.O_CREAT, value: unix.O_RDONLY}}, func() {
			host, file, err = b.program(tree, "/prog", false)
		})
		if err != nil || file != nil || strings.HasPrefix(host, "/proc/") {
			t.Fatalf("program with no /proc = %q, %v, %v; want a file of the store's directory", host, file, err)
		}
		if !b.noMemory {
			t.Error("the store does not remember that it cannot run programs from memory")
		}
	})
}

// What the store is asked to copy is a file of the tree, and a name that is not one is refused as the tree refuses to open it, with nothing made for it.
func TestStoresProgramOfWhatIsNoFile(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	tree := storesTreeWithProgram(t)
	var b backingStore
	defer b.close()
	for _, disk := range []bool{false, true} {
		if _, _, err := b.program(tree, "/dir", disk); err != syscall.EISDIR {
			t.Errorf("program of a directory (disk %v) = %v, want EISDIR", disk, err)
		}
	}
	if len(b.programs) != 0 {
		t.Errorf("the store keeps %d copies of what was refused", len(b.programs))
	}
}

// A store that cannot lock the directory it made (no descriptor is left to open the lock by) takes the directory away again, and says why, and a later try, when there is a descriptor, is made afresh.
func TestStoresPathWhereTheDirectoryCannotBeLocked(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	var b backingStore
	defer b.close()
	var err error
	storesOnAFailingThread(t, []storesFailure{{nr: unix.SYS_OPENAT, errno: syscall.EMFILE, arg: 2, mask: unix.O_CREAT, value: unix.O_CREAT}}, func() {
		_, err = b.path()
	})
	if !errors.Is(err, syscall.EMFILE) {
		t.Fatalf("path with no descriptor to lock the directory by = %v, want EMFILE", err)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Errorf("a directory that could not be locked was left in the temporary directory: %d entries", len(entries))
	}
	if b.dir != "" {
		t.Errorf("the store keeps %q, which it could not lock", b.dir)
	}
	if p, err := b.path(); err != nil || p == "" {
		t.Errorf("path after the failure = %q, %v; want a path", p, err)
	}
}

// storesUnreadable is the anonymous file of a tree that cannot be read.
type storesUnreadable struct{ *os.File }

func (storesUnreadable) ReadAt([]byte, int64) (int, error) { return 0, syscall.EIO }

// What the store cannot make, or cannot put in what it made, is told to the caller as the host said it, and is not left behind: a FIFO that could not be made, a copy that could not be written, or closed, or opened to be read, or one of memory that the kernel could not make for want of memory.
func TestStoresBackingStoreWhereTheHostFails(t *testing.T) {
	tree := storesTreeWithProgram(t)
	left := func(t *testing.T, b *backingStore) []string {
		t.Helper()
		var names []string
		if b.dir != "" {
			entries, _ := os.ReadDir(b.dir)
			for _, e := range entries {
				if e.Name() != ".lock" {
					names = append(names, e.Name())
				}
			}
		}
		return names
	}
	// a store whose directory is made already, so that what is made in it is what the failing thread makes
	newStore := func(t *testing.T) *backingStore {
		t.Helper()
		t.Setenv("TMPDIR", t.TempDir())
		b := &backingStore{}
		t.Cleanup(b.close)
		if _, err := b.path(); err != nil {
			t.Fatal(err)
		}
		return b
	}
	program := func(t *testing.T, b *backingStore, disk bool, failures ...storesFailure) (err error) {
		t.Helper()
		storesOnAFailingThread(t, failures, func() {
			var f *os.File
			_, f, err = b.program(tree, "/prog", disk)
			if f != nil {
				f.Close() //nolint:errcheck
			}
		})
		return err
	}

	t.Run("a FIFO cannot be made", func(t *testing.T) {
		b := newStore(t)
		var err error
		storesOnAFailingThread(t, []storesFailure{{nr: unix.SYS_MKNODAT, errno: syscall.ENOSPC}}, func() { _, err = b.fifo() })
		if !errors.Is(err, syscall.ENOSPC) {
			t.Errorf("fifo where the host cannot make one = %v, want ENOSPC", err)
		}
	})
	t.Run("the kernel has no memory for a file of memory", func(t *testing.T) {
		b := newStore(t)
		if err := program(t, b, false, storesFailure{nr: unix.SYS_MEMFD_CREATE, errno: syscall.ENOMEM}); !errors.Is(err, syscall.ENOMEM) {
			t.Errorf("program with no memory for a file = %v, want ENOMEM", err)
		}
		if b.noMemory {
			t.Error("a host that was out of memory is taken for one that never runs programs from memory")
		}
	})
	t.Run("the copy in memory cannot be written", func(t *testing.T) {
		storesRequireMemoryPrograms(t)
		b := newStore(t)
		if err := program(t, b, false, storesFailure{nr: unix.SYS_WRITE, errno: syscall.ENOSPC}); !errors.Is(err, syscall.ENOSPC) {
			t.Errorf("program where the copy cannot be written = %v, want ENOSPC", err)
		}
		if len(b.programs) != 0 {
			t.Errorf("the store keeps %d copies of one that was not made", len(b.programs))
		}
	})
	t.Run("there is no descriptor to read the copy in memory by", func(t *testing.T) {
		storesRequireMemoryPrograms(t)
		b := newStore(t)
		if err := program(t, b, false, storesFailure{nr: unix.SYS_OPENAT, errno: syscall.EMFILE, arg: 2, mask: unix.O_ACCMODE | unix.O_CREAT, value: unix.O_RDONLY}); !errors.Is(err, syscall.EMFILE) {
			t.Errorf("program with no descriptor left = %v, want EMFILE", err)
		}
		if b.noMemory {
			t.Error("a process that was out of descriptors is taken for a host that never runs programs from memory")
		}
	})
	t.Run("the copy on disk cannot be made", func(t *testing.T) {
		b := newStore(t)
		if err := program(t, b, true, storesFailure{nr: unix.SYS_OPENAT, errno: syscall.ENOSPC, arg: 2, mask: unix.O_ACCMODE | unix.O_CREAT, value: unix.O_WRONLY | unix.O_CREAT}); !errors.Is(err, syscall.ENOSPC) {
			t.Errorf("program where the copy cannot be made = %v, want ENOSPC", err)
		}
	})
	t.Run("the copy on disk cannot be written", func(t *testing.T) {
		b := newStore(t)
		if err := program(t, b, true, storesFailure{nr: unix.SYS_WRITE, errno: syscall.ENOSPC}); !errors.Is(err, syscall.ENOSPC) {
			t.Errorf("program where the copy cannot be written = %v, want ENOSPC", err)
		}
		if names := left(t, b); len(names) != 0 {
			t.Errorf("a copy that could not be written is left in the store: %v", names)
		}
	})
	t.Run("the copy on disk cannot be closed", func(t *testing.T) {
		b := newStore(t)
		if err := program(t, b, true, storesFailure{nr: unix.SYS_CLOSE, errno: syscall.EIO}); !errors.Is(err, syscall.EIO) {
			t.Errorf("program where the copy cannot be closed = %v, want EIO", err)
		}
		if names := left(t, b); len(names) != 0 {
			t.Errorf("a copy that could not be closed is left in the store: %v", names)
		}
	})

	// the file of the tree cannot be read, either way that it is copied
	for _, disk := range []bool{false, true} {
		t.Run(fmt.Sprintf("the file of the tree cannot be read (disk %v)", disk), func(t *testing.T) {
			b := newStore(t)
			unreadable, err := mem.New(mem.Options{NewFile: func() (mem.File, error) {
				fd, err := unix.MemfdCreate("stores", unix.MFD_CLOEXEC)
				if err != nil {
					return nil, err
				}
				return storesUnreadable{os.NewFile(uintptr(fd), "stores")}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer unreadable.Close() //nolint:errcheck
			h, _, err := unreadable.Create("/prog", 0o755, 0, 0, true)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close() //nolint:errcheck
			if _, err := h.WriteAt([]byte("data"), 0); err != nil {
				t.Fatal(err)
			}
			if _, _, err := b.program(unreadable, "/prog", disk); !errors.Is(err, syscall.EIO) {
				t.Errorf("program of a file that cannot be read = %v, want EIO", err)
			}
			if names := left(t, b); len(names) != 0 {
				t.Errorf("a copy that could not be read is left in the store: %v", names)
			}
		})
	}
}
