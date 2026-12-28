//go:build linux

package ptrace

import (
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// storesNoDescriptor is a descriptor number that no task has open.
const storesNoDescriptor = 1 << 30

// A descriptor that the kernel has no link for is not to be told where it leads, so the name the supervisor has for it is the best it has: the file is taken to be where it always was.
func TestStoresHeldNameOfADescriptorThatIsGone(t *testing.T) {
	sim, proc := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	ctx := &simulation.SyscallCtx{Sim: sim, Process: proc, HostPID: os.Getpid()}
	entry := simulation.NewPassthroughFDEntry(storesNoDescriptor, "/no/such/name", 0) // a name that leads nowhere any more
	vpath, state := s.heldNameOf(ctx, storesNoDescriptor, entry)
	if vpath != "/no/such/name" || state != heldSame {
		t.Errorf("heldNameOf of a descriptor with no link = %q, %v; want its own name and heldSame", vpath, state)
	}
}

// A file of the host that a layer does not hold is not one that the supervisor changes by a descriptor of its own, and neither is a descriptor that leads nowhere: no file, so that the guest's own kernel does what it asked.
func TestStoresNamelessFileOfWhatIsNoFileOfTheLayer(t *testing.T) {
	sim, proc := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	ctx := &simulation.SyscallCtx{Sim: sim, Process: proc, HostPID: os.Getpid()}
	creds := &vfs.Creds{}

	if f, r := s.namelessFileOf(ctx, storesNoDescriptor, creds); f != nil || r != nil {
		t.Errorf("namelessFileOf a descriptor that is not open = %v, %v; want none", f, r)
	}

	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipeR.Close() //nolint:errcheck
	defer pipeW.Close() //nolint:errcheck
	if f, r := s.namelessFileOf(ctx, pipeR.Fd(), creds); f != nil || r != nil {
		t.Errorf("namelessFileOf a pipe = %v, %v; want none (it is no regular file)", f, r)
	}

	// a regular file of the host that no directory layer of the supervisor's holds
	file, err := os.Create(filepath.Join(t.TempDir(), "outside"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close() //nolint:errcheck
	if f, r := s.namelessFileOf(ctx, file.Fd(), creds); f != nil || r != nil {
		t.Errorf("namelessFileOf a file that is in no layer = %v, %v; want none", f, r)
	}
	if s.inDirLayer("/proc/self/fd/" + strconv.Itoa(storesNoDescriptor)) {
		t.Error("inDirLayer of a link that cannot be read says that it is in a layer")
	}
}

// What a nameless file may have done to it through the descriptor that pins it: its mode, owner and times are the host file's to change as far as the host user may, a virtual root may give it to anyone (which the host's user cannot, so that it is accepted as done), and the rest of what a layer's file takes is not the nameless file's to have.
func TestStoresNamelessFileChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "held")
	if err := os.WriteFile(path, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	pin, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := &namelessFile{pin: pin, proc: "/proc/self/fd/" + strconv.Itoa(pin)}
	defer f.close()

	if err := f.Truncate(4); err != nil {
		t.Fatalf("Truncate: %v", err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() != 4 {
		t.Errorf("after Truncate(4) the file is %v, %v", info, err)
	}
	if err := f.Setxattr("user.x", []byte("y"), 0); err != syscall.EOPNOTSUPP {
		t.Errorf("Setxattr = %v, want EOPNOTSUPP: the extended attributes are the Residual's, by a name that the file has none of", err)
	}
	if err := f.Removexattr("user.x"); err != syscall.EOPNOTSUPP {
		t.Errorf("Removexattr = %v, want EOPNOTSUPP", err)
	}

	// an owner that the host's user may not give: the kernel refuses, except where the user is root, and a guest that is virtual root is told that it was done
	other := uint32(os.Geteuid()) + 1
	if os.Geteuid() == 0 {
		other = 0 // as root, any owner may be given: keep the file the host user's own
	}
	err = f.Chown(other, uint32(os.Getegid()))
	switch {
	case os.Geteuid() == 0:
		if err != nil {
			t.Errorf("Chown as root = %v, want it done", err)
		}
	case err != syscall.EPERM:
		t.Errorf("Chown to another user by one who is not root = %v, want EPERM", err)
	}
	f.privileged = true
	if err := f.Chown(other, uint32(os.Getegid())); err != nil {
		t.Errorf("Chown of a file that a virtual root holds = %v, want nil: it cannot be told that the host's user may not", err)
	}
}
