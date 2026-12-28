//go:build linux

package ptrace

import (
	"os"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// storesRemount hands a remount of the mount at the root of r to the supervisor, and returns what it answered in place of the kernel.
func storesRemount(t *testing.T, r *vfs.Resolved) syscall.Errno {
	t.Helper()
	sim, proc := newTestProc(t, os.Getpid())
	thread := proc.Thread()
	ctx := &simulation.SyscallCtx{Sim: sim, Process: proc, Thread: thread, HostPID: os.Getpid(), Nr: unix.SYS_MOUNT}
	var regs ptraceRegs
	(&supervisor{sim: sim}).remountTmpfs(ctx, &regs, r, simulation.MountSpec{}, 0)
	if !thread.HasPendingRaxRewrite {
		t.Fatal("the remount was not answered")
	}
	return syscall.Errno(-int64(thread.PendingRax))
}

// What a remount is served for is a tmpfs that the guest made (a tree of memory in the mount table), and a mount of any other kind that a guest could change, which a later phase may add, is refused as one of a kind that is not served, and is not taken for a tmpfs; and a mount that was taken from the table by another process of the guest after it was found is not one that can be remounted.
func TestStoresRemountOfWhatIsNotServed(t *testing.T) {
	bind := &vfs.Mount{FSType: vfs.FSTypeBind, Target: "/data", Layers: []vfs.Layer{{}}}
	if errno := storesRemount(t, &vfs.Resolved{Mount: bind, Rel: "/"}); errno != syscall.EPERM {
		t.Errorf("remount of a bind mount of the guest's: %v, want EPERM", errno)
	}
	tmpfsWithNoTree := &vfs.Mount{FSType: vfs.FSTypeTmpfs, Target: "/data", Layers: []vfs.Layer{{}}}
	if errno := storesRemount(t, &vfs.Resolved{Mount: tmpfsWithNoTree, Rel: "/"}); errno != syscall.EPERM {
		t.Errorf("remount of a tmpfs that is a directory of the host's: %v, want EPERM", errno)
	}

	gone, err := simulation.NewTmpfsMount("/gone", simulation.MountSpec{})
	if err != nil {
		t.Fatal(err)
	}
	defer gone.Layers[0].Mem.Close() //nolint:errcheck
	if errno := storesRemount(t, &vfs.Resolved{Mount: gone, Rel: "/"}); errno != syscall.EINVAL {
		t.Errorf("remount of a mount that is not in the table: %v, want EINVAL", errno)
	}
}
