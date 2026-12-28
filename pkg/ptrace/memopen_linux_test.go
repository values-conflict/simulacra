//go:build linux

package ptrace

import (
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// memopenFixture is a simulation with a tree at /mnt, a task of this process in it, and what an open of the task needs to be dealt with: a call that answers on its own is read from the thread's pending result.
type memopenFixture struct {
	s    *supervisor
	ctx  *simulation.SyscallCtx
	regs ptraceRegs
	opts vfs.ResolveOpts
}

func newMemopenFixture(t *testing.T) *memopenFixture {
	t.Helper()
	sim, err := simulation.NewSimulation(simulation.Config{ReadOnly: true, Mounts: []simulation.MountSpec{simulation.TmpfsMount("/mnt")}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sim.VFS.Close() }) //nolint:errcheck // the trees of a test
	pid := os.Getpid()
	proc := simulation.NewProcess(pid, pid, 1, sim.RootPIDNS, &simulation.SharedRlimits{}, &simulation.SharedCreds{})
	sim.AddProcess(pid, proc)
	f := &memopenFixture{s: &supervisor{sim: sim}, ctx: &simulation.SyscallCtx{Sim: sim, Process: proc, Thread: proc.Thread(), HostPID: pid}}
	f.opts = resolveOpts(proc, true)
	return f
}

// make makes the file or directory at vpath of the tree, as the guest would have.
func (f *memopenFixture) make(t *testing.T, vpath string, dir bool) {
	t.Helper()
	target, err := f.ctx.Sim.VFS.CreateTarget(vpath, f.opts)
	if err != nil {
		t.Fatal(err)
	}
	creds := f.opts.Creds
	if dir {
		err = target.Mem.Mkdir(target.Rel, 0o755, creds.EUID, creds.EGID)
	} else {
		var h *mem.Handle
		h, _, err = target.Mem.Create(target.Rel, 0o644, creds.EUID, creds.EGID, true)
		if err == nil {
			h.Close() //nolint:errcheck // nothing was written
		}
	}
	if err != nil {
		t.Fatal(err)
	}
}

// remove takes the name at vpath out of the tree, which is what another task of the guest does between the lookup of an open and the open.
func (f *memopenFixture) remove(t *testing.T, vpath string, dir bool) {
	t.Helper()
	e, err := f.ctx.Sim.VFS.FindEntry(vpath, f.opts)
	if err != nil {
		t.Fatal(err)
	}
	if dir {
		err = e.Mem.Rmdir(e.Rel)
	} else {
		err = e.Mem.Unlink(e.Rel)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// answered is the error that the guest's call was answered with, and false where it was not answered.
func (f *memopenFixture) answered() (syscall.Errno, bool) {
	th := f.ctx.Thread
	if !th.HasPendingRaxRewrite {
		return 0, false
	}
	return syscall.Errno(-int64(th.PendingRax)), true
}

// A file with no name asked for in a directory that another task has removed since the open found it is failed with what the search for the directory says, and no file is made.
func TestMemopenTempFileInADirectoryThatIsGone(t *testing.T) {
	f := newMemopenFixture(t)
	f.make(t, "/mnt/d", true)
	r, err := f.ctx.Sim.VFS.Resolve("/mnt/d", f.opts)
	if err != nil {
		t.Fatal(err)
	}
	f.remove(t, "/mnt/d", true)

	if handled := f.s.openTemp(f.ctx, &f.regs, r, unix.O_TMPFILE|unix.O_RDWR, 0o600, f.opts); !handled {
		t.Error("the open was left to the kernel, which would make the file on the host")
	}
	if errno, ok := f.answered(); !ok || errno != syscall.ENOENT {
		t.Errorf("the open was answered with %v (answered: %v), want ENOENT", errno, ok)
	}
}

// A file that another task has removed since the open found it is failed with ENOENT where the open is not to make it, and is not given to the guest.
func TestMemopenFileThatIsGone(t *testing.T) {
	f := newMemopenFixture(t)
	f.make(t, "/mnt/f", false)
	r, err := f.ctx.Sim.VFS.Resolve("/mnt/f", f.opts)
	if err != nil {
		t.Fatal(err)
	}
	f.remove(t, "/mnt/f", false)

	f.s.openMemFile(f.ctx, &f.regs, r, unix.O_RDONLY, 0, false, f.opts.Creds, f.opts)
	if errno, ok := f.answered(); !ok || errno != syscall.ENOENT {
		t.Errorf("the open was answered with %v (answered: %v), want ENOENT", errno, ok)
	}
	if f.ctx.Thread.PendingOpenRecord {
		t.Error("the open is recorded as one that gave a descriptor")
	}
}

// A file that cannot be given a descriptor of the supervisor's (the file was let go of, or the supervisor has none to make it with) fails the open, and leaves nothing for the guest to be given.
func TestMemopenFileThatHasNoDescriptorToGive(t *testing.T) {
	f := newMemopenFixture(t)
	target, err := f.ctx.Sim.VFS.CreateTarget("/mnt/f", f.opts)
	if err != nil {
		t.Fatal(err)
	}
	creds := f.opts.Creds
	h, _, err := target.Mem.Create(target.Rel, 0o644, creds.EUID, creds.EGID, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil { // a handle that is let go of has no file to give
		t.Fatal(err)
	}

	f.s.handOver(f.ctx, &f.regs, "/mnt/f", unix.O_RDWR, h, target.Mem, target.Mount, target.Layer)
	if errno, ok := f.answered(); !ok || errno != syscall.EBADF {
		t.Errorf("the open was answered with %v (answered: %v), want EBADF", errno, ok)
	}
	if f.ctx.Thread.PendingOpenRecord {
		t.Error("the open is recorded as one that gave a descriptor")
	}
}

// memopenDial connects to the abstract listening socket dl, as the guest's connect does, and returns the connection.
func memopenDial(t *testing.T, dl *descriptorListener) *net.UnixConn {
	t.Helper()
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: "@" + dl.name, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() }) //nolint:errcheck // a connection of a test
	return conn
}

// memopenFile is a file whose descriptor stands for the anonymous file of a tree.
func memopenFile(t *testing.T) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "memfd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() }) //nolint:errcheck // a file of a test
	return f
}

// The description is sent to the process that is to have it and to no other, as a new description of the file with the access that was asked for, and the failures of the send (a file that cannot be opened, nobody connecting, a connection of another process) are errors, with the descriptors that were made closed.
func TestMemopenSendDescription(t *testing.T) {
	file := memopenFile(t)
	listener := func(t *testing.T) *descriptorListener {
		t.Helper()
		dl, err := newDescriptorListener()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { dl.l.Close() }) //nolint:errcheck // a listener of a test
		return dl
	}

	t.Run("to the process that connected", func(t *testing.T) {
		dl := listener(t)
		conn := memopenDial(t, dl)
		if err := sendDescription(dl.l, os.Getpid(), file.Fd(), unix.O_RDWR|unix.O_APPEND); err != nil {
			t.Fatal(err)
		}
		data, oob := make([]byte, 1), make([]byte, unix.CmsgSpace(4))
		_, oobn, _, _, err := conn.ReadMsgUnix(data, oob)
		if err != nil {
			t.Fatal(err)
		}
		msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
		if err != nil || len(msgs) != 1 {
			t.Fatalf("the control messages are %v, %v, want one", msgs, err)
		}
		fds, err := unix.ParseUnixRights(&msgs[0])
		if err != nil || len(fds) != 1 {
			t.Fatalf("the descriptors are %v, %v, want one", fds, err)
		}
		defer unix.Close(fds[0]) //nolint:errcheck // a descriptor of a test
		var sent, have unix.Stat_t
		if err := unix.Fstat(fds[0], &sent); err != nil {
			t.Fatal(err)
		}
		if err := unix.Fstat(int(file.Fd()), &have); err != nil {
			t.Fatal(err)
		}
		if sent.Ino != have.Ino || sent.Dev != have.Dev {
			t.Errorf("the description is of %d:%d, want %d:%d", sent.Dev, sent.Ino, have.Dev, have.Ino)
		}
		if fl, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFL, 0); err != nil || fl&unix.O_ACCMODE != unix.O_RDWR || fl&unix.O_APPEND == 0 {
			t.Errorf("the description has the flags %#x (%v), want read-write and append", fl, err)
		}
	})

	t.Run("not to a process that is not the one", func(t *testing.T) {
		dl := listener(t)
		conn := memopenDial(t, dl)
		err := sendDescription(dl.l, os.Getpid()+1, file.Fd(), unix.O_RDONLY)
		if err == nil || !strings.Contains(err.Error(), "not from the process") {
			t.Errorf("sendDescription of a connection from another process = %v, want the refusal of it", err)
		}
		conn.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck // a connection of a test
		if n, oobn, _, _, _ := conn.ReadMsgUnix(make([]byte, 1), make([]byte, unix.CmsgSpace(4))); n != 0 || oobn != 0 {
			t.Errorf("the connection was sent %d bytes and %d of control data", n, oobn)
		}
	})

	t.Run("with no connection", func(t *testing.T) {
		dl := listener(t)
		dl.l.Close() //nolint:errcheck // the listener of a hand-over that has been given up
		if err := sendDescription(dl.l, os.Getpid(), file.Fd(), unix.O_RDONLY); err == nil || !strings.Contains(err.Error(), "accept") {
			t.Errorf("sendDescription to a listener that is closed = %v, want the failure to accept", err)
		}
	})

	t.Run("of a file that cannot be opened", func(t *testing.T) {
		dl := listener(t)
		memopenDial(t, dl)
		gone := memopenFile(t)
		fd := gone.Fd()
		gone.Close() //nolint:errcheck // so that the descriptor is not a file
		if err := sendDescription(dl.l, os.Getpid(), fd, unix.O_RDONLY); err == nil || !strings.Contains(err.Error(), "open the file") {
			t.Errorf("sendDescription of a descriptor that is closed = %v, want the failure to open it", err)
		}
	})
}

// A connection that has been closed has no descriptor to ask about its peer with, so it has no peer that is known.
func TestMemopenPeerOfAConnectionThatIsClosed(t *testing.T) {
	dl, err := newDescriptorListener()
	if err != nil {
		t.Fatal(err)
	}
	defer dl.l.Close() //nolint:errcheck // a listener of a test
	memopenDial(t, dl)
	conn, err := dl.l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	if pid, ok := peerPID(conn); !ok || pid != os.Getpid() {
		t.Errorf("peerPID of a connection of this process = %d, %v, want %d", pid, ok, os.Getpid())
	}
	conn.Close() //nolint:errcheck // so that it has no descriptor
	if pid, ok := peerPID(conn); ok {
		t.Errorf("peerPID of a connection that is closed = %d, true, want no peer", pid)
	}
}
