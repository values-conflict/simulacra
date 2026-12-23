//go:build linux

// Descriptor tracking: the virtual fd table follows the guest's, so that a directory descriptor can anchor a relative path and fstat can answer with virtual metadata.

package ptrace

import (
	"fmt"
	"os"
	"strings"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

const closeRangeCloexec = 1 << 2 // CLOSE_RANGE_CLOEXEC

// handleClose drops the descriptor's entry.  The close itself passes through, and releases the descriptor even when it reports an error.
func (s *supervisor) handleClose(ctx *simulation.SyscallCtx) {
	s.sim.CloseFD(ctx.Process, simulation.VirtualFD(int32(ctx.Args[0])))
}

// handleCloseRange drops the entries a close_range(2) is about to close.
func (s *supervisor) handleCloseRange(ctx *simulation.SyscallCtx) {
	first, last, flags := uint32(ctx.Args[0]), uint32(ctx.Args[1]), ctx.Args[2]
	if first > last || flags&^(unix.CLOSE_RANGE_UNSHARE|closeRangeCloexec) != 0 {
		return // the kernel rejects it
	}
	if flags&unix.CLOSE_RANGE_UNSHARE != 0 {
		s.sim.UnshareFDs(ctx.Process)
	}
	if flags&closeRangeCloexec == 0 {
		s.sim.CloseFDRange(ctx.Process, first, last)
	}
}

// handleDup arms the exit-stop copy of a descriptor's entry: for dup, dup2, dup3, and the fcntl duplications, all of which return the new descriptor.
func (s *supervisor) handleDup(ctx *simulation.SyscallCtx) {
	ctx.Thread.PendingDupSrc = simulation.VirtualFD(int32(ctx.Args[0]))
	ctx.Thread.PendingDupIsNew = true
}

// handleFcntl serves the fcntl commands that name a task, and tracks those that duplicate a descriptor.
func (s *supervisor) handleFcntl(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	if s.handleFcntlPIDs(ctx, regs) {
		return
	}
	if cmd := uint32(ctx.Args[1]); cmd == unix.F_DUPFD || cmd == unix.F_DUPFD_CLOEXEC {
		s.handleDup(ctx)
	}
}

// execFDs brings the table up to date with a new image: it is no longer shared, and the kernel has closed the close-on-exec descriptors.  Asking the kernel which survive covers every way the flag can have been set.
func (s *supervisor) execFDs(hostPID int, proc *simulation.Process) {
	s.sim.UnshareFDs(proc)
	s.sim.PruneFDs(proc, func(fd simulation.VirtualFD) bool {
		// ISOLATION: existence check in the host's /proc for a guest descriptor.
		// Checked against: the supervisor file access rule -- the path is built from a supervised PID and a tracked descriptor number.
		// Safe because: nothing is opened or modified.
		_, err := os.Lstat(fmt.Sprintf("/proc/%d/fd/%d", hostPID, fd))
		return err == nil
	})
}

// descriptorLink is what the host's /proc says that the guest's descriptor fd is (a path, "socket:[N]", "anon_inode:inotify"), and the empty string if it is none.  A call that takes a descriptor of one kind and is given another is the kernel's to answer (EBADF, ENOTSOCK, EINVAL), and it does that before it reads anything else of the call, so a supervisor that reads the other arguments first answers with the error of one of them (EFAULT, ENOENT, ENOSPC) in its place.
func descriptorLink(hostPID int, fd uintptr) string {
	// ISOLATION: read of the link of a guest descriptor in the host's /proc.
	// Checked against: the supervisor file access rule -- the path is built from a supervised PID and a descriptor number.
	// Safe because: nothing is opened or modified.
	link, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", hostPID, int32(fd)))
	if err != nil {
		return ""
	}
	return link
}

// isSocket says whether the guest's descriptor fd is a socket.
func isSocket(hostPID int, fd uintptr) bool {
	return strings.HasPrefix(descriptorLink(hostPID, fd), "socket:[")
}
