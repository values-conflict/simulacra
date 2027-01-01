//go:build linux

// The files of /proc whose contents the supervisor writes: a task's `status` and `stat`, which the host's kernel writes with the supervisor's numbers and the host's capabilities and identity, and which the guest is to read with its own.  The host's file is read, and the lines that differ are put right ([proc.Status], [proc.Stat]); the result is a file of memory that the guest is given a descriptor of, as it is of a file of an in-memory tree (memopen_linux.go), since the kernel has nothing of it to open.

package ptrace

import (
	"os"
	"strings"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/proc"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// openProcFile answers the guest's open of the file r of a task's /proc directory, which the supervisor writes, and deals with the syscall: a read-only open is given a descriptor of the file as the guest is to see it (every one of them is readable by all, as the kernel's is), and any other is refused, as it is of a file that only the kernel writes.
func (s *supervisor) openProcFile(ctx *simulation.SyscallCtx, regs *ptraceRegs, r *vfs.Resolved, flags int32, creds *vfs.Creds) {
	fail := func(errno syscall.Errno) {
		s.intercept(ctx.Thread, regs, negErrno(errno))
	}
	switch {
	case flags&(unix.O_CREAT|unix.O_EXCL) == unix.O_CREAT|unix.O_EXCL:
		fail(syscall.EEXIST)
		return
	case flags&unix.O_ACCMODE != unix.O_RDONLY || flags&unix.O_TRUNC != 0:
		if r.ProcFile.System && strings.HasPrefix(r.ProcFile.Name, "sys/") && r.HasAccessPerm(creds, 0o222) {
			fail(syscall.EROFS) // /proc/sys is a read-only mount, as it is in a container: what a guest sets is the guest's, and this is not the place of it
		} else {
			fail(syscall.EACCES)
		}
		return
	}
	data, errno := s.procFileData(ctx, r.ProcFile)
	if errno != 0 { // coverage exception: the task was found by the resolution a moment ago, and one that ends in between is the window of a race that no test can arrange
		fail(errno)
		return
	}
	s.handOverBytes(ctx, regs, r.VPath, flags, data)
}

// procFileData is what the file f of a task says to the guest that asks: the host's file of the task, with what the guest has a different value of put in.
func (s *supervisor) procFileData(ctx *simulation.SyscallCtx, f *vfs.ProcFile) ([]byte, syscall.Errno) {
	if f.System {
		if generate, ok := systemFiles[f.Name]; ok {
			return generate(ctx.Process), 0
		}
		return nil, syscall.ENOENT // coverage exception: the files that the VFS says are the supervisor's are those of the table, which a test checks
	}
	ns := ctx.Process.PIDNamespace()
	target, ok := ns.Lookup(simulation.VirtualPID(f.Task.ID))
	if !ok || target.Ended() { // gone since it was found
		return nil, syscall.ENOENT
	}
	// ISOLATION: read of the host's /proc for one supervised task.
	// Checked against: the supervisor file access rule -- the path is the host's name for a task of the guest's own PID namespace, which the VFS made from the number that the guest named, and not from guest input.
	// Safe because: nothing is modified, and what is read is rewritten to the guest's own values before the guest has any of it.
	host, err := os.ReadFile(f.Path)
	if err != nil {
		return nil, vfs.ErrnoOf(err)
	}
	task := target.ProcTask()
	task.Running = target == ctx.Process // the reader is running, whatever the host says of a task that the supervisor has stopped to answer
	pgid, _ := syscall.Getpgid(target.HostPID())
	sid, _ := unix.Getsid(target.HostPID())
	task.PGID, task.SID = virtualGroup(ns, pgid), virtualGroup(ns, sid)
	if f.Name == "stat" {
		return proc.Stat(host, task), 0
	}
	return proc.Status(host, task), 0
}

// systemFiles make the files of the system, by the path below /proc that the VFS names them by, for the task that reads them.
var systemFiles = map[string]func(reader *simulation.Process) []byte{
	"cmdline":               func(*simulation.Process) []byte { return proc.Cmdline() },
	"filesystems":           func(*simulation.Process) []byte { return proc.Filesystems() },
	"sys/kernel/hostname":   func(reader *simulation.Process) []byte { return proc.Name(reader.UTS().Hostname()) },
	"sys/kernel/domainname": func(reader *simulation.Process) []byte { return proc.Name(reader.UTS().Domainname()) },
}

// virtualGroup is the guest's ID for a process group or session that the host has the ID host of.  One that no supervised task leads (the group of the supervisor itself) is the initial process's, as a container's init leads its own.
func virtualGroup(ns *simulation.PIDNamespace, host int) int {
	if host <= 0 {
		return 0
	}
	if id, ok := ns.VirtualID(host); ok {
		return int(id)
	}
	return int(simulation.InitVirtualPID)
}

// handOverBytes arranges for the guest to be given a file of memory holding data in answer to its open of vpath, with the flags that matter to the description of it: the open is not run, but answered with the number of the descriptor that the calls queued to run before it deliver.  The file is sealed, so that nothing the guest does to its descriptor changes what the next reader is given.
func (s *supervisor) handOverBytes(ctx *simulation.SyscallCtx, regs *ptraceRegs, vpath string, flags int32, data []byte) {
	file, err := sealedFile(data)
	if err != nil { // coverage exception: the kernel has files of memory, and room for them, or the supervisor would not have got this far
		s.intercept(ctx.Thread, regs, negErrno(syscall.ENOMEM))
		return
	}
	s.intercept(ctx.Thread, regs, 0) // the open is answered, not run; its result is the descriptor received, which the last of the calls puts there
	ctx.Thread.PendingOpenRecord = true
	ctx.Thread.PendingOpenVFSPath = vpath // the descriptor is the file of that name, whose size and mode are what /proc says of them
	tgid, l := ctx.Process.HostTGID(), msgLayoutOf(abi(ctx.Thread.ABI))
	s.queueInjection(ctx.HostPID, func(in *injection) []injectedCall {
		deliver := func(received uint32) { in.thread.PendingRax = uint64(received) }
		return s.handOverCalls(in, file.Fd(), flags, tgid, l, deliver, func() { file.Close() }) //nolint:errcheck // the description has been sent, or there is none to send
	})
}

// sealedFile is a file of memory that holds data and can be changed no more.  It is closed with the last reference to it if whoever has it never does.
func sealedFile(data []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate("simulacra-proc", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil { // coverage exception: the kernel has files of memory, and the supervisor a descriptor to spare, or it would not have got this far
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "simulacra-proc")
	if _, err := file.Write(data); err != nil { // coverage exception: a file of memory has room for a page or two, unless the host is out of memory
		file.Close() //nolint:errcheck // nothing was handed over
		return nil, err
	}
	if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE); err != nil { // coverage exception: a file that was made to be sealed can be
		file.Close() //nolint:errcheck // nothing was handed over
		return nil, err
	}
	return file, nil
}
