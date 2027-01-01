//go:build linux

// The dispatcher: which handler serves each call, and for which ABIs.  A handler is keyed by the call it serves, named by its number in the build's native ABI whichever ABI the guest entered by (a 32-bit call is translated to it, §Architectures and ABIs), and says whether it serves the 32-bit ABIs.  Handlers read the guest's memory as the native ABI lays it out, so one that has not been made to read through the ABI must not serve a 32-bit call: it would read a 32-bit program's structures at the wrong offsets.  Each joins when it has been reviewed for what it reads and writes, and a call with a handler that has not is refused ENOSYS.

package ptrace

import (
	"fmt"
	"log/slog"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/seccomp"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// serves is which ABIs a handler serves.
type serves uint8

const (
	nativeOnly serves = iota // the native ABI's: it reads the guest's memory as that lays it out, or has not been looked at for another
	allABIs                  // every ABI's: it reads nothing of the guest's memory that an ABI lays out, or reads it through the ABI
)

type handlerFunc func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs)

type handler struct {
	fn   handlerFunc
	abis serves
}

// serves says whether the handler serves a call that entered by the ABI that narrow says: every handler serves the native one, and one that is registered for the native only is refused the rest.
func (h handler) serves(narrow bool) bool { return !narrow || h.abis == allABIs }

var handlers = map[uintptr]handler{}

// serve registers fn for calls.
func serve(abis serves, fn handlerFunc, calls ...uintptr) {
	for _, call := range calls {
		if _, dup := handlers[call]; dup {
			panic(fmt.Sprintf("two handlers for call %d", call))
		}
		handlers[call] = handler{fn, abis}
	}
}

func init() {
	serve(allABIs, (*supervisor).handleOwnIDs, unix.SYS_GETPID, unix.SYS_GETPPID, unix.SYS_GETTID)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		// Passthrough (let kernel register clear_child_tid), then rewrite RAX to virtualTID at exit -- we reuse HasPendingRaxRewrite for this
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = uint64(ctx.Process.VirtualTID())
	}, unix.SYS_SET_TID_ADDRESS)

	serve(allABIs, (*supervisor).handlePrctl, unix.SYS_PRCTL)

	// the call passes through; a 32-bit task's robust list is kept by the kernel apart from the native one, so its head is taken from the call
	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		if isNarrow(ctx) && ctx.Args[1] == robustHeadSize(4) {
			ctx.Thread.CompatRobustList = ctx.Args[0]
		}
	}, unix.SYS_SET_ROBUST_LIST)
	serve(allABIs, (*supervisor).handleKill, unix.SYS_KILL)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		ctx.Thread.PendingSiginfo = ctx.Args[1] // collected signals never reach a delivery stop
	}, unix.SYS_RT_SIGTIMEDWAIT) // the siginfo it fills is read at the exit stop in the ABI's layout

	// the socket calls read their addresses and message headers through the ABI (msgLayout), and a 32-bit socketcall is unpacked into them
	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		if !isSocket(ctx.HostPID, ctx.Args[0]) {
			return // the kernel's to refuse (EBADF, ENOTSOCK), before it reads the header
		}
		if s.handleSend(ctx, regs) {
			s.handleSendHeader(ctx, regs)
		}
	}, unix.SYS_SENDMSG, unix.SYS_SENDMMSG)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		s.handleAddress(ctx, regs, 1, false)
	}, unix.SYS_CONNECT)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		s.handleAddress(ctx, regs, 1, true)
	}, unix.SYS_BIND)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		s.handleAddress(ctx, regs, 4, false)
	}, unix.SYS_SENDTO)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		s.handleRecv(ctx)
		if ctx.Nr == unix.SYS_RECVMSG {
			s.translateRecvName(ctx) // the address of the sender
		}
	}, unix.SYS_RECVMSG, unix.SYS_RECVMMSG)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		s.handlePeerCred(ctx)
	}, unix.SYS_GETSOCKOPT)

	// the address of a unix socket the guest bound in a tree is the name it gave, and not the real one's
	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		s.translateName(ctx, 1, 2)
	}, unix.SYS_GETSOCKNAME, unix.SYS_GETPEERNAME, sysAccept, unix.SYS_ACCEPT4)
	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		s.translateName(ctx, 4, 5)
	}, unix.SYS_RECVFROM)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		// priority-inheritance lock words hold virtual TIDs, which the kernel would resolve as host threads: report the operations as unsupported (the C library then refuses to create such mutexes)
		if !ctx.Sim.RootPIDNS.Identity() && seccomp.IsPriorityInheritanceFutex(ctx.Args) {
			s.intercept(ctx.Thread, regs, negErrno(syscall.ENOSYS))
		}
	}, unix.SYS_FUTEX)

	// task IDs, as plain arguments and results
	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		s.handlePriority(ctx, regs, prioSelectors)
	}, unix.SYS_GETPRIORITY, unix.SYS_SETPRIORITY)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		s.handlePriority(ctx, regs, ioprioSelectors)
	}, unix.SYS_IOPRIO_GET, unix.SYS_IOPRIO_SET)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		ctx.Thread.PendingPID = &simulation.PendingPID{Group: true}
	}, sysGetpgrp, unix.SYS_SETSID)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		s.translatePIDs(ctx, regs, firstArg)
		ctx.Thread.PendingPID = &simulation.PendingPID{Group: true}
	}, unix.SYS_GETPGID, unix.SYS_GETSID)

	serve(allABIs, (*supervisor).handleTimerCreate, unix.SYS_TIMER_CREATE)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		// pid -1 with a CPU watches every process on it, the host's included; with PERF_FLAG_PID_CGROUP the "PID" is a file descriptor for a cgroup, which is the host's.  Neither names a task, so no translation can confine them
		if int32(ctx.Args[1]) == -1 || ctx.Args[4]&unix.PERF_FLAG_PID_CGROUP != 0 {
			s.intercept(ctx.Thread, regs, negErrno(syscall.EACCES))
			return
		}
		s.translatePIDs(ctx, regs, pidSyscalls[ctx.Nr])
	}, unix.SYS_PERF_EVENT_OPEN)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		// MADV_HWPOISON and MADV_SOFT_OFFLINE inject memory errors into whatever page they name, a host page, and need only the supervisor's CAP_SYS_ADMIN to work: the guest's own would be virtual
		if advice := int32(ctx.Args[2]); advice == madvHWPoison || advice == madvSoftOffline {
			s.intercept(ctx.Thread, regs, negErrno(syscall.EPERM))
		}
	}, unix.SYS_MADVISE)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EPERM)) // needs fd injection (Phase 8)
	}, unix.SYS_PIDFD_GETFD)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		s.intercept(ctx.Thread, regs, negErrno(syscall.ENOSYS)) // a ring does its I/O where no syscall stop sees it
	}, unix.SYS_IO_URING_SETUP)

	serve(allABIs, (*supervisor).handleWait, unix.SYS_WAIT4, unix.SYS_WAITID) // the kernel writes the status, rusage and siginfo; only the PIDs are the supervisor's, and where one is in a siginfo is the ABI's
	serve(allABIs, (*supervisor).handleClone, unix.SYS_CLONE)
	serve(allABIs, (*supervisor).handleUnshare, unix.SYS_UNSHARE)
	serve(allABIs, (*supervisor).handleSetns, unix.SYS_SETNS)
	serve(allABIs, (*supervisor).handleUname, unix.SYS_UNAME)
	serve(allABIs, (*supervisor).handleCapget, unix.SYS_CAPGET)
	serve(allABIs, (*supervisor).handleCapset, unix.SYS_CAPSET)
	serve(allABIs, (*supervisor).handleSethostname, unix.SYS_SETHOSTNAME)
	serve(allABIs, (*supervisor).handleSetdomainname, unix.SYS_SETDOMAINNAME)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		s.redirectHarmless(regs)
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = negErrno(syscall.ENOSYS)
	}, unix.SYS_CLONE3)

	serve(allABIs, (*supervisor).handleGetrlimit, sysGetrlimit)
	serve(allABIs, (*supervisor).handleSetrlimit, unix.SYS_SETRLIMIT)
	serve(allABIs, (*supervisor).handlePrlimit64, unix.SYS_PRLIMIT64)

	// VFS read-side (phase 2): fakeroot IDs, stat synthesis, openat/getdents/readlink/execve
	serve(allABIs, (*supervisor).handleGetID, unix.SYS_GETUID, unix.SYS_GETEUID, unix.SYS_GETGID, unix.SYS_GETEGID)
	serve(allABIs, (*supervisor).handleGetres, unix.SYS_GETRESUID, unix.SYS_GETRESGID)
	serve(allABIs, (*supervisor).handleGetgroups, unix.SYS_GETGROUPS)
	serve(allABIs, (*supervisor).handleSetID,
		unix.SYS_SETUID, unix.SYS_SETGID, unix.SYS_SETREUID, unix.SYS_SETREGID,
		unix.SYS_SETRESUID, unix.SYS_SETRESGID, unix.SYS_SETFSUID, unix.SYS_SETFSGID)
	serve(allABIs, (*supervisor).handleSetgroups, unix.SYS_SETGROUPS)

	serve(allABIs, (*supervisor).handleNewfstatat, sysNewfstatat)
	serve(allABIs, (*supervisor).handleStatx, unix.SYS_STATX)
	serve(allABIs, (*supervisor).handleStatLegacy, sysStat, sysLstat)
	serve(allABIs, (*supervisor).handleFstat, unix.SYS_FSTAT)
	serve(allABIs, (*supervisor).handleReadlink, sysReadlink, unix.SYS_READLINKAT)
	serve(allABIs, (*supervisor).handleOpen, sysOpen)
	serve(allABIs, (*supervisor).handleOpenat, unix.SYS_OPENAT)
	serve(allABIs, (*supervisor).handleOpenat2, unix.SYS_OPENAT2)                                                                                             // open_how has one layout, and its flags are checked to fit the registers they go in
	serve(allABIs, (*supervisor).handleMemWrite, unix.SYS_WRITE, unix.SYS_PWRITE64, unix.SYS_WRITEV, unix.SYS_PWRITEV, unix.SYS_PWRITEV2, unix.SYS_FALLOCATE) // the size limit of an in-memory tree
	serve(allABIs, (*supervisor).handleGetdents, unix.SYS_GETDENTS64)
	serve(allABIs, (*supervisor).handleGetdents, sysGetdents) // its entries hold the C library's long, which a 32-bit program's is half the width of, and are written at the ABI's
	serve(allABIs, (*supervisor).handleLseek, unix.SYS_LSEEK)
	serve(allABIs, (*supervisor).handleLlseek, callLlseek)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		s.releaseRobustOnExec(ctx)
		s.handleExecve(ctx, regs)
	}, unix.SYS_EXECVE, unix.SYS_EXECVEAT) // reading its vectors in the ABI's pointers

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) {
		s.serveOpen(ctx, regs, atFDCWD, 0, unix.O_CREAT|unix.O_WRONLY|unix.O_TRUNC, uint32(ctx.Args[1]))
	}, sysCreat)

	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) { s.handleClose(ctx) }, unix.SYS_CLOSE)
	serve(allABIs, (*supervisor).handleSignalfd, unix.SYS_SIGNALFD4) // the descriptor, which a read of is of the signals that tasks sent
	serve(allABIs, (*supervisor).handleSignalfdRead, unix.SYS_READ)
	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) { s.handleCloseRange(ctx) }, unix.SYS_CLOSE_RANGE)
	serve(allABIs, func(s *supervisor, ctx *simulation.SyscallCtx, regs *ptraceRegs) { s.handleDup(ctx) }, unix.SYS_DUP, sysDup2, unix.SYS_DUP3)
	serve(allABIs, (*supervisor).handleFcntl, unix.SYS_FCNTL) // but not the lock queries, which report a task in a structure the ABI lays out

	serve(allABIs, (*supervisor).handleMount, unix.SYS_MOUNT)     // a tmpfs, and the remount of one: the arguments are pointers and flags
	serve(allABIs, (*supervisor).handleUmount2, unix.SYS_UMOUNT2) // of a mount the guest made
	serve(allABIs, (*supervisor).handleStatfs, unix.SYS_STATFS)   // the host's files are answered by the kernel, which writes the structure; those of a tmpfs by the supervisor, in the ABI's (statfs and statfs64 of a 32-bit task)
	serve(allABIs, (*supervisor).handleFstatfs, unix.SYS_FSTATFS) // likewise

	serve(allABIs, (*supervisor).handleInotifyAddWatch, unix.SYS_INOTIFY_ADD_WATCH)

	serve(allABIs, (*supervisor).handleIoctl, unix.SYS_IOCTL) // whatever the command's encoding, a file of the tree answers none it does not list, and a filesystem's are refused by type
	serve(allABIs, (*supervisor).handleMmap, sysMmap)         // only the protection, flags, and descriptor matter to it, in the same places
	serve(allABIs, (*supervisor).handleAccess, sysAccess, unix.SYS_FACCESSAT, unix.SYS_FACCESSAT2)
	serve(allABIs, (*supervisor).handleChdir, unix.SYS_CHDIR, unix.SYS_FCHDIR)
	serve(allABIs, (*supervisor).handleChroot, unix.SYS_CHROOT)
	serve(allABIs, (*supervisor).handleGetcwd, unix.SYS_GETCWD)
}

// ---- Syscall dispatcher ---------------------------------------------------
//
// for intercepted syscalls, the pattern is:
// 1. execute any supervisor-side effects (translate PIDs, store state)
// 2. redirect ORIG_RAX to SYS_GETPID (harmless) when the real syscall must NOT execute (kill, clone with namespace flags, etc)
// 3. set thread.HasPendingRaxRewrite = true and thread.PendingRax = result so handleSyscallExit overwrites RAX at the exit stop
// 4. for truly unknown syscalls: ctx.Unknown = true (logged by caller)
//
// Phase 1 never uses PTRACE_SYSEMU after the bootstrap resume, so all intercepted syscalls incur two stops (entry + exit).

func (s *supervisor) dispatchSyscall(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	if s.guardScratch(ctx, regs) {
		return
	}
	narrow := regs.abi != abiNative
	if h, ok := handlers[ctx.Nr]; ok {
		if h.serves(narrow) {
			h.fn(s, ctx, regs)
		} else {
			s.refuseNarrow(ctx, regs)
		}
		return
	}
	if m, ok := mutations[ctx.Nr]; ok {
		s.handleMutation(ctx, regs, m) // phase 2: read-only VFS; it reads only paths, and plain arguments
		return
	}
	if errno, ok := refused[ctx.Nr]; ok {
		s.intercept(ctx.Thread, regs, negErrno(errno)) // reads nothing of the guest's memory, so it serves every ABI
		return
	}
	if s.handleXattr(ctx, regs) { // its structures (xattr_args) have one layout, and the rest are names, values, and sizes
		return
	}
	if which, ok := pidSyscalls[ctx.Nr]; ok {
		s.translatePIDs(ctx, regs, which) // task IDs are plain arguments, in the same places in every ABI's call
		return
	}
	if narrow && archNarrowPassthrough(ctx.Nr) {
		return // a call only a 32-bit ABI has, which reaches nothing outside the task
	}
	if seccomp.Allowed(ctx.Nr, ctx.Args) {
		return // explicitly classified as passthrough: not subject to the unknown-syscall policy
	}
	s.unclassified(ctx, regs)
}

// refuseNarrow fails a call of a 32-bit ABI whose handler has not been made to read the guest through the ABI.
func (s *supervisor) refuseNarrow(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	slog.Warn("refused a call of a 32-bit program that no handler of the supervisor reads the guest for yet", "pid", ctx.VirtualPID, "call", ctx.Nr, "comm", taskName(ctx.HostPID))
	s.redirectHarmless(regs)
	ctx.Thread.HasPendingRaxRewrite = true
	ctx.Thread.PendingRax = negErrno(syscall.ENOSYS)
}

// unclassified applies the unknown-syscall policy to a call that nothing classifies: passed through, or failed ENOSYS, and logged by the caller.
func (s *supervisor) unclassified(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	ctx.Unknown = true
	switch s.sim.UnknownSyscall {
	case simulation.UnknownSyscallEnosys, simulation.UnknownSyscallEnosysLog:
		s.redirectHarmless(regs)
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = negErrno(syscall.ENOSYS)
	}
}

// handleOwnIDs answers what a task knows of itself: its process, parent, and thread IDs are the virtual ones.  It reads nothing of the guest's memory, so it serves every ABI.
func (s *supervisor) handleOwnIDs(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	switch ctx.Nr {
	case unix.SYS_GETPID:
		s.intercept(ctx.Thread, regs, uint64(ctx.Process.VirtualPID()))
	case unix.SYS_GETPPID:
		if !ctx.Sim.RootPIDNS.Identity() { // under --pid=host the kernel's answer is the right one
			s.intercept(ctx.Thread, regs, uint64(ctx.Process.VirtualPPID()))
		}
	case unix.SYS_GETTID:
		s.intercept(ctx.Thread, regs, uint64(ctx.Process.VirtualTID()))
	}
}
