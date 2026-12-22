//go:build linux

// Which syscall the kernel is about to run.  The supervisor must read the registers exactly as the kernel does, or it takes one call for another and lets the kernel act on the host: the ABI a syscall entered by is what the kernel reports for that entry (a 64-bit process can enter by `int $0x80`), the number is the low 32 bits of the register, and an ABI the supervisor has no table for (x32) fails with ENOSYS.

package ptrace

//go:generate go run gen_sysnames.go

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// abi is the ABI a syscall entered the kernel by.
type abi uint8

const (
	abiNative abi = iota // the build's own 64-bit ABI
	abiNarrow            // the 32-bit ABI of this architecture, which the host may or may not run: i386 on x86-64, arm32 on arm64
)

// String names the ABI for the log, where a call's number is the native ABI's for it, whichever the task entered by.
func (a abi) String() string {
	if a == abiNarrow {
		return "32-bit"
	}
	return "native"
}

// syscallInfo is the leading part of the kernel's struct ptrace_syscall_info.
type syscallInfo struct {
	op   uint8
	_    [3]uint8
	arch uint32 // AUDIT_ARCH_* of the entry point in use
}

// syscallNumber returns the number the kernel dispatches on for the register value origRax.
func syscallNumber(origRax uint64) uintptr { return uintptr(uint32(origRax)) }

// narrowResult is the result of a call of a 32-bit ABI, from the register that holds it: a 32-bit value, of which only the last 4095 are errors (an address above 2GB, which a mapping may well be at, is not), and which comes back as the negative number a 64-bit result of an error has.
func narrowResult(reg uint64) uint64 {
	if v := uint32(reg); v > 0xfffff000 {
		return uint64(int64(int32(v)))
	}
	return uint64(uint32(reg))
}

// noRowLevel is the level that the refusal of a call with no row is logged at: a warning, since a program that makes a call it will not be served is worth hearing of, and not for the call -1, which is the kernel's "no call" and no program makes: when a process ends, its other threads are killed, and one of them that is stopped at the entry of a syscall is read as being at one with no number, which is refused as any is, and does it no harm.
func noRowLevel(nr uintptr) slog.Level {
	if nr == uintptr(^uint32(0)) {
		return slog.LevelDebug
	}
	return slog.LevelWarn
}

// entryABI sets the ABI of the syscall that entered the kernel through arch in regs, reporting whether the supervisor has a table for it.
func entryABI(regs *ptraceRegs, arch uint32) bool {
	a, ok := abiOf(arch, syscallNumber(regs.nr()))
	if ok {
		regs.abi = a
	}
	return ok
}

// refuseForeignABI fails the syscall at this entry stop, which came through an ABI the supervisor has no table for.
func (s *supervisor) refuseForeignABI(hostPID int, proc *simulation.Process, thread *simulation.TracedThread, regs *ptraceRegs, arch uint32) {
	slog.Debug("refused a syscall from an unsupported ABI", "pid", proc.VirtualPID(), "arch", arch, "nr", syscallNumber(regs.nr()))
	s.refuseEntry(hostPID, thread, regs)
}

// refuseEntry fails the syscall at this entry stop with ENOSYS, and resumes the task.  No table has a call -1, so nothing runs: a replacement number would mean something else in another table.
func (s *supervisor) refuseEntry(hostPID int, thread *simulation.TracedThread, regs *ptraceRegs) {
	regs.setNr(^uint64(0))
	if err := s.ptraceSetRegs(hostPID, regs); err != nil && !errors.Is(err, syscall.ESRCH) { // coverage exception: a task that is stopped takes its registers back, and one that is gone is the other case
		slog.Error("PTRACE_SETREGS refusing a syscall", "pid", hostPID, "err", err)
	}
	thread.HasPendingRaxRewrite = true
	thread.PendingRax = negErrno(syscall.ENOSYS)
	thread.AwaitingPassthroughExit = true
	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
}

// narrowRow pairs a call of a 32-bit ABI, by the kernel's name for it, with the call of the native ABI it stands for.
type narrowRow struct {
	name string
	call uintptr
}

// numberedRow is a row for a call that has no name in the tables x/sys generates (ARM's private calls), by its number.
type numberedRow struct {
	nr   uintptr
	call uintptr
}

// callLlseek is the identity of `_llseek`, which both 32-bit ABIs have and the native ones do not (they seek by a 64-bit offset in one register).
const callLlseek = 0x7ffd0000

// narrowRows are the calls of the 32-bit ABI the supervisor serves, each with the call of the native ABI it stands for: the name every handler and the allow list know it by.  A call with no row is refused ENOSYS (§Architectures and ABIs): nothing is passed through for lack of a table.
//
// A row is a decision that the two calls take their arguments in the same places wherever a handler or the allow list's condition looks, and that what a handler reads or writes in the guest's memory is the same: a name is not enough to go by (i386 `mmap` takes a pointer to its arguments, where x86-64's takes them in registers, and `mmap2` is the one that matches).  So a call joins when the handler it reaches has been made to read the guest through the ABI (Phase 2.75), or when none touches it: the allow list's, and the few unclassified calls that go by the unknown-syscall policy.  The names are the kernel's, and each has been checked in every 32-bit ABI served (i386 and arm32 number the same names, and take these in the same places).
//
// The first row of a call is the number the supervisor uses to run it.
var narrowRows = []narrowRow{
	// the supervisor's answers to what a task knows of itself
	{"getpid", unix.SYS_GETPID},
	{"getppid", unix.SYS_GETPPID},
	{"gettid", unix.SYS_GETTID},
	{"set_tid_address", unix.SYS_SET_TID_ADDRESS},
	{"set_robust_list", unix.SYS_SET_ROBUST_LIST},
	{"get_robust_list", unix.SYS_GET_ROBUST_LIST},

	// descriptors, whose handlers read nothing of the guest's memory that an ABI lays out
	{"open", sysOpen},
	{"openat", unix.SYS_OPENAT},
	{"close", unix.SYS_CLOSE},
	{"dup", unix.SYS_DUP},
	{"dup2", sysDup2},
	{"dup3", unix.SYS_DUP3},
	{"fcntl64", unix.SYS_FCNTL},
	{"fcntl", unix.SYS_FCNTL},
	{"getdents64", unix.SYS_GETDENTS64},
	{"getdents", sysGetdents}, // its entries hold the C library's long: its handler is not yet read for the 32-bit ABIs, and the call is refused
	{"lseek", unix.SYS_LSEEK},
	{"_llseek", callLlseek},
	{"ioctl", unix.SYS_IOCTL},
	{"statfs", unix.SYS_STATFS},
	{"statfs64", unix.SYS_STATFS},
	{"fstatfs", unix.SYS_FSTATFS},
	{"fstatfs64", unix.SYS_FSTATFS},
	{"sendfile64", unix.SYS_SENDFILE},
	{"getcwd", unix.SYS_GETCWD},
	{"chdir", unix.SYS_CHDIR},
	{"fchdir", unix.SYS_FCHDIR},
	{"readlink", sysReadlink},
	{"readlinkat", unix.SYS_READLINKAT},
	{"access", sysAccess},
	{"faccessat", unix.SYS_FACCESSAT},
	{"faccessat2", unix.SYS_FACCESSAT2},

	// what changes the tree, or would: refused as natively (EROFS), or acting on what is not of the tree, by the paths and descriptors they name, which a 32-bit call gives in the same places (the 16-bit forms of the owner calls are not here, since they cannot hold a virtual ID)
	{"mkdir", sysMkdir},
	{"mkdirat", unix.SYS_MKDIRAT},
	{"creat", sysCreat},
	{"mknod", sysMknod},
	{"mknodat", unix.SYS_MKNODAT},
	{"symlink", sysSymlink},
	{"symlinkat", unix.SYS_SYMLINKAT},
	{"link", sysLink},
	{"linkat", unix.SYS_LINKAT},
	{"unlink", sysUnlink},
	{"unlinkat", unix.SYS_UNLINKAT},
	{"rmdir", sysRmdir},
	{"rename", sysRename},
	{"renameat", unix.SYS_RENAMEAT},
	{"renameat2", unix.SYS_RENAMEAT2},
	{"truncate", unix.SYS_TRUNCATE},
	{"truncate64", unix.SYS_TRUNCATE},
	{"ftruncate", unix.SYS_FTRUNCATE},
	{"ftruncate64", unix.SYS_FTRUNCATE},
	{"chmod", sysChmod},
	{"fchmod", unix.SYS_FCHMOD},
	{"fchmodat", unix.SYS_FCHMODAT},
	{"fchmodat2", unix.SYS_FCHMODAT2},
	{"chown32", sysChown},
	{"lchown32", sysLchown},
	{"fchown32", unix.SYS_FCHOWN},
	{"fchownat", unix.SYS_FCHOWNAT},
	{"utimes", sysUtimes},
	{"futimesat", sysFutimesat},
	{"utimensat", unix.SYS_UTIMENSAT},
	{"utimensat_time64", unix.SYS_UTIMENSAT},
	{"setxattr", unix.SYS_SETXATTR},
	{"lsetxattr", unix.SYS_LSETXATTR},
	{"fsetxattr", unix.SYS_FSETXATTR},
	{"removexattr", unix.SYS_REMOVEXATTR},
	{"lremovexattr", unix.SYS_LREMOVEXATTR},
	{"fremovexattr", unix.SYS_FREMOVEXATTR},
	{"getxattr", unix.SYS_GETXATTR},
	{"lgetxattr", unix.SYS_LGETXATTR},
	{"fgetxattr", unix.SYS_FGETXATTR},
	{"listxattr", unix.SYS_LISTXATTR},
	{"llistxattr", unix.SYS_LLISTXATTR},
	{"flistxattr", unix.SYS_FLISTXATTR},
	{"setxattrat", unix.SYS_SETXATTRAT},
	{"getxattrat", unix.SYS_GETXATTRAT},
	{"listxattrat", unix.SYS_LISTXATTRAT},
	{"removexattrat", unix.SYS_REMOVEXATTRAT},

	// the guest's own mounts and root, whose arguments are pointers and flags, and the calls that are refused whatever they ask (they read nothing of the guest's memory): a call that the dispatch serves for every ABI has its row, or the 32-bit program that makes it is told ENOSYS where a 64-bit one is told what the call is answered
	{"mount", unix.SYS_MOUNT},
	{"umount2", unix.SYS_UMOUNT2},
	{"chroot", unix.SYS_CHROOT},
	{"io_uring_setup", unix.SYS_IO_URING_SETUP},
	{"pivot_root", unix.SYS_PIVOT_ROOT},
	{"acct", unix.SYS_ACCT},
	{"swapon", unix.SYS_SWAPON},
	{"swapoff", unix.SYS_SWAPOFF},
	{"quotactl", unix.SYS_QUOTACTL},
	{"quotactl_fd", unix.SYS_QUOTACTL_FD},
	{"fanotify_init", unix.SYS_FANOTIFY_INIT},
	{"fanotify_mark", unix.SYS_FANOTIFY_MARK},
	{"name_to_handle_at", unix.SYS_NAME_TO_HANDLE_AT},
	{"open_by_handle_at", unix.SYS_OPEN_BY_HANDLE_AT},
	{"bpf", unix.SYS_BPF},
	{"open_tree", unix.SYS_OPEN_TREE},
	{"open_tree_attr", unix.SYS_OPEN_TREE_ATTR},
	{"move_mount", unix.SYS_MOVE_MOUNT},
	{"fsopen", unix.SYS_FSOPEN},
	{"fsconfig", unix.SYS_FSCONFIG},
	{"fsmount", unix.SYS_FSMOUNT},
	{"fspick", unix.SYS_FSPICK},
	{"mount_setattr", unix.SYS_MOUNT_SETATTR},
	{"statmount", unix.SYS_STATMOUNT},
	{"listmount", unix.SYS_LISTMOUNT},
	{"reboot", unix.SYS_REBOOT},
	{"kexec_load", unix.SYS_KEXEC_LOAD},
	{"init_module", unix.SYS_INIT_MODULE},
	{"finit_module", unix.SYS_FINIT_MODULE},
	{"delete_module", unix.SYS_DELETE_MODULE},
	{"sethostname", unix.SYS_SETHOSTNAME},
	{"setdomainname", unix.SYS_SETDOMAINNAME},
	{"vhangup", unix.SYS_VHANGUP},
	{"clock_settime", unix.SYS_CLOCK_SETTIME},
	{"clock_settime64", unix.SYS_CLOCK_SETTIME},
	{"adjtimex", unix.SYS_ADJTIMEX},
	{"clock_adjtime", unix.SYS_CLOCK_ADJTIME},
	{"clock_adjtime64", unix.SYS_CLOCK_ADJTIME},

	// what a file has of its own, in the 32-bit ABI's own struct stat64 (statx has one layout everywhere)
	{"stat64", sysStat},
	{"lstat64", sysLstat},
	{"fstat64", unix.SYS_FSTAT},
	{"fstatat64", sysNewfstatat},
	{"statx", unix.SYS_STATX},

	// the credentials, in their 32-bit forms (the 16-bit ones cannot hold a virtual ID, and C libraries use the 32-bit ones; x/sys's Getresuid and Getresgid on 386 still do, and so are answered ENOSYS here, which a Go program built for 386 sees as IDs of 0)
	{"getuid32", unix.SYS_GETUID},
	{"geteuid32", unix.SYS_GETEUID},
	{"getgid32", unix.SYS_GETGID},
	{"getegid32", unix.SYS_GETEGID},
	{"getresuid32", unix.SYS_GETRESUID},
	{"getresgid32", unix.SYS_GETRESGID},
	{"getgroups32", unix.SYS_GETGROUPS},

	// sockets: the 32-bit ABIs also have these as direct calls (i386 only since Linux 4.3, besides its socketcall multiplexer), and the handlers of the ones that take addresses and message headers read them through the ABI
	{"socket", unix.SYS_SOCKET},
	{"socketpair", unix.SYS_SOCKETPAIR},
	{"bind", unix.SYS_BIND},
	{"connect", unix.SYS_CONNECT},
	{"listen", unix.SYS_LISTEN},
	{"accept4", unix.SYS_ACCEPT4},
	{"getsockname", unix.SYS_GETSOCKNAME},
	{"getpeername", unix.SYS_GETPEERNAME},
	{"sendto", unix.SYS_SENDTO},
	{"recvfrom", unix.SYS_RECVFROM},
	{"shutdown", unix.SYS_SHUTDOWN},
	{"setsockopt", unix.SYS_SETSOCKOPT},
	{"getsockopt", unix.SYS_GETSOCKOPT},
	{"sendmsg", unix.SYS_SENDMSG},
	{"recvmsg", unix.SYS_RECVMSG},
	{"sendmmsg", unix.SYS_SENDMMSG},
	{"recvmmsg", unix.SYS_RECVMMSG},
	{"recvmmsg_time64", unix.SYS_RECVMMSG},

	// tasks
	{"execve", unix.SYS_EXECVE},
	{"execveat", unix.SYS_EXECVEAT},
	{"wait4", unix.SYS_WAIT4},
	{"waitid", unix.SYS_WAITID},
	{"clone", unix.SYS_CLONE},
	{"fork", sysFork},
	{"vfork", sysVfork},
	{"kill", unix.SYS_KILL},
	{"getpgrp", sysGetpgrp},
	{"setsid", unix.SYS_SETSID},
	{"getpgid", unix.SYS_GETPGID},
	{"getsid", unix.SYS_GETSID},
	{"setpgid", unix.SYS_SETPGID},
	{"getpriority", unix.SYS_GETPRIORITY},
	{"setpriority", unix.SYS_SETPRIORITY},
	{"ioprio_get", unix.SYS_IOPRIO_GET},
	{"ioprio_set", unix.SYS_IOPRIO_SET},
	{"setuid32", unix.SYS_SETUID},
	{"setgid32", unix.SYS_SETGID},
	{"setreuid32", unix.SYS_SETREUID},
	{"setregid32", unix.SYS_SETREGID},
	{"setresuid32", unix.SYS_SETRESUID},
	{"setresgid32", unix.SYS_SETRESGID},
	{"setfsuid32", unix.SYS_SETFSUID},
	{"setfsgid32", unix.SYS_SETFSGID},
	{"setgroups32", unix.SYS_SETGROUPS},
	{"tkill", unix.SYS_TKILL},
	{"tgkill", unix.SYS_TGKILL},
	{"sched_getaffinity", unix.SYS_SCHED_GETAFFINITY},
	{"sched_setaffinity", unix.SYS_SCHED_SETAFFINITY},
	{"prlimit64", unix.SYS_PRLIMIT64},
	{"ugetrlimit", sysGetrlimit},
	{"setrlimit", unix.SYS_SETRLIMIT},

	// what the supervisor runs in a task itself when a new image starts (injection): a row gives the call its number and no more, so a guest that makes one of them is still refused until a handler is made to read it
	{"prctl", unix.SYS_PRCTL},
	{"memfd_create", unix.SYS_MEMFD_CREATE},

	// not classified for any ABI yet, so under the unknown-syscall policy as they are natively: the kernel reads whatever structures they take
	{"read", unix.SYS_READ},
	{"write", unix.SYS_WRITE},
	{"readv", unix.SYS_READV},
	{"writev", unix.SYS_WRITEV},
	{"pread64", unix.SYS_PREAD64},
	{"pwrite64", unix.SYS_PWRITE64},
	{"pipe", sysPipe}, // which a C library that has no use for flags (musl's pipe) calls
	{"pipe2", unix.SYS_PIPE2},
	{"perf_event_open", unix.SYS_PERF_EVENT_OPEN},
	{"openat2", unix.SYS_OPENAT2},
	{"close_range", unix.SYS_CLOSE_RANGE},
	{"unshare", unix.SYS_UNSHARE},
	{"setns", unix.SYS_SETNS},
	{"inotify_add_watch", unix.SYS_INOTIFY_ADD_WATCH},
	{"inotify_init1", unix.SYS_INOTIFY_INIT1},
	{"inotify_rm_watch", unix.SYS_INOTIFY_RM_WATCH},
	{"pidfd_open", unix.SYS_PIDFD_OPEN},
	{"pidfd_getfd", unix.SYS_PIDFD_GETFD},
	{"pidfd_send_signal", unix.SYS_PIDFD_SEND_SIGNAL},
	{"signalfd4", unix.SYS_SIGNALFD4},
	{"timerfd_create", unix.SYS_TIMERFD_CREATE},
	{"timerfd_settime", unix.SYS_TIMERFD_SETTIME},
	{"timerfd_settime64", unix.SYS_TIMERFD_SETTIME},
	{"timerfd_gettime", unix.SYS_TIMERFD_GETTIME},
	{"timerfd_gettime64", unix.SYS_TIMERFD_GETTIME},
	{"flock", unix.SYS_FLOCK},
	{"fsync", unix.SYS_FSYNC},
	{"fdatasync", unix.SYS_FDATASYNC},
	{"sync", unix.SYS_SYNC},
	{"copy_file_range", unix.SYS_COPY_FILE_RANGE},
	{"splice", unix.SYS_SPLICE},
	{"tee", unix.SYS_TEE},
	{"vmsplice", unix.SYS_VMSPLICE},
	{"readahead", unix.SYS_READAHEAD},
	{"fallocate", unix.SYS_FALLOCATE},
	{"preadv", unix.SYS_PREADV},
	{"pwritev", unix.SYS_PWRITEV},
	{"preadv2", unix.SYS_PREADV2},
	{"pwritev2", unix.SYS_PWRITEV2},
	{"getcpu", unix.SYS_GETCPU},
	{"membarrier", unix.SYS_MEMBARRIER},
	{"pause", sysPause},
	{"getitimer", unix.SYS_GETITIMER},
	{"setitimer", unix.SYS_SETITIMER},
	{"sched_getscheduler", unix.SYS_SCHED_GETSCHEDULER},
	{"sched_setscheduler", unix.SYS_SCHED_SETSCHEDULER},
	{"sched_getparam", unix.SYS_SCHED_GETPARAM},
	{"sched_setparam", unix.SYS_SCHED_SETPARAM},
	{"sched_get_priority_max", unix.SYS_SCHED_GET_PRIORITY_MAX},
	{"sched_get_priority_min", unix.SYS_SCHED_GET_PRIORITY_MIN},
	{"settimeofday", unix.SYS_SETTIMEOFDAY},
	{"ptrace", unix.SYS_PTRACE},
	{"process_vm_readv", unix.SYS_PROCESS_VM_READV},
	{"process_vm_writev", unix.SYS_PROCESS_VM_WRITEV},
	{"kcmp", unix.SYS_KCMP},
	{"move_pages", unix.SYS_MOVE_PAGES},
	{"migrate_pages", unix.SYS_MIGRATE_PAGES},
	{"rt_sigqueueinfo", unix.SYS_RT_SIGQUEUEINFO},
	{"rt_tgsigqueueinfo", unix.SYS_RT_TGSIGQUEUEINFO},
	{"sched_setattr", unix.SYS_SCHED_SETATTR},
	{"sched_getattr", unix.SYS_SCHED_GETATTR},
	{"sched_rr_get_interval", unix.SYS_SCHED_RR_GET_INTERVAL},
	{"sched_rr_get_interval_time64", unix.SYS_SCHED_RR_GET_INTERVAL},
	{"clone3", unix.SYS_CLONE3},
	{"poll", sysPoll},
	{"ppoll", unix.SYS_PPOLL},
	{"ppoll_time64", unix.SYS_PPOLL},
	{"_newselect", sysSelect},
	{"pselect6", unix.SYS_PSELECT6},
	{"pselect6_time64", unix.SYS_PSELECT6},
	{"syslog", unix.SYS_SYSLOG},
	{"epoll_create1", unix.SYS_EPOLL_CREATE1},
	{"epoll_ctl", unix.SYS_EPOLL_CTL},
	{"epoll_wait", sysEpollWait},
	{"epoll_pwait", unix.SYS_EPOLL_PWAIT},
	{"eventfd2", unix.SYS_EVENTFD2},
	{"uname", unix.SYS_UNAME},
	{"umask", unix.SYS_UMASK},
	{"getrusage", unix.SYS_GETRUSAGE},
	{"sysinfo", unix.SYS_SYSINFO},
	{"times", unix.SYS_TIMES},
	{"clock_nanosleep", unix.SYS_CLOCK_NANOSLEEP},
	{"clock_nanosleep_time64", unix.SYS_CLOCK_NANOSLEEP},
	{"rt_sigsuspend", unix.SYS_RT_SIGSUSPEND},
	{"rt_sigtimedwait", unix.SYS_RT_SIGTIMEDWAIT},
	{"rt_sigtimedwait_time64", unix.SYS_RT_SIGTIMEDWAIT},
	{"capget", unix.SYS_CAPGET},
	{"capset", unix.SYS_CAPSET},
	{"timer_create", unix.SYS_TIMER_CREATE},
	{"timer_settime", unix.SYS_TIMER_SETTIME},
	{"timer_settime64", unix.SYS_TIMER_SETTIME},
	{"timer_gettime", unix.SYS_TIMER_GETTIME},
	{"timer_gettime64", unix.SYS_TIMER_GETTIME},
	{"timer_getoverrun", unix.SYS_TIMER_GETOVERRUN},
	{"timer_delete", unix.SYS_TIMER_DELETE},
	{"rseq", unix.SYS_RSEQ},
	{"rt_sigaction", unix.SYS_RT_SIGACTION},
	{"rt_sigprocmask", unix.SYS_RT_SIGPROCMASK},
	{"rt_sigpending", unix.SYS_RT_SIGPENDING},
	{"clock_gettime", unix.SYS_CLOCK_GETTIME},
	{"clock_gettime64", unix.SYS_CLOCK_GETTIME},
	{"gettimeofday", unix.SYS_GETTIMEOFDAY},
	{"getrandom", unix.SYS_GETRANDOM},

	// calls that nothing of the supervisor's looks at, which the unknown-syscall policy has natively (the kernel reads their arguments, which a 32-bit program gives in the same places): the inter-process queues, the asynchronous I/O, the keys, the futex and sendfile families, and the like.  Left out is what acts on another task by a descriptor (`process_madvise`), which the census of Phase 5 classifies for every ABI together: a 32-bit program is refused it until then (and what acts on the host as a whole is refused for every ABI, in `changes_linux.go`)
	{"add_key", unix.SYS_ADD_KEY},
	{"request_key", unix.SYS_REQUEST_KEY},
	{"keyctl", unix.SYS_KEYCTL},
	{"cachestat", unix.SYS_CACHESTAT},
	{"epoll_pwait2", unix.SYS_EPOLL_PWAIT2},
	{"futex_requeue", unix.SYS_FUTEX_REQUEUE},
	{"futex_wait", unix.SYS_FUTEX_WAIT},
	{"futex_waitv", unix.SYS_FUTEX_WAITV},
	{"futex_wake", unix.SYS_FUTEX_WAKE},
	{"get_mempolicy", unix.SYS_GET_MEMPOLICY},
	{"set_mempolicy", unix.SYS_SET_MEMPOLICY},
	{"set_mempolicy_home_node", unix.SYS_SET_MEMPOLICY_HOME_NODE},
	{"mbind", unix.SYS_MBIND},
	{"io_setup", unix.SYS_IO_SETUP},
	{"io_destroy", unix.SYS_IO_DESTROY},
	{"io_submit", unix.SYS_IO_SUBMIT},
	{"io_cancel", unix.SYS_IO_CANCEL},
	{"io_getevents", unix.SYS_IO_GETEVENTS},
	{"io_pgetevents", unix.SYS_IO_PGETEVENTS},
	{"io_pgetevents_time64", unix.SYS_IO_PGETEVENTS},
	{"io_uring_enter", unix.SYS_IO_URING_ENTER},
	{"io_uring_register", unix.SYS_IO_URING_REGISTER},
	{"personality", unix.SYS_PERSONALITY},
	{"seccomp", unix.SYS_SECCOMP},
	{"landlock_create_ruleset", unix.SYS_LANDLOCK_CREATE_RULESET},
	{"landlock_add_rule", unix.SYS_LANDLOCK_ADD_RULE},
	{"landlock_restrict_self", unix.SYS_LANDLOCK_RESTRICT_SELF},
	{"lsm_get_self_attr", unix.SYS_LSM_GET_SELF_ATTR},
	{"lsm_set_self_attr", unix.SYS_LSM_SET_SELF_ATTR},
	{"lsm_list_modules", unix.SYS_LSM_LIST_MODULES},
	{"map_shadow_stack", unix.SYS_MAP_SHADOW_STACK},
	{"mseal", unix.SYS_MSEAL},
	{"remap_file_pages", unix.SYS_REMAP_FILE_PAGES},
	{"mq_open", unix.SYS_MQ_OPEN},
	{"mq_unlink", unix.SYS_MQ_UNLINK},
	{"mq_timedsend", unix.SYS_MQ_TIMEDSEND},
	{"mq_timedsend_time64", unix.SYS_MQ_TIMEDSEND},
	{"mq_timedreceive", unix.SYS_MQ_TIMEDRECEIVE},
	{"mq_timedreceive_time64", unix.SYS_MQ_TIMEDRECEIVE},
	{"mq_notify", unix.SYS_MQ_NOTIFY},
	{"mq_getsetattr", unix.SYS_MQ_GETSETATTR},
	{"msgget", unix.SYS_MSGGET},
	{"msgsnd", unix.SYS_MSGSND},
	{"msgrcv", unix.SYS_MSGRCV},
	{"msgctl", unix.SYS_MSGCTL},
	{"semget", unix.SYS_SEMGET},
	{"semctl", unix.SYS_SEMCTL},
	{"semtimedop_time64", sysSemtimedop},
	{"shmget", unix.SYS_SHMGET},
	{"shmat", unix.SYS_SHMAT},
	{"shmdt", unix.SYS_SHMDT},
	{"shmctl", unix.SYS_SHMCTL},
	{"sendfile", unix.SYS_SENDFILE},
	{"syncfs", unix.SYS_SYNCFS},
	{"uselib", sysUselib},

	// the allow list's: memory, thread plumbing, sleeping, signal returns, and exit
	{"brk", unix.SYS_BRK},
	{"mincore", unix.SYS_MINCORE},
	{"mlock", unix.SYS_MLOCK},
	{"mlock2", unix.SYS_MLOCK2},
	{"mlockall", unix.SYS_MLOCKALL},
	{"munlock", unix.SYS_MUNLOCK},
	{"munlockall", unix.SYS_MUNLOCKALL},
	{"msync", unix.SYS_MSYNC},
	{"pkey_alloc", unix.SYS_PKEY_ALLOC},
	{"pkey_free", unix.SYS_PKEY_FREE},
	{"pkey_mprotect", unix.SYS_PKEY_MPROTECT},
	{"mmap2", sysMmap},
	{"mprotect", unix.SYS_MPROTECT},
	{"munmap", unix.SYS_MUNMAP},
	{"mremap", unix.SYS_MREMAP},
	{"madvise", unix.SYS_MADVISE},
	{"futex", unix.SYS_FUTEX},
	{"futex_time64", unix.SYS_FUTEX},
	{"sched_yield", unix.SYS_SCHED_YIELD},
	{"nanosleep", unix.SYS_NANOSLEEP},
	{"clock_getres", unix.SYS_CLOCK_GETRES},
	{"clock_getres_time64", unix.SYS_CLOCK_GETRES},
	{"restart_syscall", unix.SYS_RESTART_SYSCALL},
	{"rt_sigreturn", unix.SYS_RT_SIGRETURN},
	{"sigreturn", unix.SYS_RT_SIGRETURN},
	{"sigaltstack", unix.SYS_SIGALTSTACK},
	{"exit", unix.SYS_EXIT},
	{"exit_group", unix.SYS_EXIT_GROUP},
}

// commonNumberedRows are the calls both 32-bit ABIs number alike that the tables of x/sys do not name yet.
var commonNumberedRows = []numberedRow{
	{468, sysFileGetattr},
	{469, sysFileSetattr},
}

var (
	narrowToCall = map[uintptr]uintptr{}
	callToNarrow = map[uintptr]uintptr{}
)

func init() {
	add := func(nr, call uintptr) {
		narrowToCall[nr] = call
		if _, taken := callToNarrow[call]; !taken {
			callToNarrow[call] = nr
		}
	}
	for _, row := range append(narrowRows[:len(narrowRows):len(narrowRows)], archNarrowRows...) {
		nr, ok := narrowNumbers[row.name]
		if !ok {
			panic(fmt.Sprintf("narrowRows: the 32-bit ABI has no call %q", row.name)) // coverage exception: a row for a call that the ABI lacks is a mistake of the table, which stops the supervisor when it starts
		}
		add(nr, row.call)
	}
	for _, row := range append(commonNumberedRows[:len(commonNumberedRows):len(commonNumberedRows)], archNumberedRows...) {
		add(row.nr, row.call)
	}
}

// narrowCall returns the call of the native ABI that the number nr of the 32-bit ABI stands for.
func narrowCall(nr uintptr) (uintptr, bool) {
	call, ok := narrowToCall[nr]
	return call, ok
}

// narrowNumber returns the number the 32-bit ABI runs the call of the native ABI that call names by.
func narrowNumber(call uintptr) (uintptr, bool) {
	nr, ok := callToNarrow[call]
	return nr, ok
}

// isNarrow reports whether the syscall in flight entered by a 32-bit ABI.
func isNarrow(ctx *simulation.SyscallCtx) bool { return abi(ctx.Thread.ABI) != abiNative }

// stat32Layout is where a 32-bit ABI's `struct stat64` holds the fields whose places differ between them; the rest are at the same offsets in both (the kernel's own struct, which Go's `syscall.Stat_t` for the ABI mirrors): dev 0, the low half of the inode 12, mode 16, nlink 20, uid 24, gid 28, rdev 32.  arm32 aligns its 64-bit fields to 8 bytes and i386 to 4.
type stat32Layout struct {
	total   int // sizeof(struct stat64)
	size    int
	blksize int
	blocks  int
	times   int // atime, then mtime and ctime, each of seconds and nanoseconds as 32-bit words
	ino     int
}

// stat64Bytes serializes st as the 32-bit ABI's struct stat64, which holds 32-bit seconds, as the kernel's does.
func stat64Bytes(st *syscall.Stat_t, l stat32Layout) []byte {
	b := make([]byte, l.total)
	le := binary.LittleEndian
	le.PutUint64(b[0:], uint64(st.Dev))
	le.PutUint32(b[12:], uint32(st.Ino))
	le.PutUint32(b[16:], uint32(st.Mode))
	le.PutUint32(b[20:], uint32(st.Nlink))
	le.PutUint32(b[24:], st.Uid)
	le.PutUint32(b[28:], st.Gid)
	le.PutUint64(b[32:], uint64(st.Rdev))
	le.PutUint64(b[l.size:], uint64(st.Size))
	le.PutUint32(b[l.blksize:], uint32(st.Blksize))
	le.PutUint64(b[l.blocks:], uint64(st.Blocks))
	for i, ts := range [3]syscall.Timespec{st.Atim, st.Mtim, st.Ctim} {
		le.PutUint32(b[l.times+8*i:], uint32(ts.Sec))
		le.PutUint32(b[l.times+8*i+4:], uint32(ts.Nsec))
	}
	le.PutUint64(b[l.ino:], st.Ino)
	return b
}
