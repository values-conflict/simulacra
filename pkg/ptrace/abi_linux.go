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
	if err := s.ptraceSetRegs(hostPID, regs); err != nil && !errors.Is(err, syscall.ESRCH) {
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

	// what a file has of its own, in the 32-bit ABI's own struct stat64 (statx has one layout everywhere)
	{"stat64", sysStat},
	{"lstat64", sysLstat},
	{"fstat64", unix.SYS_FSTAT},
	{"fstatat64", unix.SYS_NEWFSTATAT},
	{"statx", unix.SYS_STATX},

	// the credentials, in their 32-bit forms (the 16-bit ones cannot hold a virtual ID)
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
	{"tkill", unix.SYS_TKILL},
	{"tgkill", unix.SYS_TGKILL},
	{"sched_getaffinity", unix.SYS_SCHED_GETAFFINITY},
	{"sched_setaffinity", unix.SYS_SCHED_SETAFFINITY},
	{"prlimit64", unix.SYS_PRLIMIT64},
	{"ugetrlimit", unix.SYS_GETRLIMIT},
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
	{"pipe2", unix.SYS_PIPE2},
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
	{"rseq", unix.SYS_RSEQ},
	{"rt_sigaction", unix.SYS_RT_SIGACTION},
	{"rt_sigprocmask", unix.SYS_RT_SIGPROCMASK},
	{"rt_sigpending", unix.SYS_RT_SIGPENDING},
	{"clock_gettime", unix.SYS_CLOCK_GETTIME},
	{"clock_gettime64", unix.SYS_CLOCK_GETTIME},
	{"gettimeofday", unix.SYS_GETTIMEOFDAY},
	{"getrandom", unix.SYS_GETRANDOM},

	// the allow list's: memory, thread plumbing, sleeping, signal returns, and exit
	{"brk", unix.SYS_BRK},
	{"mmap2", unix.SYS_MMAP},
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
			panic(fmt.Sprintf("narrowRows: the 32-bit ABI has no call %q", row.name))
		}
		add(nr, row.call)
	}
	for _, row := range archNumberedRows {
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
