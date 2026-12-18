//go:build linux && amd64

package ptrace

import (
	"debug/elf"
	"fmt"

	"golang.org/x/sys/unix"
)

// nativeMachine is the ELF machine of the programs this build supervises natively.
const nativeMachine = elf.EM_X86_64

// isNarrowMachine reports whether a program of machine m that has 32-bit program headers is of the 32-bit ABI this build supervises too: i386, under the machine the kernel accepts for it as well as its own.
func isNarrowMachine(m elf.Machine) bool { return m == elf.EM_386 || m == elf.EM_486 }

// isRefusedNarrowMachine reports whether a program of machine m that has 32-bit program headers is of a 32-bit ABI this build has no table for: x32, which has the machine of the 64-bit ABI and not its header size.
func isRefusedNarrowMachine(m elf.Machine) bool { return m == elf.EM_X86_64 }

// x32SyscallBit marks a syscall number as belonging to the x32 ABI.
const x32SyscallBit = 0x40000000

// abiOf returns the ABI a syscall that entered through arch, with the number nr, belongs to, and whether the supervisor has a table for it: the native one, and i386's, which any 64-bit process can enter by too (`int $0x80`); not x32.
func abiOf(arch uint32, nr uintptr) (abi, bool) {
	switch {
	case arch == unix.AUDIT_ARCH_X86_64 && nr&x32SyscallBit == 0:
		return abiNative, true
	case arch == unix.AUDIT_ARCH_I386:
		return abiNarrow, true
	}
	return abiNative, false
}

// narrowRows are the calls of the i386 ABI the supervisor serves, each with the call of the native ABI it stands for: the name every handler and the allow list know it by.  A call with no row is refused ENOSYS (§Architectures and ABIs): nothing is passed through for lack of a table.
//
// A row is a decision that the two calls take their arguments in the same places wherever a handler or the allow list's condition looks, and that what a handler reads or writes in the guest's memory is the same: a name is not enough to go by (i386 `mmap` takes a pointer to its arguments, where x86-64's takes them in registers, and `mmap2` is the one that matches).  So a call joins when the handler it reaches has been made to read the guest through the ABI (Phase 2.75), or when none touches it: the allow list's, and the few unclassified calls that go by the unknown-syscall policy.
//
// The first row of a call is the number the supervisor uses to run it.
var narrowRows = []struct {
	name string
	call uintptr
}{
	// the supervisor's answers to what a task knows of itself
	{"getpid", unix.SYS_GETPID},
	{"getppid", unix.SYS_GETPPID},
	{"gettid", unix.SYS_GETTID},

	// what the supervisor runs in a task itself when a new image starts (injection): a row gives the call its number and no more, so a guest that makes one of them is still refused until a handler is made to read it
	{"prctl", unix.SYS_PRCTL},
	{"memfd_create", unix.SYS_MEMFD_CREATE},
	{"close", unix.SYS_CLOSE},

	// not classified for any ABI yet, so under the unknown-syscall policy as they are natively
	{"read", unix.SYS_READ},
	{"write", unix.SYS_WRITE},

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
	for _, row := range narrowRows {
		nr, ok := i386Numbers[row.name]
		if !ok {
			panic(fmt.Sprintf("narrowRows: the i386 ABI has no call %q", row.name))
		}
		narrowToCall[nr] = row.call
		if _, taken := callToNarrow[row.call]; !taken {
			callToNarrow[row.call] = nr
		}
	}
}

// narrowCall returns the call of the native ABI that the i386 number nr stands for.
func narrowCall(nr uintptr) (uintptr, bool) {
	call, ok := narrowToCall[nr]
	return call, ok
}

// narrowNumber returns the number the i386 ABI runs the call of the native ABI that call names by.
func narrowNumber(call uintptr) (uintptr, bool) {
	nr, ok := callToNarrow[call]
	return nr, ok
}
