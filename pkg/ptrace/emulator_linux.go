//go:build linux

// Running a program of another architecture where the kernel has no emulator registered for it.  A host that registers one with binfmt_misc needs nothing of the supervisor: to the kernel the emulated program is the emulator, a native process.  Where there is none, the kernel answers ENOEXEC, which is how the supervisor learns there is none (it never reads the registrations, which a container often cannot see although they apply to it), and it runs the program in the emulator it finds on its own PATH, as binfmt_misc would have, passing the emulator the program's guest path, so that the emulator's own opens of it go through the guest's view like any others, and the names the emulated program sees for itself (argv[0], AT_EXECFN, /proc/self/exe) are the guest's.

package ptrace

import (
	"debug/elf"
	"log/slog"
	"os/exec"
	"path"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// canEmulate is whether this build can supervise an emulator at all: they are programs of the 64-bit host architectures, which a 32-bit tracer cannot trace.
const canEmulate = ^uintptr(0)>>32 != 0

// qemuNames are the names qemu-user gives its emulators, by the machine of the programs they run.  A machine whose word size or byte order selects another emulator has one entry for each.
var qemuNames = map[machineKey]string{
	{elf.EM_ARM, elf.ELFCLASS32, elf.ELFDATA2LSB}:         "arm",
	{elf.EM_ARM, elf.ELFCLASS32, elf.ELFDATA2MSB}:         "armeb",
	{elf.EM_AARCH64, elf.ELFCLASS64, elf.ELFDATA2LSB}:     "aarch64",
	{elf.EM_AARCH64, elf.ELFCLASS64, elf.ELFDATA2MSB}:     "aarch64_be",
	{elf.EM_386, elf.ELFCLASS32, elf.ELFDATA2LSB}:         "i386",
	{elf.EM_486, elf.ELFCLASS32, elf.ELFDATA2LSB}:         "i386",
	{elf.EM_X86_64, elf.ELFCLASS64, elf.ELFDATA2LSB}:      "x86_64",
	{elf.EM_RISCV, elf.ELFCLASS32, elf.ELFDATA2LSB}:       "riscv32",
	{elf.EM_RISCV, elf.ELFCLASS64, elf.ELFDATA2LSB}:       "riscv64",
	{elf.EM_PPC, elf.ELFCLASS32, elf.ELFDATA2MSB}:         "ppc",
	{elf.EM_PPC64, elf.ELFCLASS64, elf.ELFDATA2MSB}:       "ppc64",
	{elf.EM_PPC64, elf.ELFCLASS64, elf.ELFDATA2LSB}:       "ppc64le",
	{elf.EM_S390, elf.ELFCLASS64, elf.ELFDATA2MSB}:        "s390x",
	{elf.EM_MIPS, elf.ELFCLASS32, elf.ELFDATA2MSB}:        "mips",
	{elf.EM_MIPS, elf.ELFCLASS32, elf.ELFDATA2LSB}:        "mipsel",
	{elf.EM_MIPS, elf.ELFCLASS64, elf.ELFDATA2MSB}:        "mips64",
	{elf.EM_MIPS, elf.ELFCLASS64, elf.ELFDATA2LSB}:        "mips64el",
	{elf.EM_LOONGARCH, elf.ELFCLASS64, elf.ELFDATA2LSB}:   "loongarch64",
	{elf.EM_68K, elf.ELFCLASS32, elf.ELFDATA2MSB}:         "m68k",
	{elf.EM_SH, elf.ELFCLASS32, elf.ELFDATA2LSB}:          "sh4",
	{elf.EM_SH, elf.ELFCLASS32, elf.ELFDATA2MSB}:          "sh4eb",
	{elf.EM_SPARC, elf.ELFCLASS32, elf.ELFDATA2MSB}:       "sparc",
	{elf.EM_SPARC32PLUS, elf.ELFCLASS32, elf.ELFDATA2MSB}: "sparc32plus",
	{elf.EM_SPARCV9, elf.ELFCLASS64, elf.ELFDATA2MSB}:     "sparc64",
	{elf.EM_ALPHA, elf.ELFCLASS64, elf.ELFDATA2LSB}:       "alpha",
	{elf.EM_PARISC, elf.ELFCLASS32, elf.ELFDATA2MSB}:      "hppa",
	{elf.EM_XTENSA, elf.ELFCLASS32, elf.ELFDATA2LSB}:      "xtensa",
	{elf.EM_XTENSA, elf.ELFCLASS32, elf.ELFDATA2MSB}:      "xtensaeb",
	{elf.EM_MICROBLAZE, elf.ELFCLASS32, elf.ELFDATA2MSB}:  "microblaze",
	{emMicroblazeLE, elf.ELFCLASS32, elf.ELFDATA2LSB}:     "microblazeel",
	{elf.EM_OPENRISC, elf.ELFCLASS32, elf.ELFDATA2MSB}:    "or1k",
	{emHexagon, elf.ELFCLASS32, elf.ELFDATA2LSB}:          "hexagon",
}

// emHexagon is the machine of Hexagon programs, which debug/elf has no name for.
const emHexagon elf.Machine = 164

// emMicroblazeLE is the machine of little-endian MicroBlaze programs, which is not the big-endian one's number.
const emMicroblazeLE elf.Machine = 0xbaab

// mipsN32 is the e_flags bit of the MIPS ABI that has 32-bit pointers and 64-bit registers.
const mipsN32 = 0x20

// machineKey is a machine with what selects its emulator.
type machineKey struct {
	machine elf.Machine
	class   elf.Class
	data    elf.Data
}

// qemuName is the name qemu-user gives the emulator of programs of m, or "" if there is none this knows.
func qemuName(m *machine) string {
	if m.machine == elf.EM_MIPS && m.class == elf.ELFCLASS32 && m.flags&mipsN32 != 0 {
		if m.data == elf.ELFDATA2LSB {
			return "mipsn32el"
		}
		return "mipsn32"
	}
	return qemuNames[machineKey{m.machine, m.class, m.data}]
}

// findEmulator is the emulator for programs of m on the supervisor's own PATH, under the name its binfmt registration would use (the static one) or the plain one.  A relative entry of the PATH is not trusted.
func findEmulator(m *machine) (string, bool) {
	name := qemuName(m)
	if name == "" {
		return "", false
	}
	for _, candidate := range []string{"qemu-" + name + "-static", "qemu-" + name} {
		if found, err := exec.LookPath(candidate); err == nil {
			return found, true
		}
	}
	return "", false
}

// emulation is how to run a program in an emulator: the emulator to run, with the arguments that go before the guest's own.
type emulation struct {
	emulator string
	argv     []execArg // the emulator, its option naming the program's argv[0], the program's guest path, and what a script puts before the rest
	exec     simulation.PendingExec
}

// texts returns the arguments of an emulator run for the initial program, which are all text.
func (e *emulation) texts() []string {
	out := make([]string, len(e.argv))
	for i, a := range e.argv {
		out[i] = a.text
	}
	return out
}

// planEmulation is how to run the program at the guest path vpath, which the guest named as named and an interpreter's head replaces the argument vector of, in the emulator for its machine; nil if there is none to be had.
func planEmulation(m *machine, vpath, named string, argv0 execArg, head []execArg) *emulation {
	if !canEmulate {
		return nil
	}
	emulator, ok := findEmulator(m)
	if !ok || len(emulator) >= pathMax {
		return nil
	}
	first, rest := argv0, []execArg(nil)
	if head != nil {
		first, rest = head[0], head[1:]
	}
	return &emulation{
		emulator: emulator,
		argv:     append([]execArg{{text: emulator}, {text: "-0"}, first, {text: vpath}}, rest...),
		exec:     simulation.PendingExec{Path: vpath, Exe: vpath, Comm: path.Base(named)},
	}
}

// prepareEmulation puts the emulator's path and arguments in scratch memory for a second execve, which the exit stop of the first runs if the kernel answers ENOEXEC.  If there is no memory for them the guest gets that answer.
func (s *supervisor) prepareEmulation(ctx *simulation.SyscallCtx, pathArg int, e *emulation) {
	alloc := func(kind, n int) ([]byte, uintptr, bool) {
		view, addr, err := s.tryScratch(ctx, kind, n)
		return view, addr, err == nil
	}
	view, name, ok := alloc(scratchPath, len(e.emulator)+1)
	if !ok {
		slog.Debug("no scratch memory to run an emulator from", "pid", ctx.VirtualPID)
		return
	}
	view[copy(view, e.emulator)] = 0
	argv, errno, ok := s.layoutArgv(ctx, pathArg+1, e.argv, alloc)
	if errno != 0 || !ok {
		slog.Debug("cannot lay out the arguments of an emulator", "pid", ctx.VirtualPID, "errno", errno)
		return
	}
	ctx.Thread.ExecRetry = &simulation.ExecRetry{PathArg: pathArg, Path: name, Argv: argv, Exec: e.exec}
}

// retryExec runs the execve that has just failed again, in the emulator, if the kernel answered ENOEXEC and one is prepared, reporting whether it did (the task is then resumed).  The call is run again by rewinding the task onto its syscall instruction, as an injected call is, with the arguments that name the emulator; the guest's own are put back at the exit stop of that one.
func (s *supervisor) retryExec(hostPID int, thread *simulation.TracedThread, regs *ptraceRegs) bool {
	retry := thread.ExecRetry
	if retry == nil {
		return false
	}
	thread.ExecRetry = nil
	if int64(regs.result()) != -int64(syscall.ENOEXEC) {
		return false
	}
	if retry.PathArg == 1 { // execveat: the emulator is named by path alone, with no descriptor and no flags
		*regs.arg(0), *regs.arg(4) = uint64(atFDCWD), 0
	}
	*regs.arg(retry.PathArg), *regs.arg(retry.PathArg + 1) = uint64(retry.Path), uint64(retry.Argv)
	regs.rearm()
	regs.setPC(regs.pc() - regs.syscallLen())
	if err := s.ptraceSetRegs(hostPID, regs); err != nil {
		slog.Error("PTRACE_SETREGS to run an emulator", "pid", hostPID, "err", err)
		return false
	}
	thread.Exec, thread.RetryingExec = retry.Exec, true
	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
	return true
}

// resumeRetried lets the entry stop of the execve that retryExec rewound the task onto go by, to its exit stop, without looking at it again: it is not the guest's.
func (s *supervisor) resumeRetried(hostPID int, thread *simulation.TracedThread) bool {
	if !thread.RetryingExec {
		return false
	}
	thread.RetryingExec = false
	thread.AwaitingPassthroughExit = true
	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
	return true
}
