//go:build linux

package ptrace

import (
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// dispatchOne runs one syscall through the dispatcher on a thread of a test process and reports what the supervisor answered on its own, if anything (the errno it would give in place of running the call).
func dispatchOne(t *testing.T, nr uintptr, args [6]uintptr) (answered bool, errno syscall.Errno) {
	t.Helper()
	sim, proc := newTestProc(t, 1234)
	thread := proc.Thread()
	s := &supervisor{sim: sim}
	var regs ptraceRegs
	s.dispatchSyscall(&simulation.SyscallCtx{Sim: sim, Process: proc, Thread: thread, Nr: nr, Args: args}, &regs)
	if !thread.HasPendingRaxRewrite {
		return false, 0
	}
	return true, syscall.Errno(-int64(thread.PendingRax))
}

// perf_event_open with pid -1 watches every process on a CPU, the host's included, which no task translation can confine.
func TestPerfEventOpenOfEveryProcessIsRefused(t *testing.T) {
	minusOne := ^uintptr(0)
	for name, tt := range map[string]struct {
		args     [6]uintptr
		answered bool
	}{
		"every process on a CPU":                  {[6]uintptr{0, minusOne, 0, minusOne, 0}, true},
		"the caller (pid 0) is its own to watch":  {[6]uintptr{0, 0, minusOne, minusOne, 0}, false},
		"a cgroup descriptor names a host cgroup": {[6]uintptr{0, 7, 0, minusOne, unix.PERF_FLAG_PID_CGROUP}, true},
	} {
		answered, errno := dispatchOne(t, unix.SYS_PERF_EVENT_OPEN, tt.args)
		if answered != tt.answered || (answered && errno != syscall.EACCES) {
			t.Errorf("%s: answered=%v errno=%v, want answered=%v and EACCES", name, answered, errno, tt.answered)
		}
	}
}

// madvise advice that injects memory errors into a page works on host pages with the supervisor's own privilege, so it is refused; the rest of madvise is the caller's own address space.
func TestMadviseThatInjectsMemoryErrorsIsRefused(t *testing.T) {
	for advice, refused := range map[uintptr]bool{
		madvHWPoison: true, madvSoftOffline: true,
		unix.MADV_DONTNEED: false, unix.MADV_WILLNEED: false, unix.MADV_HUGEPAGE: false,
	} {
		answered, errno := dispatchOne(t, unix.SYS_MADVISE, [6]uintptr{0x1000, 4096, advice})
		if answered != refused || (answered && errno != syscall.EPERM) {
			t.Errorf("advice %d: answered=%v errno=%v, want refused=%v with EPERM", advice, answered, errno, refused)
		}
	}
}

// What acts on the host as a whole is refused with EPERM whatever the arguments, as a program that is not root is by the kernel: a guest that is virtual root is not to reboot the host, load a module into its kernel, or set its clock, which only a supervisor that is root could be made to do, and which the phases that serve a virtual one (Phase 6) take over.  (The host's name is not among them: a guest sets the name of its UTS namespace, which is the simulation's.)
func TestWhatActsOnTheHostAsAWholeIsRefused(t *testing.T) {
	for name, nr := range map[string]uintptr{
		"reboot": unix.SYS_REBOOT, "kexec_load": unix.SYS_KEXEC_LOAD,
		"init_module": unix.SYS_INIT_MODULE, "finit_module": unix.SYS_FINIT_MODULE, "delete_module": unix.SYS_DELETE_MODULE,
		"vhangup":      unix.SYS_VHANGUP,
		"settimeofday": unix.SYS_SETTIMEOFDAY, "clock_settime": unix.SYS_CLOCK_SETTIME,
		"adjtimex": unix.SYS_ADJTIMEX, "clock_adjtime": unix.SYS_CLOCK_ADJTIME,
	} {
		t.Run(name, func(t *testing.T) {
			answered, errno := dispatchOne(t, nr, [6]uintptr{})
			if !answered || errno != syscall.EPERM {
				t.Errorf("answered=%v errno=%v, want an answer of EPERM", answered, errno)
			}
		})
	}
}

// Raising a hard limit takes CAP_SYS_RESOURCE, which the one who asks has only as virtual root, whoever's limit it is.  The native prlimit that applies the change checks the supervisor's capabilities instead, so the asker's own must be checked first: a virtual non-root caller is refused before anything native is tried, which this shows by the target being no process at all (a root caller gets as far as the native call and its ESRCH).
func TestRaisingAHardLimitNeedsVirtualRoot(t *testing.T) {
	for name, tt := range map[string]struct {
		caller, target uint32 // effective uids
		want           syscall.Errno
	}{
		"a virtual root raising its own limit goes on to the native call": {0, 0, syscall.ESRCH},
		"a virtual non-root raising its own limit is refused first":       {1000, 1000, syscall.EPERM},
		"a virtual non-root raising a root's limit is refused first":      {1000, 0, syscall.EPERM},
		"a virtual root raising a non-root's limit goes on":               {0, 1000, syscall.ESRCH},
	} {
		sim, err := simulation.NewSimulation(simulation.Config{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		process := func(euid uint32) *simulation.Process {
			c := &simulation.SharedCreds{VirtualEUID: euid}
			if euid == 0 {
				c.VirtualCaps = simulation.Capabilities{Effective: simulation.AllCaps, Permitted: simulation.AllCaps, Bounding: simulation.AllCaps}
			}
			return simulation.NewProcess(0x3ffffff0, 0x3ffffff0, 1, sim.RootPIDNS, &simulation.SharedRlimits{}, c)
		}
		if got := applyRlimit(process(tt.caller), process(tt.target), unix.RLIMIT_NOFILE, unix.Rlimit{Cur: 1, Max: 1}); got != tt.want {
			t.Errorf("%s: applyRlimit = %v, want %v", name, got, tt.want)
		}
	}
}
