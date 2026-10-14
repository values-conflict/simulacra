//go:build linux && !posix_trap

// Package process contains Tier 2 integration tests for basic process lifecycle: virtual PID allocation, fork, signals, and syscall interception.
// Tests run real guest processes under the ptrace supervisor.
// Excluded from posix_trap builds because the posix_trap frontend is not yet wired end-to-end (Phase 1 deliverable: compile-validates the interface only).
package process_test

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
	"golang.org/x/sys/unix"
)

// rlimitBuf mirrors the 16-byte on-the-wire struct rlimit {Cur, Max uint64} used by getrlimit/setrlimit/prlimit64 -- avoids depending on golang.org/x/sys/unix.Rlimit's field layout from guest-side test code.
type rlimitBuf struct{ Cur, Max uint64 }

const rlimitNofile = 7 // matches unix.RLIMIT_NOFILE on linux/amd64

func TestMain(m *testing.M) {
	// Bootstrap must be the first call: if _SIMULACRA_FUNC is set this process
	// is a re-exec'd guest worker and Bootstrap will dispatch and os.Exit.
	supervisor.Bootstrap()
	os.Exit(m.Run())
}

// newRT returns a Runtime suitable for integration tests.
func newRT() *supervisor.Runtime { return supervisor.New(simulation.Config{}) }

// newRTForced returns a Runtime with an explicit MemAccessBackend override,
// for regression-testing the /proc/PID/mem fallback path regardless of
// whether the host kernel actually needs it.
func newRTForced(backend simulation.MemAccessBackend) *supervisor.Runtime {
	return supervisor.New(simulation.Config{MemAccessBackend: backend})
}

// hostHasCrossMemAttach reports whether process_vm_readv actually works on
// this host, via the same kind of harmless self-directed probe pkg/ptrace
// uses internally.  Used only to compute the expected outcome of the
// MemAccessProcessVM subtest in assertUnderAllBackends, which must assert
// something different depending on whether the host kernel has
// CONFIG_CROSS_MEMORY_ATTACH.
func hostHasCrossMemAttach(t *testing.T) bool {
	t.Helper()
	buf := make([]byte, 1)
	local := []unix.Iovec{{Base: &buf[0]}}
	local[0].SetLen(1)
	remote := []unix.RemoteIovec{{Base: uintptr(unsafe.Pointer(&buf[0])), Len: 1}}
	_, err := unix.ProcessVMReadv(os.Getpid(), local, remote, 0)
	return err == nil
}

// assertUnderAllBackends runs fn once per MemAccessBackend value as a
// subtest, asserting the guest-observed outcome each backend should
// produce on this host.  MemAccessAuto and MemAccessProcfs must always
// succeed (procfs works on any host; auto picks whichever backend does).
// MemAccessProcessVM must succeed only if this host actually has
// CONFIG_CROSS_MEMORY_ATTACH -- and on a host that lacks it, must fail
// (not silently fall back), proving the forced choice really disables
// auto-detection.
func assertUnderAllBackends(t *testing.T, fn supervisor.Func) {
	cases := []struct {
		name    string
		backend simulation.MemAccessBackend
	}{
		{"Auto", simulation.MemAccessAuto},
		{"ForcedProcfs", simulation.MemAccessProcfs},
		{"ForcedProcessVM", simulation.MemAccessProcessVM},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rt := newRTForced(c.backend)
			defer rt.Close()
			result, err := rt.RunRegisteredFunc(context.Background(), fn)
			if err != nil {
				t.Fatal(err)
			}
			wantSuccess := c.backend != simulation.MemAccessProcessVM || hostHasCrossMemAttach(t)
			if wantSuccess && result.ExitCode != 0 {
				t.Fatalf("guest exited %d, want success under %s", result.ExitCode, c.name)
			}
			if !wantSuccess && result.ExitCode == 0 {
				t.Fatalf("guest exited 0, want failure under %s (host lacks CONFIG_CROSS_MEMORY_ATTACH, so the forced choice must not silently fall back)", c.name)
			}
		})
	}
}

// ---- RegisterFunc declarations (guest-side code) ---------------------------

// fnVirtualPIDIsOne verifies that getpid() returns virtual PID 1.
var fnVirtualPIDIsOne = supervisor.RegisterFunc("proc/virtual_pid_is_one", func() error {
	pid := syscall.Getpid()
	if pid != 1 {
		return fmt.Errorf("expected virtualPID=1, got %d", pid)
	}
	return nil
})

// fnVirtualTIDIsOne verifies that gettid() returns virtual TID 1.
var fnVirtualTIDIsOne = supervisor.RegisterFunc("proc/virtual_tid_is_one", func() error {
	tid, _, _ := syscall.RawSyscall(syscall.SYS_GETTID, 0, 0, 0)
	if tid != 1 {
		return fmt.Errorf("expected virtualTID=1, got %d", tid)
	}
	return nil
})

// fnForkReturnsVirtualChildPID verifies that fork() returns the child's virtualPID (2) to the parent.
// The child exits immediately via syscall.Exit to avoid Go-runtime goroutine creation in the child (which would require wait4 virtualPID translation -- a Phase 4 deliverable).
var fnForkReturnsVirtualChildPID = supervisor.RegisterFunc("proc/fork_returns_virtual_child_pid", func() error {
	childPID, _, errno := syscall.RawSyscall(syscall.SYS_FORK, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("fork: %v", errno)
	}
	if childPID == 0 {
		// Child: exit immediately via raw syscall before the Go runtime can spawn goroutines.
		// syscall.Exit calls exit_group without any Go cleanup.
		syscall.Exit(0)
	}
	// Parent: fork should have returned the child's virtualPID=2.
	if childPID != 2 {
		return fmt.Errorf("expected fork to return virtualChildPID=2, got %d", childPID)
	}
	// Reap the child (passthrough; kernel tracks real child PID).
	var wstatus syscall.WaitStatus
	if _, err := syscall.Wait4(-1, &wstatus, 0, nil); err != nil {
		return fmt.Errorf("wait4: %v", err)
	}
	return nil
})

// fnCloneNewPIDReturnsEnosys verifies that clone(CLONE_NEWPID) returns ENOSYS.
var fnCloneNewPIDReturnsEnosys = supervisor.RegisterFunc("proc/clone_newpid_enosys", func() error {
	const cloneNewPID = 0x20000000
	_, _, errno := syscall.RawSyscall(syscall.SYS_CLONE,
		uintptr(cloneNewPID|int(syscall.SIGCHLD)), 0, 0)
	if errno != syscall.ENOSYS {
		return fmt.Errorf("expected ENOSYS from clone(CLONE_NEWPID), got %v", errno)
	}
	return nil
})

// fnClone3ReturnsEnosys verifies that clone3() returns ENOSYS.
var fnClone3ReturnsEnosys = supervisor.RegisterFunc("proc/clone3_enosys", func() error {
	const sysClone3 = 435
	_, _, errno := syscall.RawSyscall(sysClone3, 0, 0, 0)
	if errno != syscall.ENOSYS {
		return fmt.Errorf("expected ENOSYS from clone3, got %v", errno)
	}
	return nil
})

// fnPdeathsigRoundTrip verifies that prctl(PR_SET_PDEATHSIG) / PR_GET_PDEATHSIG store and retrieve the value correctly through the supervisor's handler.
var fnPdeathsigRoundTrip = supervisor.RegisterFunc("proc/pdeathsig_round_trip", func() error {
	const (
		prSetPdeathsig = 1
		prGetPdeathsig = 2
	)
	want := syscall.SIGUSR1

	_, _, e := syscall.Syscall(syscall.SYS_PRCTL, prSetPdeathsig, uintptr(want), 0)
	if e != 0 {
		return fmt.Errorf("PR_SET_PDEATHSIG: %v", e)
	}

	var got int32
	_, _, e = syscall.Syscall(syscall.SYS_PRCTL, prGetPdeathsig,
		uintptr(unsafe.Pointer(&got)), 0)
	if e != 0 {
		return fmt.Errorf("PR_GET_PDEATHSIG: %v", e)
	}
	if got != int32(want) {
		return fmt.Errorf("pdeathsig: set %d, got %d", want, got)
	}
	return nil
})

// fnSetTidAddressReturnsVirtualTID verifies that set_tid_address returns virtualTID=1, not the host TID.
var fnSetTidAddressReturnsVirtualTID = supervisor.RegisterFunc("proc/set_tid_address_virtual", func() error {
	var tid int32
	retTID, _, errno := syscall.RawSyscall(syscall.SYS_SET_TID_ADDRESS,
		uintptr(unsafe.Pointer(&tid)), 0, 0)
	if errno != 0 {
		return fmt.Errorf("set_tid_address: %v", errno)
	}
	if retTID != 1 {
		return fmt.Errorf("expected set_tid_address to return virtualTID=1, got %d", retTID)
	}
	return nil
})

// fnKillSelfExists verifies kill(vpid, 0) succeeds when vpid names an existing virtual PID (existence probe; no signal is actually delivered).
var fnKillSelfExists = supervisor.RegisterFunc("proc/kill_self_exists", func() error {
	if err := syscall.Kill(1, 0); err != nil {
		return fmt.Errorf("kill(1, 0): %v", err)
	}
	return nil
})

// fnKillNonexistentESRCH verifies kill(vpid, 0) returns ESRCH when vpid does not name a live virtual PID.
var fnKillNonexistentESRCH = supervisor.RegisterFunc("proc/kill_nonexistent_esrch", func() error {
	if err := syscall.Kill(99999, 0); err != syscall.ESRCH {
		return fmt.Errorf("expected ESRCH, got %v", err)
	}
	return nil
})

// fnKillDeliversSignal verifies kill(vpid, sig) with a real signal number is translated to the target's hostTGID and actually delivered.
var fnKillDeliversSignal = supervisor.RegisterFunc("proc/kill_delivers_signal", func() error {
	got := make(chan os.Signal, 1)
	signal.Notify(got, syscall.SIGUSR1)
	defer signal.Stop(got)
	if err := syscall.Kill(1, syscall.SIGUSR1); err != nil {
		return fmt.Errorf("kill(1, SIGUSR1): %v", err)
	}
	select {
	case <-got:
		return nil
	case <-time.After(2 * time.Second):
		return fmt.Errorf("SIGUSR1 not delivered within timeout")
	}
})

// fnSigtrapViaKillDelivered verifies that SIGTRAP delivered via kill()
// (si_code == SI_USER) is correctly classified in the plain-SIGTRAP
// sub-dispatch and forwarded to the guest.  Exercises
// ptraceGetSiginfo/handlePlainSIGTRAP, which no other test reaches: every
// stop that is SIGTRAP but is neither a syscall stop nor a ptrace-event
// stop lands here, and without this classification the guest thread would
// never be resumed.
var fnSigtrapViaKillDelivered = supervisor.RegisterFunc("proc/sigtrap_via_kill_delivered", func() error {
	got := make(chan os.Signal, 1)
	signal.Notify(got, syscall.SIGTRAP)
	defer signal.Stop(got)
	if err := syscall.Kill(1, syscall.SIGTRAP); err != nil {
		return fmt.Errorf("kill(1, SIGTRAP): %v", err)
	}
	select {
	case <-got:
		return nil
	case <-time.After(2 * time.Second):
		return fmt.Errorf("SIGTRAP not delivered within timeout")
	}
})

// fnSelfSigkill kills the calling guest process with an unblockable,
// uncaught SIGKILL.  Exercises handleWIFSIGNALED, which no other test
// reaches (every other registered func exits cleanly via return/Exit(0),
// never via an uncaught fatal signal).
var fnSelfSigkill = supervisor.RegisterFunc("proc/self_sigkill", func() error {
	if err := syscall.Kill(1, syscall.SIGKILL); err != nil {
		return fmt.Errorf("kill(1, SIGKILL): %v", err)
	}
	time.Sleep(2 * time.Second) // should never reach here -- SIGKILL is unblockable
	return fmt.Errorf("process survived SIGKILL to self")
})

// fnGetppidReturnsVirtualParentPID verifies that a forked child's
// getppid() returns the parent's virtualPID (1).  Exercises
// Process.VirtualPPID, which no other test reaches --
// fnForkReturnsVirtualChildPID only checks the parent's view of the
// child's PID, never the child's own view of its parent.
var fnGetppidReturnsVirtualParentPID = supervisor.RegisterFunc("proc/getppid_returns_virtual_parent_pid", func() error {
	r, w, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("pipe: %v", err)
	}
	defer r.Close()
	defer w.Close()
	wfd := w.Fd()

	childPID, _, errno := syscall.RawSyscall(syscall.SYS_FORK, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("fork: %v", errno)
	}
	if childPID == 0 {
		// Child: raw syscalls only (no allocation, no further Go runtime
		// use) -- same fork-safety pattern as fnForkReturnsVirtualChildPID.
		ppid, _, _ := syscall.RawSyscall(syscall.SYS_GETPPID, 0, 0, 0)
		mismatch := byte(0)
		if ppid != 1 {
			mismatch = 1
		}
		syscall.RawSyscall(syscall.SYS_WRITE, wfd, uintptr(unsafe.Pointer(&mismatch)), 1)
		syscall.Exit(0)
	}
	if childPID != 2 {
		return fmt.Errorf("expected fork to return virtualChildPID=2, got %d", childPID)
	}

	var mismatch [1]byte
	if _, err := r.Read(mismatch[:]); err != nil {
		return fmt.Errorf("read child result: %v", err)
	}
	var wstatus syscall.WaitStatus
	if _, err := syscall.Wait4(-1, &wstatus, 0, nil); err != nil {
		return fmt.Errorf("wait4: %v", err)
	}
	if mismatch[0] != 0 {
		return fmt.Errorf("child observed getppid() != 1")
	}
	return nil
})

// fnDumpableRoundTrip verifies that prctl(PR_SET_DUMPABLE)/PR_GET_DUMPABLE
// store and retrieve the value correctly, and that PR_GET_DUMPABLE returns
// its value directly in RAX (no output pointer) rather than via
// process_vm_writev -- exercises Process.Dumpable/SetDumpable, which no
// other test reaches.
var fnDumpableRoundTrip = supervisor.RegisterFunc("proc/dumpable_round_trip", func() error {
	const (
		prSetDumpable = 4
		prGetDumpable = 5
	)
	got, _, e := syscall.Syscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0)
	if e != 0 {
		return fmt.Errorf("PR_GET_DUMPABLE (initial): %v", e)
	}
	if got != 1 {
		return fmt.Errorf("expected initial dumpable=1, got %d", got)
	}

	if _, _, e := syscall.Syscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); e != 0 {
		return fmt.Errorf("PR_SET_DUMPABLE(0): %v", e)
	}
	got, _, e = syscall.Syscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0)
	if e != 0 {
		return fmt.Errorf("PR_GET_DUMPABLE (after set): %v", e)
	}
	if got != 0 {
		return fmt.Errorf("expected dumpable=0 after PR_SET_DUMPABLE(0), got %d", got)
	}
	return nil
})

// fnTgkillSelfExists verifies tgkill(vTGID, vTID, 0) succeeds against self.
var fnTgkillSelfExists = supervisor.RegisterFunc("proc/tgkill_self_exists", func() error {
	_, _, errno := syscall.RawSyscall(syscall.SYS_TGKILL, 1, 1, 0)
	if errno != 0 {
		return fmt.Errorf("tgkill(1, 1, 0): %v", errno)
	}
	return nil
})

// fnTgkillBadTgidESRCH verifies tgkill returns ESRCH for an unknown vTGID.
var fnTgkillBadTgidESRCH = supervisor.RegisterFunc("proc/tgkill_bad_tgid_esrch", func() error {
	_, _, errno := syscall.RawSyscall(syscall.SYS_TGKILL, 99999, 1, 0)
	if errno != syscall.ESRCH {
		return fmt.Errorf("expected ESRCH, got %v", errno)
	}
	return nil
})

// fnTgkillZeroArgsEINVAL verifies tgkill returns EINVAL for vTGID/vTID <= 0.
var fnTgkillZeroArgsEINVAL = supervisor.RegisterFunc("proc/tgkill_zero_args_einval", func() error {
	_, _, errno := syscall.RawSyscall(syscall.SYS_TGKILL, 0, 1, 0)
	if errno != syscall.EINVAL {
		return fmt.Errorf("expected EINVAL, got %v", errno)
	}
	return nil
})

// fnTkillSelfExists verifies tkill(vTID, 0) succeeds against self.
var fnTkillSelfExists = supervisor.RegisterFunc("proc/tkill_self_exists", func() error {
	_, _, errno := syscall.RawSyscall(syscall.SYS_TKILL, 1, 0, 0)
	if errno != 0 {
		return fmt.Errorf("tkill(1, 0): %v", errno)
	}
	return nil
})

// fnTkillBadTidESRCH verifies tkill returns ESRCH for an unknown vTID.
var fnTkillBadTidESRCH = supervisor.RegisterFunc("proc/tkill_bad_tid_esrch", func() error {
	_, _, errno := syscall.RawSyscall(syscall.SYS_TKILL, 99999, 0, 0)
	if errno != syscall.ESRCH {
		return fmt.Errorf("expected ESRCH, got %v", errno)
	}
	return nil
})

// fnGetrlimitInvalidResourceEINVAL verifies getrlimit rejects an out-of-range resource number.
var fnGetrlimitInvalidResourceEINVAL = supervisor.RegisterFunc("proc/getrlimit_invalid_resource_einval", func() error {
	var rl rlimitBuf
	_, _, errno := syscall.RawSyscall(syscall.SYS_GETRLIMIT, 999, uintptr(unsafe.Pointer(&rl)), 0)
	if errno != syscall.EINVAL {
		return fmt.Errorf("expected EINVAL, got %v", errno)
	}
	return nil
})

// fnRlimitRoundTrip verifies setrlimit(RLIMIT_NOFILE) followed by getrlimit(RLIMIT_NOFILE) observes the value just set.
// Raises the soft limit to the existing hard limit -- always permitted, no elevated privilege required -- so this is safe to run unconditionally.
var fnRlimitRoundTrip = supervisor.RegisterFunc("proc/rlimit_round_trip", func() error {
	var before rlimitBuf
	if _, _, errno := syscall.RawSyscall(syscall.SYS_GETRLIMIT, rlimitNofile, uintptr(unsafe.Pointer(&before)), 0); errno != 0 {
		return fmt.Errorf("getrlimit (before): %v", errno)
	}

	want := rlimitBuf{Cur: before.Max, Max: before.Max}
	if _, _, errno := syscall.RawSyscall(syscall.SYS_SETRLIMIT, rlimitNofile, uintptr(unsafe.Pointer(&want)), 0); errno != 0 {
		return fmt.Errorf("setrlimit: %v", errno)
	}

	var after rlimitBuf
	if _, _, errno := syscall.RawSyscall(syscall.SYS_GETRLIMIT, rlimitNofile, uintptr(unsafe.Pointer(&after)), 0); errno != 0 {
		return fmt.Errorf("getrlimit (after): %v", errno)
	}
	if after.Cur != want.Cur {
		return fmt.Errorf("expected Cur=%d after setrlimit, got %d", want.Cur, after.Cur)
	}
	return nil
})

// fnPrlimit64SelfRoundTrip verifies prlimit64(0, RLIMIT_NOFILE, new, old) against the calling process itself (vpid=0 special case), that the reported old value matches a prior plain getrlimit, and that the new value is then visible via an explicit vpid=1 lookup (self, by virtual PID).
var fnPrlimit64SelfRoundTrip = supervisor.RegisterFunc("proc/prlimit64_self_round_trip", func() error {
	var old rlimitBuf
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRLIMIT64, 0, rlimitNofile, 0, uintptr(unsafe.Pointer(&old)), 0, 0); errno != 0 {
		return fmt.Errorf("prlimit64 (get via vpid=0): %v", errno)
	}

	want := rlimitBuf{Cur: old.Max, Max: old.Max}
	var prev rlimitBuf
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRLIMIT64, 0, rlimitNofile, uintptr(unsafe.Pointer(&want)), uintptr(unsafe.Pointer(&prev)), 0, 0); errno != 0 {
		return fmt.Errorf("prlimit64 (set via vpid=0): %v", errno)
	}
	if prev.Cur != old.Cur {
		return fmt.Errorf("expected prlimit64 to report old Cur=%d, got %d", old.Cur, prev.Cur)
	}

	var after rlimitBuf
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRLIMIT64, 1, rlimitNofile, 0, uintptr(unsafe.Pointer(&after)), 0, 0); errno != 0 {
		return fmt.Errorf("prlimit64 (get via vpid=1): %v", errno)
	}
	if after.Cur != want.Cur {
		return fmt.Errorf("expected Cur=%d via prlimit64(vpid=1), got %d", want.Cur, after.Cur)
	}
	return nil
})

// fnPrlimit64BadVpidESRCH verifies prlimit64 returns ESRCH for an unknown virtual PID.
var fnPrlimit64BadVpidESRCH = supervisor.RegisterFunc("proc/prlimit64_bad_vpid_esrch", func() error {
	var old rlimitBuf
	_, _, errno := syscall.RawSyscall6(syscall.SYS_PRLIMIT64, 99999, rlimitNofile, 0, uintptr(unsafe.Pointer(&old)), 0, 0)
	if errno != syscall.ESRCH {
		return fmt.Errorf("expected ESRCH, got %v", errno)
	}
	return nil
})

// fnPrlimit64SetOtherVpidNoQuery verifies prlimit64(vpid, resource, &new, NULL)
// -- set-only, no old-value query, targeting another live virtual PID --
// translates vpid to the target's real hostPID before falling through to
// the real syscall.  Regression test for a bug where this exact call shape
// (pendingBuf stays nil, so the passthrough path never touched regs) let
// the raw virtual PID leak into the real prlimit64 call: the real kernel
// would then see prlimit64(2, ...) (PID 2 is not this process's child on
// any real host) and fail, instead of the intended target succeeding.
var fnPrlimit64SetOtherVpidNoQuery = supervisor.RegisterFunc("proc/prlimit64_set_other_vpid_no_query", func() error {
	// Learn our own current NOFILE hard limit via an ordinary file read
	// (not process_vm_readv/writev, which this test must not depend on) so
	// the prlimit64 call below only ever lowers a SOFT limit -- never the
	// hard limit.  That keeps an accidental cross-process hit (if this
	// regresses and lands on the wrong real PID) trivially self-healing: a
	// soft limit can always be raised back up to the hard ceiling without
	// privilege, but lowering the hard limit requires CAP_SYS_RESOURCE to
	// undo.
	data, err := os.ReadFile("/proc/self/limits")
	if err != nil {
		return fmt.Errorf("read /proc/self/limits: %v", err)
	}
	var origMax uint64
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "Max open files") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return fmt.Errorf("unexpected /proc/self/limits format: %q", line)
		}
		origMax, err = strconv.ParseUint(fields[4], 10, 64)
		if err != nil {
			return fmt.Errorf("parse hard NOFILE limit %q: %v", fields[4], err)
		}
	}
	if origMax == 0 {
		return fmt.Errorf("did not find \"Max open files\" in /proc/self/limits")
	}

	r, w, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("pipe: %v", err)
	}
	defer r.Close()
	defer w.Close()
	rfd := r.Fd()

	childPID, _, errno := syscall.RawSyscall(syscall.SYS_FORK, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("fork: %v", errno)
	}
	if childPID == 0 {
		// Child: block on a single raw read (no allocation, no further Go
		// runtime use) until the parent releases it, then exit immediately
		// via a raw syscall -- same fork-safety pattern as
		// fnForkReturnsVirtualChildPID above.
		var scratch [1]byte
		syscall.RawSyscall(syscall.SYS_READ, rfd, uintptr(unsafe.Pointer(&scratch[0])), 1)
		syscall.Exit(0)
	}
	if childPID != 2 {
		return fmt.Errorf("expected fork to return virtualChildPID=2, got %d", childPID)
	}

	newLim := rlimitBuf{Cur: 100, Max: origMax}
	_, _, errno = syscall.RawSyscall6(syscall.SYS_PRLIMIT64, 2, rlimitNofile,
		uintptr(unsafe.Pointer(&newLim)), 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("prlimit64(vpid=2, set-only, no query): %v (raw virtual PID likely leaked into the real syscall)", errno)
	}

	if _, err := w.Write([]byte{0}); err != nil {
		return fmt.Errorf("release write: %v", err)
	}
	var wstatus syscall.WaitStatus
	if _, err := syscall.Wait4(-1, &wstatus, 0, nil); err != nil {
		return fmt.Errorf("wait4: %v", err)
	}
	return nil
})

// fnSchedGetaffinitySelfSucceeds verifies sched_getaffinity(vpid, ...) succeeds against self -- the handler only rewrites the pid argument to the real hostPID and passes through, so this is a translation smoke test.
var fnSchedGetaffinitySelfSucceeds = supervisor.RegisterFunc("proc/sched_getaffinity_self", func() error {
	var mask [128]byte
	_, _, errno := syscall.RawSyscall(syscall.SYS_SCHED_GETAFFINITY, 1, unsafe.Sizeof(mask), uintptr(unsafe.Pointer(&mask[0])))
	if errno != 0 {
		return fmt.Errorf("sched_getaffinity(1, ...): %v", errno)
	}
	return nil
})

// fnSchedGetaffinityBadVpidESRCH verifies sched_getaffinity returns ESRCH for an unknown virtual PID.
var fnSchedGetaffinityBadVpidESRCH = supervisor.RegisterFunc("proc/sched_getaffinity_bad_vpid_esrch", func() error {
	var mask [128]byte
	_, _, errno := syscall.RawSyscall(syscall.SYS_SCHED_GETAFFINITY, 99999, unsafe.Sizeof(mask), uintptr(unsafe.Pointer(&mask[0])))
	if errno != syscall.ESRCH {
		return fmt.Errorf("expected ESRCH, got %v", errno)
	}
	return nil
})

// ---- Tests -----------------------------------------------------------------

func TestVirtualPIDIsOne(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnVirtualPIDIsOne)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (getpid did not return 1)", result.ExitCode)
	}
}

func TestVirtualTIDIsOne(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnVirtualTIDIsOne)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (gettid did not return 1)", result.ExitCode)
	}
}

func TestForkReturnsVirtualChildPID(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnForkReturnsVirtualChildPID)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (fork virtual child PID test failed)", result.ExitCode)
	}
}

func TestCloneNewPIDReturnsEnosys(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnCloneNewPIDReturnsEnosys)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (clone CLONE_NEWPID did not return ENOSYS)", result.ExitCode)
	}
}

func TestClone3ReturnsEnosys(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnClone3ReturnsEnosys)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (clone3 did not return ENOSYS)", result.ExitCode)
	}
}

func TestPdeathsigRoundTrip(t *testing.T) {
	assertUnderAllBackends(t, fnPdeathsigRoundTrip)
}

func TestSetTidAddressReturnsVirtualTID(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnSetTidAddressReturnsVirtualTID)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (set_tid_address did not return virtualTID=1)", result.ExitCode)
	}
}

func TestKillSelfExists(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnKillSelfExists)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (kill(vpid, 0) existence probe failed)", result.ExitCode)
	}
}

func TestKillNonexistentESRCH(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnKillNonexistentESRCH)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (kill on unknown vpid did not return ESRCH)", result.ExitCode)
	}
}

func TestKillDeliversSignal(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnKillDeliversSignal)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (kill did not deliver SIGUSR1)", result.ExitCode)
	}
}

func TestSigtrapViaKillDelivered(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnSigtrapViaKillDelivered)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (SIGTRAP via kill() was not delivered)", result.ExitCode)
	}
}

func TestSelfSigkillPropagatesSignalExitCode(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnSelfSigkill)
	if err != nil {
		t.Fatal(err)
	}
	const want = 128 + int(syscall.SIGKILL)
	if result.ExitCode != want {
		t.Fatalf("guest exited %d, want %d (128+SIGKILL, from handleWIFSIGNALED)", result.ExitCode, want)
	}
}

func TestGetppidReturnsVirtualParentPID(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnGetppidReturnsVirtualParentPID)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (child's getppid() did not return virtualPPID=1)", result.ExitCode)
	}
}

func TestDumpableRoundTrip(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnDumpableRoundTrip)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (prctl dumpable round-trip failed)", result.ExitCode)
	}
}

// TestRunEchoHello exercises Runtime.Run -- the primary entrypoint for
// running a real external binary -- which every other test in this file
// bypasses in favor of RunRegisteredFunc.  Matches the canonical Tier 2
// example in DESIGN.md's Testing Strategy section.  Stdout/Stderr capture
// is not implemented in Phase 1 (cmd.Stdout/Stderr are wired directly to
// the supervisor's own stdout/stderr), so only ExitCode is checked here.
func TestRunEchoHello(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.Run(context.Background(), "echo", "hello")
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("echo exited %d", result.ExitCode)
	}
}

func TestTgkillSelfExists(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnTgkillSelfExists)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (tgkill against self failed)", result.ExitCode)
	}
}

func TestTgkillBadTgidESRCH(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnTgkillBadTgidESRCH)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (tgkill on unknown vTGID did not return ESRCH)", result.ExitCode)
	}
}

func TestTgkillZeroArgsEINVAL(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnTgkillZeroArgsEINVAL)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (tgkill with vTGID=0 did not return EINVAL)", result.ExitCode)
	}
}

func TestTkillSelfExists(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnTkillSelfExists)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (tkill against self failed)", result.ExitCode)
	}
}

func TestTkillBadTidESRCH(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnTkillBadTidESRCH)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (tkill on unknown vTID did not return ESRCH)", result.ExitCode)
	}
}

func TestGetrlimitInvalidResourceEINVAL(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnGetrlimitInvalidResourceEINVAL)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (getrlimit with invalid resource did not return EINVAL)", result.ExitCode)
	}
}

func TestRlimitRoundTrip(t *testing.T) {
	assertUnderAllBackends(t, fnRlimitRoundTrip)
}

func TestPrlimit64SelfRoundTrip(t *testing.T) {
	assertUnderAllBackends(t, fnPrlimit64SelfRoundTrip)
}

func TestPrlimit64BadVpidESRCH(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnPrlimit64BadVpidESRCH)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (prlimit64 on unknown vpid did not return ESRCH)", result.ExitCode)
	}
}

// readMaxOpenFilesLine reads the "Max open files" line from a real, live
// /proc/<pid>/limits.  Used to prove a syscall did (or did not) touch a
// specific real process's actual kernel-enforced limits -- ordinary file
// I/O, unrelated to process_vm_readv/writev.
func readMaxOpenFilesLine(t *testing.T, pid int) string {
	t.Helper()
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/limits", pid))
	if err != nil {
		t.Fatalf("read /proc/%d/limits: %v", pid, err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Max open files") {
			return line
		}
	}
	t.Fatalf("no \"Max open files\" line in /proc/%d/limits", pid)
	return ""
}

func TestPrlimit64SetOtherVpidNoQuery(t *testing.T) {
	// Real PID 2 exists on essentially every live Linux host (kthreadd, or
	// -- as observed in some sandboxes -- an unrelated same-UID supervisor
	// process) and is never this test's own child.  If the fix regresses
	// and the raw virtual PID leaks into the real prlimit64 syscall, a
	// same-UID PID 2 can have ITS real limit silently changed instead of
	// the intended child's.  Assert that does not happen, in addition to
	// the guest itself observing success.
	//
	// Some sandboxes run with no real PID 2 at all (only PID 1 alive); when
	// that's the case there is no unrelated process for a leaked raw PID to
	// clobber, so the cross-check is unobservable -- run the guest (the
	// vpid->hostPID translation check) and skip the host-side comparison.
	_, statErr := os.Stat("/proc/2/limits")
	guarded := statErr == nil
	before := ""
	if guarded {
		before = readMaxOpenFilesLine(t, 2)
	}

	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnPrlimit64SetOtherVpidNoQuery)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (prlimit64 set-only on another vpid did not translate to the real hostPID)", result.ExitCode)
	}

	if guarded {
		after := readMaxOpenFilesLine(t, 2)
		if before != after {
			t.Fatalf("real PID 2's limits changed (%q -> %q): the virtual PID likely leaked into the real prlimit64 syscall and clobbered an unrelated process", before, after)
		}
	}
}

func TestSchedGetaffinitySelfSucceeds(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnSchedGetaffinitySelfSucceeds)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (sched_getaffinity against self failed)", result.ExitCode)
	}
}

func TestSchedGetaffinityBadVpidESRCH(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fnSchedGetaffinityBadVpidESRCH)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (sched_getaffinity on unknown vpid did not return ESRCH)", result.ExitCode)
	}
}
