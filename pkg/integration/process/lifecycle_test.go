//go:build linux && !posix_trap

package process_test

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/values-conflict/simulacra/pkg/envs"
	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
	"golang.org/x/sys/unix"
)

// onNonLeaderThread runs fn on a goroutine locked to a thread other than the thread group leader.
func onNonLeaderThread(fn func() error) error {
	done := make(chan error)
	var try func()
	try = func() {
		runtime.LockOSThread() // never unlocked: a thread found unsuitable stays parked here
		if unix.Gettid() == unix.Getpid() {
			go try()
			select {}
		}
		done <- fn()
		select {}
	}
	go try()
	return <-done
}

// fnAfterExec is the image fnExecFromThread becomes: interception must still pair every syscall's entry with its exit.
var fnAfterExec = supervisor.RegisterFunc("proc/after_exec", func() error {
	for range 20 {
		if pid, tid := syscall.Getpid(), unix.Gettid(); pid != 1 || tid < 1 || tid > 255 {
			return fmt.Errorf("after exec: getpid() = %d, gettid() = %d; want virtual IDs", pid, tid)
		}
	}
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(-1, &ws, 0, nil); err != syscall.ECHILD {
		return fmt.Errorf("after exec: wait4: %v, want ECHILD", err)
	}
	return nil
})

// fnExecFromThread execs from a non-leader thread, which the kernel renames to the leader.
var fnExecFromThread = supervisor.RegisterFunc("proc/exec_from_thread", func() error {
	return onNonLeaderThread(func() error {
		env := envs.Set(os.Environ(), "_SIMULACRA_FUNC", string(fnAfterExec))
		return syscall.Exec(os.Args[0], os.Args, env)
	})
})

// fnThreadIDs verifies that threads have distinct virtual TIDs that signalling accepts.
var fnThreadIDs = supervisor.RegisterFunc("proc/thread_ids", func() error {
	main := unix.Gettid()
	return onNonLeaderThread(func() error {
		tid := unix.Gettid()
		if tid == main || tid <= 1 || tid > 255 {
			return fmt.Errorf("gettid() = %d on a second thread (first: %d)", tid, main)
		}
		if err := unix.Tgkill(1, tid, 0); err != nil {
			return fmt.Errorf("tgkill(1, %d, 0): %v", tid, err)
		}
		if err := unix.SchedGetaffinity(tid, new(unix.CPUSet)); err != nil {
			return fmt.Errorf("sched_getaffinity(%d): %v", tid, err)
		}
		if ppid := os.Getppid(); ppid != 0 {
			return fmt.Errorf("getppid() from a thread of the initial process = %d, want 0", ppid)
		}
		return nil
	})
})

// blockedChild forks a child that waits for a byte on the returned pipe before exiting.
func blockedChild() (pid int, release func(), err error) {
	var fds [2]int
	if err := syscall.Pipe(fds[:]); err != nil {
		return 0, nil, err
	}
	var b [1]byte
	r, _, errno := rawFork()
	if errno != 0 {
		return 0, nil, fmt.Errorf("fork: %v", errno)
	}
	if r == 0 {
		syscall.RawSyscall(syscall.SYS_READ, uintptr(fds[0]), uintptr(unsafe.Pointer(&b[0])), 1)
		syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
	}
	return int(r), func() { syscall.Write(fds[1], b[:]) }, nil //nolint:errcheck // a stuck child fails the following wait
}

// fnPIDArguments verifies that syscalls naming a task accept virtual PIDs and refuse unknown ones.
var fnPIDArguments = supervisor.RegisterFunc("proc/pid_arguments", func() error {
	child, release, err := blockedChild()
	if err != nil {
		return err
	}
	var local, remote [1]byte
	calls := []struct {
		name string
		call func(pid int) error
	}{
		{"sched_getscheduler", func(pid int) error {
			_, _, e := syscall.Syscall(syscall.SYS_SCHED_GETSCHEDULER, uintptr(pid), 0, 0)
			return errnoOrNil(e)
		}},
		{"getpriority", func(pid int) error { _, err := unix.Getpriority(unix.PRIO_PROCESS, pid); return err }},
		{"pidfd_open", func(pid int) error { _, err := unix.PidfdOpen(pid, 0); return err }},
		{"process_vm_readv", func(pid int) error {
			iov := []unix.Iovec{{Base: &local[0]}}
			iov[0].SetLen(1)
			_, err := unix.ProcessVMReadv(pid, iov, []unix.RemoteIovec{{Base: uintptr(unsafe.Pointer(&remote[0])), Len: 1}}, 0)
			return err
		}},
	}
	for _, c := range calls {
		if err := c.call(child); err != nil && !(c.name == "process_vm_readv" && err == syscall.ENOSYS) {
			return fmt.Errorf("%s(child %d): %v", c.name, child, err)
		}
		if err := c.call(30000); err != syscall.ESRCH && !(c.name == "process_vm_readv" && err == syscall.ENOSYS) {
			return fmt.Errorf("%s(unknown): %v, want ESRCH", c.name, err)
		}
	}
	// already traced by the supervisor, so the kernel refuses a second tracer
	if err := unix.PtraceAttach(child); err != syscall.EPERM {
		return fmt.Errorf("ptrace(ATTACH, child): %v, want EPERM", err)
	}
	release()
	var ws syscall.WaitStatus
	_, err = syscall.Wait4(child, &ws, 0, nil)
	return err
})

func errnoOrNil(e syscall.Errno) error {
	if e != 0 {
		return e
	}
	return nil
}

// fnBroadcastKill verifies kill(0) and kill(-1) reach supervised processes only.
var fnBroadcastKill = supervisor.RegisterFunc("proc/broadcast_kill", func() error {
	got := make(chan os.Signal, 1)
	signal.Notify(got, syscall.SIGUSR1)
	if err := syscall.Kill(0, syscall.SIGUSR1); err != nil {
		return fmt.Errorf("kill(0): %v", err)
	}
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		return fmt.Errorf("kill(0) did not reach the caller")
	}
	child, _, err := blockedChild()
	if err != nil {
		return err
	}
	if err := syscall.Kill(-1, syscall.SIGKILL); err != nil {
		return fmt.Errorf("kill(-1): %v", err)
	}
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(child, &ws, 0, nil); err != nil || ws.Signal() != syscall.SIGKILL {
		return fmt.Errorf("child after kill(-1): status %#x, %v", ws, err)
	}
	return nil
})

// fnCollectedSignalSender verifies the sender of a signal collected with rt_sigtimedwait is virtual.
var fnCollectedSignalSender = supervisor.RegisterFunc("proc/collected_signal_sender", func() error {
	runtime.LockOSThread()
	set := uint64(1) << (syscall.SIGUSR2 - 1)
	if _, _, e := syscall.RawSyscall6(syscall.SYS_RT_SIGPROCMASK, 0 /*SIG_BLOCK*/, uintptr(unsafe.Pointer(&set)), 0, 8, 0, 0); e != 0 {
		return fmt.Errorf("rt_sigprocmask: %v", e)
	}
	if err := unix.Tgkill(unix.Getpid(), unix.Gettid(), syscall.SIGUSR2); err != nil {
		return err
	}
	var info [128]byte
	if _, _, e := syscall.Syscall6(syscall.SYS_RT_SIGTIMEDWAIT, uintptr(unsafe.Pointer(&set)), uintptr(unsafe.Pointer(&info[0])), 0, 8, 0, 0); e != 0 {
		return fmt.Errorf("rt_sigtimedwait: %v", e)
	}
	if sender := *(*int32)(unsafe.Pointer(&info[siginfoPID])); sender != 1 {
		return fmt.Errorf("si_pid = %d, want virtual PID 1", sender)
	}
	return nil
})

// fnOrphanAdoption verifies that an orphan is reparented to the initial process, which can reap it.
var fnOrphanAdoption = supervisor.RegisterFunc("proc/orphan_adoption", func() error {
	pause := syscall.Timespec{Nsec: 10e6}
	middle, _, errno := rawFork()
	if errno != 0 {
		return fmt.Errorf("fork: %v", errno)
	}
	if middle == 0 {
		if r, _, _ := rawFork(); r != 0 {
			syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
		}
		var ppid uintptr
		for range 300 {
			if ppid, _, _ = syscall.RawSyscall(syscall.SYS_GETPPID, 0, 0, 0); ppid == 1 {
				break
			}
			syscall.RawSyscall(syscall.SYS_NANOSLEEP, uintptr(unsafe.Pointer(&pause)), 0, 0)
		}
		syscall.RawSyscall(syscall.SYS_EXIT_GROUP, ppid, 0, 0)
	}
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(int(middle), &ws, 0, nil); err != nil {
		return fmt.Errorf("wait4(middle): %v", err)
	}
	orphan, err := syscall.Wait4(-1, &ws, 0, nil)
	if err != nil {
		return fmt.Errorf("wait4 for the orphan: %v", err)
	}
	if orphan == int(middle) || ws.ExitStatus() != 1 {
		return fmt.Errorf("reaped %d with getppid() = %d, want the orphan reporting 1", orphan, ws.ExitStatus())
	}
	var subreaper int32 = -1
	if err := unix.Prctl(unix.PR_GET_CHILD_SUBREAPER, uintptr(unsafe.Pointer(&subreaper)), 0, 0, 0); err != nil || subreaper != 0 {
		return fmt.Errorf("PR_GET_CHILD_SUBREAPER = %d, %v; the supervisor's use of it must be invisible", subreaper, err)
	}
	return nil
})

// fnParentDeathSignal verifies that a process's own PR_SET_PDEATHSIG does not signal its children.
var fnParentDeathSignal = supervisor.RegisterFunc("proc/parent_death_signal", func() error {
	var fds [2]int
	if err := syscall.Pipe(fds[:]); err != nil {
		return err
	}
	pause := syscall.Timespec{Nsec: 200e6}
	b := [1]byte{1}
	middle, _, errno := rawFork()
	if errno != 0 {
		return fmt.Errorf("fork: %v", errno)
	}
	if middle == 0 {
		syscall.RawSyscall(syscall.SYS_PRCTL, unix.PR_SET_PDEATHSIG, uintptr(syscall.SIGKILL), 0)
		if r, _, _ := rawFork(); r != 0 {
			syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
		}
		syscall.RawSyscall(syscall.SYS_NANOSLEEP, uintptr(unsafe.Pointer(&pause)), 0, 0)
		syscall.RawSyscall(syscall.SYS_WRITE, uintptr(fds[1]), uintptr(unsafe.Pointer(&b[0])), 1)
		syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
	}
	syscall.Close(fds[1]) //nolint:errcheck
	if n, err := syscall.Read(fds[0], b[:]); n != 1 {
		return fmt.Errorf("grandchild did not survive its parent: read %d, %v", n, err)
	}
	return nil
})

// realLimit returns the soft value the kernel itself reports for the named line of /proc/self/limits.
func realLimit(name string) (string, error) {
	data, err := os.ReadFile("/proc/self/limits")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, name); ok {
			return strings.Fields(rest)[0], nil
		}
	}
	return "", fmt.Errorf("no %q line", name)
}

// fnRlimitRules verifies failed and virtual-only limit changes.
var fnRlimitRules = supervisor.RegisterFunc("proc/rlimit_rules", func() error {
	var before, after unix.Rlimit
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil { // must not lock the supervisor out of memory
		return err
	}
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &before); err != nil {
		return fmt.Errorf("getrlimit: %v", err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 10, Max: 1 << 40}); err != syscall.EPERM {
		return fmt.Errorf("raising the hard limit beyond nr_open: %v, want EPERM", err)
	}
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &after); err != nil || after != before {
		return fmt.Errorf("limit after a refused change: %+v, %v; want %+v", after, err, before)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
		return err
	}
	real, err := realLimit("Max processes")
	if err != nil {
		return err
	}
	if err := unix.Getrlimit(unix.RLIMIT_NPROC, &before); err != nil {
		return err
	}
	want := unix.Rlimit{Cur: 7, Max: before.Max}
	if err := unix.Setrlimit(unix.RLIMIT_NPROC, &want); err != nil {
		return fmt.Errorf("setrlimit(NPROC): %v", err)
	}
	if err := unix.Getrlimit(unix.RLIMIT_NPROC, &after); err != nil || after != want {
		return fmt.Errorf("virtual NPROC = %+v, %v; want %+v", after, err, want)
	}
	if now, err := realLimit("Max processes"); err != nil || now != real {
		return fmt.Errorf("real NPROC changed: %s -> %s, %v", real, now, err)
	}
	return nil
})

// fnCredentialMessages verifies SCM_CREDENTIALS carry virtual PIDs in both directions.
var fnCredentialMessages = supervisor.RegisterFunc("proc/credential_messages", func() error {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	if err := syscall.SetsockoptInt(fds[1], syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1); err != nil {
		return err
	}
	oob := syscall.UnixCredentials(&syscall.Ucred{Pid: 1, Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid())})
	original := string(oob)
	if err := syscall.Sendmsg(fds[0], []byte("x"), oob, nil, 0); err != nil {
		return fmt.Errorf("sendmsg with virtual credentials: %v", err)
	}
	if string(oob) != original {
		return fmt.Errorf("the guest's control buffer was left rewritten")
	}
	buf, control := make([]byte, 1), make([]byte, 128)
	_, n, _, _, err := syscall.Recvmsg(fds[1], buf, control, 0)
	if err != nil {
		return fmt.Errorf("recvmsg: %v", err)
	}
	messages, err := syscall.ParseSocketControlMessage(control[:n])
	if err != nil || len(messages) != 1 {
		return fmt.Errorf("control messages: %d, %v", len(messages), err)
	}
	cred, err := syscall.ParseUnixCredentials(&messages[0])
	if err != nil || cred.Pid != 1 || int(cred.Uid) != os.Getuid() || int(cred.Gid) != os.Getgid() {
		return fmt.Errorf("received credentials %+v, %v; want PID 1 and the IDs sent", cred, err)
	}
	return nil
})

// fnHostPIDs verifies that under --pid=host the guest's PIDs are the kernel's.
var fnHostPIDs = supervisor.RegisterFunc("proc/host_pids", func() error {
	data, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return err
	}
	if real, _, _ := strings.Cut(string(data), " "); real != fmt.Sprint(os.Getpid()) {
		return fmt.Errorf("getpid() = %d, kernel says %s", os.Getpid(), real)
	}
	child, err := forkExit(0)
	if err != nil {
		return err
	}
	var ws syscall.WaitStatus
	got, err := syscall.Wait4(child, &ws, 0, nil)
	if got != child {
		return fmt.Errorf("wait4(%d) = %d, %v", child, got, err)
	}
	return nil
})

// fnInitialLimit verifies Config.Ulimits reaches both the virtual view and the real process.
var fnInitialLimit = supervisor.RegisterFunc("proc/initial_limit", func() error {
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &rl); err != nil || rl.Cur != 0 || rl.Max != 0 {
		return fmt.Errorf("virtual core limit = %+v, %v; want 0:0", rl, err)
	}
	if real, err := realLimit("Max core file size"); err != nil || real != "0" {
		return fmt.Errorf("real core limit = %s, %v; want 0", real, err)
	}
	return nil
})

func TestExecFromThread(t *testing.T)        { assertGuestSucceeds(t, fnExecFromThread) }
func TestThreadIDs(t *testing.T)             { assertGuestSucceeds(t, fnThreadIDs) }
func TestPIDArguments(t *testing.T)          { assertGuestSucceeds(t, fnPIDArguments) }
func TestCollectedSignalSender(t *testing.T) { assertGuestSucceeds(t, fnCollectedSignalSender) }
func TestOrphanAdoption(t *testing.T)        { assertGuestSucceeds(t, fnOrphanAdoption) }
func TestParentDeathSignal(t *testing.T)     { assertGuestSucceeds(t, fnParentDeathSignal) }
func TestRlimitRules(t *testing.T)           { assertUnderAllBackends(t, fnRlimitRules) }
func TestCredentialMessages(t *testing.T)    { assertUnderAllBackends(t, fnCredentialMessages) }

// a leaked kill(0) would hit this test process, which shares the guest's host process group
func TestBroadcastKill(t *testing.T) {
	leaked := make(chan os.Signal, 1)
	signal.Notify(leaked, syscall.SIGUSR1)
	defer signal.Stop(leaked)
	assertGuestSucceeds(t, fnBroadcastKill)
	select {
	case <-leaked:
		t.Fatal("the guest's kill(0) reached the supervisor")
	case <-time.After(100 * time.Millisecond):
	}
}

func runConfigured(t *testing.T, cfg simulation.Config, fn supervisor.Func) {
	t.Helper()
	cfg.ReadOnly = true
	rt := supervisor.New(cfg)
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fn)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (its stderr above names the failure)", result.ExitCode)
	}
}

func TestHostPIDMode(t *testing.T) { runConfigured(t, simulation.Config{PIDHost: true}, fnHostPIDs) }

func TestInitialUlimit(t *testing.T) {
	runConfigured(t, simulation.Config{Ulimits: []simulation.UlimitEntry{{Resource: simulation.RLIMIT_CORE}}}, fnInitialLimit)
}

func TestUlimitBeyondPrivilegeFailsStartup(t *testing.T) {
	supervisable.Require(t, "/bin/true")
	rt := supervisor.New(simulation.Config{ReadOnly: true, Ulimits: []simulation.UlimitEntry{{Resource: simulation.RLIMIT_NOFILE, Soft: 1 << 40, Hard: 1 << 40}}})
	defer rt.Close()
	if result, err := rt.Run(context.Background(), "/bin/true"); err == nil {
		t.Fatalf("Run succeeded (%+v), want an error", result)
	}
}

// the initial process's end is the simulation's end, and its status the simulation's
func TestInitialProcessStatus(t *testing.T) {
	tests := []struct {
		name     string
		script   string
		timeout  time.Duration
		exitCode int
		signal   syscall.Signal
	}{
		{"exit status outlasts a background job", `sleep 30 >/dev/null 2>&1 & exit 3`, time.Minute, 3, 0},
		{"killed by signal", `kill -TERM $$`, time.Minute, 128 + int(syscall.SIGTERM), syscall.SIGTERM},
		{"cancelled", `sleep 30`, 500 * time.Millisecond, 128 + int(syscall.SIGKILL), syscall.SIGKILL},
		{"exec keeps interception", `exec /bin/sh -c 'exec /bin/sh -c "[ \$\$ = 1 ]"'`, time.Minute, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), tt.timeout)
			defer cancel()
			rt := newRT()
			defer rt.Close()
			start := time.Now()
			supervisable.Require(t, "/bin/sh")
			result, err := rt.Run(ctx, "/bin/sh", "-c", tt.script)
			if err != nil {
				t.Fatal(err)
			}
			if result.ExitCode != tt.exitCode || result.Signal != tt.signal {
				t.Errorf("sh -c %q: exit %d signal %v, want exit %d signal %v", tt.script, result.ExitCode, result.Signal, tt.exitCode, tt.signal)
			}
			if elapsed := time.Since(start); elapsed > 20*time.Second {
				t.Errorf("took %s: a leftover process kept the simulation alive", elapsed)
			}
		})
	}
}

// fnPrioritySelectors verifies that a group selector and a user selector are over the guest's own tasks, of which there are none in the group or of the user that it names (the host's users and groups are not the guest's to reach: see TestUserPriority and TestGroupPriority for the ones that have them).  Every ID used matches nothing, so a regression is harmless to the host.
var fnPrioritySelectors = supervisor.RegisterFunc("proc/priority_selectors", func() error {
	const nobody = 0x3ffffff0
	calls := []struct {
		name      string
		nr        uintptr
		which     uintptr
		want      syscall.Errno
		extraArgs uintptr
	}{
		{"setpriority(PRIO_PGRP)", syscall.SYS_SETPRIORITY, 1, syscall.ESRCH, 0},
		{"setpriority(PRIO_USER)", syscall.SYS_SETPRIORITY, 2, syscall.ESRCH, 0},
		{"getpriority(PRIO_USER)", syscall.SYS_GETPRIORITY, 2, syscall.ESRCH, 0},
		{"ioprio_set(IOPRIO_WHO_PGRP)", unix.SYS_IOPRIO_SET, 2, syscall.ESRCH, 2<<13 | 4},
		{"ioprio_set(IOPRIO_WHO_USER)", unix.SYS_IOPRIO_SET, 3, syscall.ESRCH, 2<<13 | 4},
		{"ioprio_get(IOPRIO_WHO_USER)", unix.SYS_IOPRIO_GET, 3, syscall.ESRCH, 0},
		{"setpriority(bad selector)", syscall.SYS_SETPRIORITY, 99, syscall.EINVAL, 0},
	}
	for _, c := range calls {
		if _, _, got := syscall.Syscall(c.nr, c.which, nobody, c.extraArgs); got != c.want {
			return fmt.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if _, err := unix.Getpriority(unix.PRIO_PROCESS, 0); err != nil {
		return fmt.Errorf("getpriority(self): %v", err)
	}
	return nil
})

// fnZombieTarget verifies that an unreaped child can still be named, and a reaped one cannot.
var fnZombieTarget = supervisor.RegisterFunc("proc/zombie_target", func() error {
	child, err := forkExit(0)
	if err != nil {
		return err
	}
	time.Sleep(200 * time.Millisecond)
	if err := syscall.Kill(child, 0); err != nil {
		return fmt.Errorf("kill(zombie, 0): %v", err)
	}
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(child, &ws, 0, nil); err != nil {
		return err
	}
	if err := syscall.Kill(child, 0); err != syscall.ESRCH {
		return fmt.Errorf("kill(reaped, 0): %v, want ESRCH", err)
	}
	// with SIGCHLD ignored the kernel reaps by itself
	signal.Ignore(syscall.SIGCHLD)
	if child, err = forkExit(0); err != nil {
		return err
	}
	time.Sleep(200 * time.Millisecond)
	if err := syscall.Kill(child, 0); err != syscall.ESRCH {
		return fmt.Errorf("kill(auto-reaped, 0): %v, want ESRCH", err)
	}
	return nil
})

func TestPrioritySelectors(t *testing.T) { assertGuestSucceeds(t, fnPrioritySelectors) }
func TestZombieTarget(t *testing.T)      { assertGuestSucceeds(t, fnZombieTarget) }

// fnExitWhileCloning has the runtime make threads (a goroutine locked to its thread needs one of its own) as the process ends, so that the end of the group meets a clone that is half done.
var fnExitWhileCloning = supervisor.RegisterFunc("proc/exit_while_cloning", func() error {
	for range 24 {
		go func() {
			runtime.LockOSThread()
			select {}
		}()
	}
	return nil
})

// A group that is killed while one of its threads is in clone has a new thread that no handler was told of: the thread that made it is woken from its clone event by the kill, and its message, which names the new thread, is gone when it is asked for.  The new thread is going to die with the group, but only if someone resumes its stops (the first one, and its exit's), and the group is not over until it is: the run waited for ever.  It happens once in a few hundred ends of a group on two CPUs, so this ends many.
func TestExitWhileCloning(t *testing.T) {
	rt := newRT()
	defer rt.Close()
	for i := range 60 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		result, err := rt.RunRegisteredFunc(ctx, fnExitWhileCloning)
		cancel()
		if err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
		if result.ExitCode != 0 {
			t.Fatalf("run %d: guest exited %d (its stderr above names the failure)", i, result.ExitCode)
		}
	}
}
