//go:build linux && !posix_trap

package process_test

import (
	"context"
	"encoding/binary"
	"fmt"
	"syscall"
	"testing"
	"unsafe"

	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
	"github.com/values-conflict/simulacra/pkg/supervisor"
	"golang.org/x/sys/unix"
)

// forkExit forks a child that immediately exits with status, using raw syscalls only (no further Go runtime use in the child), and returns the PID fork reported.
func forkExit(status int) (int, error) {
	pid, _, errno := rawFork()
	if errno != 0 {
		return 0, fmt.Errorf("fork: %v", errno)
	}
	if pid == 0 {
		syscall.RawSyscall(syscall.SYS_EXIT_GROUP, uintptr(status), 0, 0)
	}
	return int(pid), nil
}

// fnWait4VirtualPID verifies that wait4 accepts and returns virtual PIDs, both for a named child and for any child.
var fnWait4VirtualPID = supervisor.RegisterFunc("proc/wait4_virtual_pid", func() error {
	for _, byName := range []bool{true, false} {
		child, err := forkExit(7)
		if err != nil {
			return err
		}
		target := -1
		if byName {
			target = child
		}
		var ws syscall.WaitStatus
		got, err := syscall.Wait4(target, &ws, 0, nil)
		if err != nil {
			return fmt.Errorf("wait4(%d): %v", target, err)
		}
		if got != child || ws.ExitStatus() != 7 {
			return fmt.Errorf("wait4(%d) = %d (status %d), want %d (status 7)", target, got, ws.ExitStatus(), child)
		}
		// reaped: naming it again must fail
		if _, err := syscall.Wait4(child, &ws, 0, nil); err != syscall.ECHILD {
			return fmt.Errorf("second wait4(%d): %v, want ECHILD", child, err)
		}
	}
	return nil
})

// fnWait4UnknownPID verifies that waiting for a PID that is not a child fails ECHILD, and that bad options are still reported by the kernel.
var fnWait4UnknownPID = supervisor.RegisterFunc("proc/wait4_unknown_pid", func() error {
	var ws syscall.WaitStatus
	for _, pid := range []int{1, 99999} {
		if _, err := syscall.Wait4(pid, &ws, 0, nil); err != syscall.ECHILD {
			return fmt.Errorf("wait4(%d): %v, want ECHILD", pid, err)
		}
	}
	if _, err := syscall.Wait4(99999, &ws, 0x10000000, nil); err != syscall.EINVAL {
		return fmt.Errorf("wait4 with bad options: %v, want EINVAL", err)
	}
	return nil
})

// fnWait4NoHang verifies the WNOHANG zero return while a child is still running, then reaps it by name.
var fnWait4NoHang = supervisor.RegisterFunc("proc/wait4_nohang", func() error {
	var fds [2]int
	if err := syscall.Pipe(fds[:]); err != nil {
		return err
	}
	var b [1]byte
	pid, _, errno := rawFork()
	if errno != 0 {
		return fmt.Errorf("fork: %v", errno)
	}
	if pid == 0 {
		syscall.RawSyscall(syscall.SYS_READ, uintptr(fds[0]), uintptr(unsafe.Pointer(&b[0])), 1)
		syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
	}
	child := int(pid)
	var ws syscall.WaitStatus
	if got, err := syscall.Wait4(child, &ws, syscall.WNOHANG, nil); got != 0 || err != nil {
		return fmt.Errorf("wait4(WNOHANG) on a running child = %d, %v; want 0, nil", got, err)
	}
	if _, err := syscall.Write(fds[1], b[:]); err != nil {
		return err
	}
	if got, err := syscall.Wait4(child, &ws, 0, nil); got != child || err != nil {
		return fmt.Errorf("wait4(%d) = %d, %v", child, got, err)
	}
	return nil
})

// fnWaitidVirtualPID verifies waitid's PID translation in both directions, including a WNOWAIT peek that must leave the child waitable.
var fnWaitidVirtualPID = supervisor.RegisterFunc("proc/waitid_virtual_pid", func() error {
	child, err := forkExit(0)
	if err != nil {
		return err
	}
	steps := []struct {
		name    string
		idtype  int
		id      int
		options int
	}{
		{"P_PID peek", unix.P_PID, child, unix.WEXITED | unix.WNOWAIT},
		{"P_ALL peek", unix.P_ALL, 0, unix.WEXITED | unix.WNOWAIT},
		{"P_PID reap", unix.P_PID, child, unix.WEXITED},
	}
	for _, s := range steps {
		var info [128]byte // siginfo_t
		_, _, errno := syscall.Syscall6(syscall.SYS_WAITID, uintptr(s.idtype), uintptr(s.id), uintptr(unsafe.Pointer(&info[0])), uintptr(s.options), 0, 0)
		if errno != 0 {
			return fmt.Errorf("waitid %s: %v", s.name, errno)
		}
		if got := int(int32(binary.LittleEndian.Uint32(info[siginfoPID : siginfoPID+4]))); got != child {
			return fmt.Errorf("waitid %s: si_pid = %d, want %d", s.name, got, child)
		}
	}
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(child, &ws, 0, nil); err != syscall.ECHILD {
		return fmt.Errorf("wait4 after waitid reaped: %v, want ECHILD", err)
	}
	return nil
})

// fnForkIsolatesRlimits verifies that a child's setrlimit does not change its parent's limits.
var fnForkIsolatesRlimits = supervisor.RegisterFunc("proc/fork_isolates_rlimits", func() error {
	var before, after, lowered rlimitWords
	if _, _, e := syscall.RawSyscall(sysGetrlimitWords, rlimitNofile, uintptr(unsafe.Pointer(&before)), 0); e != 0 {
		return fmt.Errorf("getrlimit: %v", e)
	}
	lowered = rlimitWords{Cur: 64, Max: before.Max}
	pid, _, errno := rawFork()
	if errno != 0 {
		return fmt.Errorf("fork: %v", errno)
	}
	if pid == 0 {
		_, _, e := syscall.RawSyscall(sysSetrlimitWords, rlimitNofile, uintptr(unsafe.Pointer(&lowered)), 0)
		syscall.RawSyscall(syscall.SYS_EXIT_GROUP, uintptr(e), 0, 0)
	}
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(int(pid), &ws, 0, nil); err != nil {
		return fmt.Errorf("wait4: %v", err)
	}
	if ws.ExitStatus() != 0 {
		return fmt.Errorf("child setrlimit failed with errno %d", ws.ExitStatus())
	}
	if _, _, e := syscall.RawSyscall(sysGetrlimitWords, rlimitNofile, uintptr(unsafe.Pointer(&after)), 0); e != 0 {
		return fmt.Errorf("getrlimit: %v", e)
	}
	if after != before {
		return fmt.Errorf("parent rlimit changed by child: %+v -> %+v", before, after)
	}
	return nil
})

func TestWait4VirtualPID(t *testing.T)     { assertUnderAllBackends(t, fnWait4VirtualPID) }
func TestWait4UnknownPID(t *testing.T)     { assertGuestSucceeds(t, fnWait4UnknownPID) }
func TestWait4NoHang(t *testing.T)         { assertGuestSucceeds(t, fnWait4NoHang) }
func TestWaitidVirtualPID(t *testing.T)    { assertUnderAllBackends(t, fnWaitidVirtualPID) }
func TestForkIsolatesRlimits(t *testing.T) { assertGuestSucceeds(t, fnForkIsolatesRlimits) }

func assertGuestSucceeds(t *testing.T, fn supervisor.Func) {
	t.Helper()
	rt := newRT()
	defer rt.Close()
	result, err := rt.RunRegisteredFunc(context.Background(), fn)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (its stderr above names the failure)", result.ExitCode)
	}
}

// shells rely on wait for every conditional: before PID translation, each of these took the wrong branch
func TestShellExitStatus(t *testing.T) {
	scripts := []struct{ name, script string }{
		{"success", `/bin/true && exit 0; exit 9`},
		{"failure", `/bin/false; [ $? = 1 ]`},
		{"pipeline", `echo a | grep -q a`},
		{"wait for background job", `/bin/false & wait $!; [ $? = 1 ]`},
	}
	for _, s := range scripts {
		t.Run(s.name, func(t *testing.T) {
			rt := newRT()
			defer rt.Close()
			supervisable.Require(t, "/bin/sh")
			result, err := rt.Run(context.Background(), "/bin/sh", "-c", s.script)
			if err != nil {
				t.Fatal(err)
			}
			if result.ExitCode != 0 {
				t.Errorf("sh -c %q exited %d, want 0", s.script, result.ExitCode)
			}
		})
	}
}
