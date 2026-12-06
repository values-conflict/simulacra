//go:build linux

package ptrace

import (
	"errors"
	"log/slog"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// proxySignal passes a signal the embedding process received on to the initial guest process.
func (s *supervisor) proxySignal(received os.Signal) {
	sig, ok := received.(syscall.Signal)
	if !ok || terminalSent(sig, s.initHostPID) {
		return
	}
	// ISOLATION: native kill from the supervisor.
	// Checked against: the isolation invariant -- only supervised processes are signalled.
	// Safe because: the target is the simulation's own initial process, never a guest-supplied ID.
	if err := syscall.Kill(s.initHostPID, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
		slog.Warn("proxy signal to guest", "signal", sig, "err", err)
	}
}

// terminalSent reports whether the controlling terminal will have sent sig to the guest process itself, so that passing on the supervisor's copy would deliver it twice.  The terminal sends its keyboard and window signals to every process in the foreground group.
func terminalSent(sig syscall.Signal, guest int) bool {
	switch sig {
	case syscall.SIGINT, syscall.SIGQUIT, syscall.SIGWINCH:
	default:
		return false
	}
	pgrp := syscall.Getpgrp()
	if g, err := syscall.Getpgid(guest); err != nil || g != pgrp {
		return false
	}
	// ISOLATION: ioctl on the supervisor's own controlling terminal.
	// Checked against: the supervisor file access rule -- the path is a constant, not guest input.
	// Safe because: only the foreground process group is read.
	tty, err := unix.Open("/dev/tty", unix.O_RDONLY|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false // no controlling terminal
	}
	defer unix.Close(tty) //nolint:errcheck
	foreground, err := unix.IoctlGetInt(tty, unix.TIOCGPGRP)
	return err == nil && foreground == pgrp
}
