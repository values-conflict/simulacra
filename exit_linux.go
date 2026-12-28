package main

import (
	"log/slog"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// dieBySignal ends this process with sig, so that its parent sees what became of the guest (or of simulacra).  It returns only if the signal turns out not to be fatal.
func dieBySignal(sig syscall.Signal) {
	// no core dump of the supervisor on the guest's behalf
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil { // coverage exception: PR_SET_DUMPABLE is refused only for a value other than 0 or 1, and it is given 0
		slog.Debug("PR_SET_DUMPABLE", "err", err)
	}
	// the Go runtime handles many signals itself and os/signal cannot undo that: install SIG_DFL directly.  A zeroed buffer is a zeroed struct sigaction, and 8 is the kernel's sigset size.  Fails harmlessly for SIGKILL.
	var action [152]byte
	unix.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(sig), uintptr(unsafe.Pointer(&action[0])), 0, 8, 0, 0)
	if err := syscall.Kill(os.Getpid(), sig); err != nil {
		slog.Debug("re-raise", "signal", sig, "err", err)
		return
	}
	time.Sleep(100 * time.Millisecond) // delivery may be to another thread
}
