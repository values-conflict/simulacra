package main

import (
	"os"
	"syscall"
)

// forwardable lists the signals meant for the workload, which simulacra passes to the guest instead of acting on.  The rest it keeps: SIGKILL and SIGSTOP cannot be caught; SIGTSTP, SIGTTIN and SIGTTOU must still stop simulacra for job control; and the others report on simulacra itself (faults, its own children, resource limits and timers, and SIGURG, which the Go runtime uses).
func forwardable() []os.Signal {
	signals := []os.Signal{
		syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2,
		syscall.SIGALRM, syscall.SIGTERM, syscall.SIGCONT, syscall.SIGWINCH, syscall.SIGPWR,
	}
	// the real-time signals programs may use: the C libraries keep those below 35 for themselves
	for sig := syscall.Signal(35); sig <= 64; sig++ {
		signals = append(signals, sig)
	}
	return signals
}
