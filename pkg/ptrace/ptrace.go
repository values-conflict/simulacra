//go:build linux

// Package ptrace implements the PTRACE_SYSEMU-based syscall interception
// frontend for Linux. All ptrace calls are routed through a single OS-locked
// goroutine (T_ptrace) to satisfy the Linux ptrace threading constraint.
package ptrace
