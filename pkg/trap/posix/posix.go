//go:build freebsd || solaris || (linux && posix_trap)

// Package posix implements syscall interception via a POSIX SIGILL handler.
// Binary rewriting replaces syscall instructions with ud2 (0x0F 0x0B);
// a SA_SIGINFO sigaction handler reads/writes registers via ucontext_t.
// Used as the Linux posix_trap build-tag frontend and on FreeBSD/Solaris.
package posix
