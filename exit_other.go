//go:build !linux

package main

import "syscall"

// dieBySignal is a no-op where no guest can be run yet; callers fall back to an exit code.
func dieBySignal(syscall.Signal) {}
