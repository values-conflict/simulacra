//go:build !linux

package main

import (
	"os"
	"syscall"
)

// forwardable lists the signals passed to the guest; none can be run yet, so this only keeps the common ones from ending simulacra.
func forwardable() []os.Signal { return []os.Signal{os.Interrupt, syscall.SIGTERM} }
