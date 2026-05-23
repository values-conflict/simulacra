//go:build !linux

// Package trap dispatches syscall interception events on non-Linux platforms,
// routing trap exceptions from the ELF loader frontend to the shared Simulation
// Linux ABI layer via the PtraceEngine interface.
package trap
