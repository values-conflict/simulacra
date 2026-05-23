//go:build !linux

// Package loader implements the ELF binary loader for the non-Linux trap
// frontend: maps the Linux ELF into memory, rewrites syscall instructions
// to ud2/int3 trap instructions, and forks an isolated child process.
package loader
