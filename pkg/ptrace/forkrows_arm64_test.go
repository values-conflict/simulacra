//go:build linux && arm64

package ptrace

// arm64 has neither fork nor vfork, only clone.
var forkFamilyRows []cloneRow
