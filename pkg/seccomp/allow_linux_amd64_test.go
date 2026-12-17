//go:build linux && amd64

package seccomp

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestArchPrctlIsAllowedOnX86(t *testing.T) {
	if !Allowed(unix.SYS_ARCH_PRCTL, [6]uintptr{}) {
		t.Error("arch_prctl is not on the passthrough list")
	}
}
