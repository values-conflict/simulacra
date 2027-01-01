//go:build linux && (arm64 || arm)

package ptrace

import (
	"testing"

	"golang.org/x/sys/unix"
)

// The four calls that only the arm32 ABI has, and that stand for no native call, pass through to the kernel, and a call that is a native one does not.
func TestArm32CallsThatPassThrough(t *testing.T) {
	for name, call := range map[string]uintptr{"cacheflush": callCacheflush, "set_tls": callSetTLS, "send": callSend, "recv": callRecv} {
		if !archNarrowPassthrough(call) {
			t.Errorf("%s does not pass through", name)
		}
	}
	if archNarrowPassthrough(unix.SYS_READ) {
		t.Error("read passes through by the list of arm32's own calls")
	}
}
