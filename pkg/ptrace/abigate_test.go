//go:build linux

package ptrace

import (
	"os"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// A handler that serves the native ABI only is the default of a new one, and is refused to a 32-bit program, which would have its structures read at the wrong offsets, until it is reviewed for them; and one that has been serves every ABI.
func TestNativeOnlyHandlerIsRefusedTo32BitPrograms(t *testing.T) {
	for _, tt := range []struct {
		abis   serves
		native bool
		narrow bool
	}{
		{nativeOnly, true, false},
		{allABIs, true, true},
	} {
		h := handler{abis: tt.abis}
		if h.serves(false) != tt.native || h.serves(true) != tt.narrow {
			t.Errorf("a handler of %v serves native %t, 32-bit %t; want %t, %t", tt.abis, h.serves(false), h.serves(true), tt.native, tt.narrow)
		}
	}

	// what the refusal is: ENOSYS, in place of the call, which is made harmless
	s := &supervisor{}
	ctx := &simulation.SyscallCtx{Nr: unix.SYS_GETDENTS64, Thread: &simulation.TracedThread{}, HostPID: os.Getpid()}
	regs := &ptraceRegs{}
	s.refuseNarrow(ctx, regs)
	if !ctx.Thread.HasPendingRaxRewrite || ctx.Thread.PendingRax != negErrno(syscall.ENOSYS) {
		t.Errorf("refused: pending rewrite %t of %#x, want ENOSYS (%#x)", ctx.Thread.HasPendingRaxRewrite, ctx.Thread.PendingRax, negErrno(syscall.ENOSYS))
	}
}

// The old getdents is served to 32-bit programs: its entries hold the C library's long, which the handler writes at the ABI's width.
func TestOldGetdentsIsServedTo32BitPrograms(t *testing.T) {
	if h, ok := handlers[sysGetdents]; !ok || !h.serves(true) {
		t.Error("the old getdents is not served to 32-bit programs")
	}
}
