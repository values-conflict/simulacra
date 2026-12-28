//go:build linux

package ptrace

import (
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// A call has one handler: registering a second for a call that has one is a mistake of the program, which is a panic at start and not a handler that the other quietly replaces.
func TestCoreTwoHandlersForACallPanic(t *testing.T) {
	defer func() {
		r := recover()
		if msg, _ := r.(string); !strings.Contains(msg, "two handlers for call") {
			t.Errorf("recovered %v, want the panic for two handlers", r)
		}
	}()
	serve(allABIs, func(*supervisor, *simulation.SyscallCtx, *ptraceRegs) {}, unix.SYS_GETPID)
	t.Error("a second handler for getpid was registered")
}

// A handler that has not been made to read the guest through the ABI is the default of a new one (nativeOnly), and a 32-bit program's call that reaches it is refused, where the dispatcher would otherwise have it read its structures at the wrong offsets.
func TestCoreDispatchRefusesANativeOnlyHandlerToA32BitProgram(t *testing.T) {
	const call = unix.SYS_GETPID + 1<<20 // a number that no call has
	var served int
	serve(nativeOnly, func(*supervisor, *simulation.SyscallCtx, *ptraceRegs) { served++ }, call)
	t.Cleanup(func() { delete(handlers, call) })

	for _, tt := range []struct {
		name   string
		abi    abi
		served int
		errno  syscall.Errno
	}{
		{"native", abiNative, 1, 0},
		{"32-bit", abiNarrow, 0, syscall.ENOSYS},
	} {
		t.Run(tt.name, func(t *testing.T) {
			served = 0
			s := &supervisor{}
			ctx := &simulation.SyscallCtx{Nr: call, Thread: &simulation.TracedThread{}, HostPID: os.Getpid()}
			s.dispatchSyscall(ctx, &ptraceRegs{abi: tt.abi})
			if served != tt.served {
				t.Errorf("the handler ran %d times, want %d", served, tt.served)
			}
			if tt.errno != 0 && (!ctx.Thread.HasPendingRaxRewrite || ctx.Thread.PendingRax != negErrno(tt.errno)) {
				t.Errorf("refused: pending rewrite %t of %#x, want %v (%#x)", ctx.Thread.HasPendingRaxRewrite, ctx.Thread.PendingRax, tt.errno, negErrno(tt.errno))
			}
		})
	}
}
