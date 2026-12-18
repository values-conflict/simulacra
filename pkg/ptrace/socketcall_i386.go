//go:build linux && (amd64 || 386)

// socketcall(2), the one call i386 has long used for the whole of the socket API: its first argument names the call, and its second is the address of the arguments, as an array of 32-bit words in the guest's memory.  Every handler reads a socket call's arguments from registers, so the supervisor unpacks the call into the one it carries, and has the kernel run that instead: the direct calls exist on every kernel the supervisor supports (4.3 and later), and the arguments the guest left in its registers are put back at the exit stop, as for any call whose arguments the supervisor rewrites.

package ptrace

import (
	"encoding/binary"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

func init() {
	serve(allABIs, (*supervisor).handleSocketcall, callSocketcall)
}

// socketCall is one of what socketcall(2) carries: the call it stands for, and how many 32-bit arguments the guest wrote for it.  A call with an argument fewer than the one that stands for it has the rest zero: send is a sendto with no address, recv a recvfrom with none, and accept an accept4 with no flags.
type socketCall struct {
	call uintptr
	args int
}

var socketCalls = [...]socketCall{
	1:  {unix.SYS_SOCKET, 3},
	2:  {unix.SYS_BIND, 3},
	3:  {unix.SYS_CONNECT, 3},
	4:  {unix.SYS_LISTEN, 2},
	5:  {unix.SYS_ACCEPT4, 3}, // accept
	6:  {unix.SYS_GETSOCKNAME, 3},
	7:  {unix.SYS_GETPEERNAME, 3},
	8:  {unix.SYS_SOCKETPAIR, 4},
	9:  {unix.SYS_SENDTO, 4},   // send
	10: {unix.SYS_RECVFROM, 4}, // recv
	11: {unix.SYS_SENDTO, 6},
	12: {unix.SYS_RECVFROM, 6},
	13: {unix.SYS_SHUTDOWN, 2},
	14: {unix.SYS_SETSOCKOPT, 5},
	15: {unix.SYS_GETSOCKOPT, 5},
	16: {unix.SYS_SENDMSG, 3},
	17: {unix.SYS_RECVMSG, 3},
	18: {unix.SYS_ACCEPT4, 4},
	19: {unix.SYS_RECVMMSG, 5},
	20: {unix.SYS_SENDMMSG, 4},
}

// handleSocketcall unpacks the call and its arguments, and serves what it carries.
func (s *supervisor) handleSocketcall(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	n := int(int32(ctx.Args[0]))
	if n < 1 || n >= len(socketCalls) {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
		return
	}
	carried := socketCalls[n]
	var packed [6 * 4]byte
	if carried.args > 0 && ctx.ReadMem(ctx.Args[1], packed[:4*carried.args]) != nil {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EFAULT))
		return
	}
	var args [6]uintptr
	for i := range carried.args {
		args[i] = uintptr(binary.LittleEndian.Uint32(packed[4*i:]))
	}
	// the call runs as the one it carries, with its arguments in the registers; the guest's own are put back at the exit stop
	setNumber(ctx.Thread, regs, uint64(carried.call))
	for i, v := range args {
		setArg(ctx.Thread, regs, i, uint64(v))
	}
	ctx.Nr, ctx.Args = carried.call, args
	s.dispatchSyscall(ctx, regs)
}
