//go:build linux && (amd64 || 386)

package ptrace

import (
	"encoding/binary"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

func init() {
	serve(allABIs, (*supervisor).handleOldGetrlimit, callOldGetrlimit)
}

// rlimitOldInfinity is what i386's old getrlimit holds for no limit: the largest signed 32-bit value, where ugetrlimit has the largest unsigned one.
const rlimitOldInfinity = 0x7fffffff

// handleOldGetrlimit serves getrlimit(2) as i386 first had it, whose limits are signed 32-bit words that a larger value is clamped to.  C libraries use ugetrlimit or prlimit64 and not this, but a program built against an old one may.
func (s *supervisor) handleOldGetrlimit(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	resource := int(int32(ctx.Args[0]))
	if resource < 0 || resource >= rlimitCount {
		s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
		return
	}
	rl := ctx.Process.GetRlimit(resource)
	clamp := func(v uint64) uint32 { return uint32(min(v, rlimitOldInfinity)) }
	s.intercept(ctx.Thread, regs, 0)
	ctx.Thread.StageWrite(ctx.Args[1], binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(nil, clamp(rl.Cur)), clamp(rl.Max)))
}
