//go:build linux && amd64

package ptrace

import (
	"os"
	"testing"
	"unsafe"
)

// The walk of a new image's stack zeroes the address of the vDSO where the entry is there, and ends at the end of the vector where it is not, as it is for an image that has none (a 32-bit ARM task has no vDSO to disable) and must leave every entry as it was.
func TestZeroAuxvSysinfoEhdr(t *testing.T) {
	const atNull, atPagesz, atSysinfoEhdr = 0, 6, 33
	sim, _ := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	for name, tt := range map[string]struct {
		stack []uint64 // argc (none), the end of argv, the end of envp, and the vector
		want  []uint64
	}{
		"no vDSO":   {[]uint64{0, 0, 0, atPagesz, 4096, atNull, 0}, []uint64{0, 0, 0, atPagesz, 4096, atNull, 0}},
		"with vDSO": {[]uint64{0, 0, 0, atPagesz, 4096, atSysinfoEhdr, 0x7fff0000, atNull, 0}, []uint64{0, 0, 0, atPagesz, 4096, atSysinfoEhdr, 0, atNull, 0}},
	} {
		regs := &ptraceRegs{}
		regs.u.Rsp = uint64(uintptr(unsafe.Pointer(&tt.stack[0])))
		s.zeroAuxvSysinfoEhdr(os.Getpid(), regs)
		for i := range tt.want {
			if tt.stack[i] != tt.want[i] {
				t.Errorf("%s: word %d = %#x, want %#x", name, i, tt.stack[i], tt.want[i])
			}
		}
	}
}
