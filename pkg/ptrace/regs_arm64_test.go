//go:build linux && arm64

package ptrace

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// an AArch32 task's register set is 72 bytes at the start of the buffer, and is widened into the fields a 64-bit task's fill: r0 to r5 are its arguments, as x0 to x5 are, and it is narrowed again to be written
func TestCompatRegisters(t *testing.T) {
	r := new(ptraceRegs)
	raw := (*[compatRegsSize]byte)(unsafe.Pointer(&r.u))
	for i := range compatRegs {
		binary.LittleEndian.PutUint32(raw[4*i:], uint32(0x1000_0000+i))
	}
	r.read.Len = compatRegsSize
	r.finishRead()

	if !r.compat || r.abi != abiNarrow || r.imageABI() != abiNarrow {
		t.Fatalf("a 72-byte set is an AArch32 task's: compat %v, ABI %v", r.compat, r.abi)
	}
	for i := range 6 {
		if got := *r.arg(i); got != uint64(0x1000_0000+i) {
			t.Errorf("argument %d = %#x, want r%d", i, got, i)
		}
	}
	if r.sp() != 0x1000_000d || r.pc() != 0x1000_000f {
		t.Errorf("sp %#x, pc %#x, want r13 and r15", r.sp(), r.pc())
	}

	*r.arg(1) = 0xdead_beef
	r.setPC(0x2000)
	iov := r.regsToWrite()
	if iov.Len != compatRegsSize {
		t.Fatalf("an AArch32 task's registers are written as %d bytes, want %d", iov.Len, compatRegsSize)
	}
	if got := binary.LittleEndian.Uint32(r.out[4:]); got != 0xdead_beef {
		t.Errorf("r1 written as %#x", got)
	}
	if got := binary.LittleEndian.Uint32(r.out[4*regPC:]); got != 0x2000 {
		t.Errorf("r15 written as %#x", got)
	}
	if got := binary.LittleEndian.Uint32(r.out[4*(regPC-1):]); got != 0x1000_000e {
		t.Errorf("r14 written as %#x, want it as it was read", got)
	}

	n := new(ptraceRegs)
	n.read.Len = uint64(unsafe.Sizeof(n.u))
	n.finishRead()
	if n.compat || n.abi != abiNative || n.imageABI() != abiNative {
		t.Errorf("a full-size set is a 64-bit task's: compat %v, ABI %v", n.compat, n.abi)
	}
	n.u.Pc, n.u.Sp = 7, 9
	if n.pc() != 7 || n.sp() != 9 {
		t.Error("a 64-bit task's pc and sp are its own fields")
	}
	if got := n.regsToWrite().Len; got != uint64(unsafe.Sizeof(n.u)) {
		t.Errorf("a 64-bit task's registers are written as %d bytes", got)
	}
}

// the instruction that enters the kernel is 4 bytes, but the Thumb one is 2
func TestSyscallLen(t *testing.T) {
	n := ptraceRegs{}
	arm := ptraceRegs{compat: true}
	thumb := ptraceRegs{compat: true}
	thumb.u.Regs[regCPSR] = psrThumb
	if n.syscallLen() != 4 || arm.syscallLen() != 4 || thumb.syscallLen() != 2 {
		t.Errorf("syscall instruction lengths %d (arm64), %d (ARM), %d (Thumb), want 4, 4, 2", n.syscallLen(), arm.syscallLen(), thumb.syscallLen())
	}
}

// a call run by rewinding the task takes its number from the register the instruction reads, which is r7 for an AArch32 task and x8 for a 64-bit one; a redirected call leaves it alone
func TestInjectedNumberRegister(t *testing.T) {
	c := ptraceRegs{abi: abiNarrow, compat: true}
	c.u.Regs[7], c.u.Regs[8] = 0x77, 0x88
	c.setInjected(unix.SYS_GETPID)
	if c.u.Regs[7] != 20 || c.u.Regs[8] != 0x88 || c.nr() != 20 {
		t.Errorf("AArch32: r7 %d, x8 %#x, number %d, want 20, untouched, 20", c.u.Regs[7], c.u.Regs[8], c.nr())
	}
	n := ptraceRegs{}
	n.u.Regs[7], n.u.Regs[8] = 0x77, 0x88
	n.setInjected(unix.SYS_GETPID)
	if n.u.Regs[8] != unix.SYS_GETPID || n.u.Regs[7] != 0x77 {
		t.Errorf("arm64: x8 %d, x7 %#x", n.u.Regs[8], n.u.Regs[7])
	}

	r := ptraceRegs{abi: abiNarrow, compat: true}
	r.u.Regs[7] = 0x77
	r.setSyscall(unix.SYS_GETPID)
	if r.u.Regs[7] != 0x77 || r.nr() != 20 {
		t.Errorf("a redirected call: r7 %#x, number %d, want the guest's own r7 and 20", r.u.Regs[7], r.nr())
	}
}

func TestCompatResultRegister(t *testing.T) {
	r := ptraceRegs{abi: abiNarrow}
	r.u.Regs[0] = 0xdead_0000_fffffffe
	if got := int64(r.result()); got != -2 {
		t.Errorf("AArch32 result = %d, want -2", got)
	}
	n := ptraceRegs{}
	n.u.Regs[0] = 0xfffffffe
	if got := int64(n.result()); got != 0xfffffffe {
		t.Errorf("a 64-bit task's result of 0xfffffffe = %d, want it untouched", got)
	}
}

// The number of the call is in x8 for a 64-bit task and in r7 for an AArch32 one.
func TestNumberRegister(t *testing.T) {
	if got := numberRegister(false); got != 8 {
		t.Errorf("numberRegister(false) = %d, want 8", got)
	}
	if got := numberRegister(true); got != regSyscall {
		t.Errorf("numberRegister(true) = %d, want %d", got, regSyscall)
	}
}
