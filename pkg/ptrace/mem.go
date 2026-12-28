//go:build linux

package ptrace

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/values-conflict/simulacra/internal/fault"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// crossMemAttachProbe caches, process-wide, whether process_vm_readv/writev
// actually work on this host.  Some hardened/minimal kernel builds omit
// CONFIG_CROSS_MEMORY_ATTACH even on Linux >= 4.8, which returns ENOSYS
// despite the syscalls being unconditionally seccomp-allowed by Moby's
// default profile (seccomp policy and kernel implementation are different
// questions -- see DESIGN.md's Constraints section).  Probed lazily once,
// not eagerly at Bootstrap, since it is purely an implementation detail of
// readMem/writeMem.
var (
	crossMemAttachOnce      sync.Once
	crossMemAttachAvailable atomic.Bool
)

// probeCrossMemAttach reports whether process_vm_readv works on this host,
// via a harmless self-directed read.  Any error (not just ENOSYS) is
// treated as unavailable -- the goal is robustness, not precise diagnosis.
func probeCrossMemAttach() bool {
	crossMemAttachOnce.Do(func() {
		crossMemAttachAvailable.Store(crossMemAttachWorks(os.Getpid()))
	})
	return crossMemAttachAvailable.Load()
}

// crossMemAttachWorks reports whether process_vm_readv can read a byte of this process's own memory through the process pid (the probe's pid is this process's), and says in the log that the fallback is in use if it cannot.
func crossMemAttachWorks(pid int) bool {
	buf := make([]byte, 1)
	local := []unix.Iovec{{Base: &buf[0]}}
	local[0].SetLen(1)
	remote := []unix.RemoteIovec{{Base: uintptr(unsafe.Pointer(&buf[0])), Len: 1}}
	_, err := unix.ProcessVMReadv(pid, local, remote, 0)
	if err != nil {
		slog.Info("process_vm_readv/writev unavailable; falling back to /proc/PID/mem for guest memory access", "err", err)
	}
	return err == nil
}

// readMem reads len(buf) bytes from pid's memory at addr, using
// process_vm_readv or /proc/PID/mem per sim.MemAccessBackend.
func (s *supervisor) readMem(pid int, addr uintptr, buf []byte) error {
	if err := fault.At(fault.ReadMem, pid, 0); err != nil {
		return err
	}
	switch s.sim.MemAccessBackend {
	case simulation.MemAccessProcfs:
		return readMemProcfs(pid, addr, buf)
	case simulation.MemAccessProcessVM:
		return readMemProcessVM(pid, addr, buf)
	default: // simulation.MemAccessAuto
		if probeCrossMemAttach() {
			return readMemProcessVM(pid, addr, buf)
		}
		return readMemProcfs(pid, addr, buf)
	}
}

// writeMem writes buf to pid's memory at addr, using process_vm_writev or
// /proc/PID/mem per sim.MemAccessBackend.
func (s *supervisor) writeMem(pid int, addr uintptr, buf []byte) error {
	if err := fault.At(fault.WriteMem, pid, 0); err != nil {
		return err
	}
	switch s.sim.MemAccessBackend {
	case simulation.MemAccessProcfs:
		return writeMemProcfs(pid, addr, buf)
	case simulation.MemAccessProcessVM:
		return writeMemProcessVM(pid, addr, buf)
	default: // simulation.MemAccessAuto
		if probeCrossMemAttach() {
			return writeMemProcessVM(pid, addr, buf)
		}
		return writeMemProcfs(pid, addr, buf)
	}
}

// readMemProcessVM / writeMemProcessVM use process_vm_readv/writev -- one
// syscall, no /proc overhead.  The fast path on any host that has it.
func readMemProcessVM(pid int, addr uintptr, buf []byte) error {
	if len(buf) == 0 {
		return nil
	}
	local := []unix.Iovec{{Base: &buf[0]}}
	local[0].SetLen(len(buf))
	remote := []unix.RemoteIovec{{Base: addr, Len: len(buf)}}
	n, err := unix.ProcessVMReadv(pid, local, remote, 0)
	if err != nil {
		return err
	}
	if n != len(buf) {
		return syscall.EIO
	}
	return nil
}

func writeMemProcessVM(pid int, addr uintptr, buf []byte) error {
	if len(buf) == 0 {
		return nil
	}
	local := []unix.Iovec{{Base: &buf[0]}}
	local[0].SetLen(len(buf))
	remote := []unix.RemoteIovec{{Base: addr, Len: len(buf)}}
	n, err := unix.ProcessVMWritev(pid, local, remote, 0)
	if err != nil {
		return err
	}
	if n != len(buf) {
		return syscall.EIO
	}
	return nil
}

// readMemProcfs / writeMemProcfs fall back to pread/pwrite on
// /proc/<pid>/mem -- always available on any Linux-compatible platform
// (gated only by ptrace access, which the supervisor already has), unlike
// process_vm_readv/writev which additionally require CONFIG_CROSS_MEMORY_ATTACH.
// Costs one extra open+close per call versus the fast path; acceptable for
// a fallback, not the common case.
func readMemProcfs(pid int, addr uintptr, buf []byte) error {
	if len(buf) == 0 {
		return nil
	}
	f, err := os.OpenFile(fmt.Sprintf("/proc/%d/mem", pid), os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.ReadAt(buf, int64(addr)) // a read that comes up short is an error, as for any io.ReaderAt
	return err
}

func writeMemProcfs(pid int, addr uintptr, buf []byte) error {
	if len(buf) == 0 {
		return nil
	}
	f, err := os.OpenFile(fmt.Sprintf("/proc/%d/mem", pid), os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteAt(buf, int64(addr)) // a write that comes up short is an error, as for any io.WriterAt
	return err
}

// zeroAuxvSysinfoEhdr walks the stack of a new image to zero AT_SYSINFO_EHDR (33), disabling the vDSO so glibc/musl fall back to the syscall path for clock_gettime -- which the supervisor can then intercept for time virtualization.  The stack is laid out in words of the image's own width: 8 bytes for a 64-bit program, 4 for a 32-bit one.
func (s *supervisor) zeroAuxvSysinfoEhdr(pid int, regs *ptraceRegs) {
	width := uint64(8)
	if regs.imageABI() == abiNarrow {
		width = 4
	}
	word := func(buf []byte) uint64 {
		if width == 4 {
			return uint64(binary.LittleEndian.Uint32(buf))
		}
		return binary.LittleEndian.Uint64(buf)
	}
	sp := regs.sp()

	var argcBuf [8]byte
	if err := s.readMem(pid, uintptr(sp), argcBuf[:width]); err != nil {
		return
	}
	argc := word(argcBuf[:])

	// stack: argc | argv[0..argc-1] | NULL | envp... | NULL | auxv...
	auxvAddr := sp + width + (argc+1)*width

	// scan past envp NULLs to reach auxv
	for {
		var buf [8]byte
		if err := s.readMem(pid, uintptr(auxvAddr), buf[:width]); err != nil {
			return
		}
		auxvAddr += width
		if word(buf[:]) == 0 {
			break
		}
	}

	const atSysinfoEhdr = 33
	for {
		var entry [16]byte
		if err := s.readMem(pid, uintptr(auxvAddr), entry[:2*width]); err != nil {
			return
		}
		typ := word(entry[:width])
		if typ == 0 {
			return
		}
		if typ == atSysinfoEhdr {
			zero := [8]byte{}
			s.writeMem(pid, uintptr(auxvAddr+width), zero[:width]) //nolint:errcheck
			return
		}
		auxvAddr += 2 * width
	}
}
