//go:build linux

// The size limit of an in-memory tree (`size=`).  The guest holds a descriptor of the file and writes through it, so what the file grows to is not seen by the tree until it asks.  It is asked when the call that wrote is done, and before one that could grow a file past the limit the supervisor looks at the room that is left: a write that does not fit in it is made a short one, and one that has no room is ENOSPC, as a full tmpfs's is.  Where the supervisor cannot tell how much a call will write (a vector's total is not read, and the offset of a 32-bit call's pwrite is two registers), it is let run if there is any room at all, and the size it grew to is taken after, so that the next one is judged by it: the limit can be passed by the one call that crosses it, and not by more.  A file written through a mapping is not counted, since no syscall says so.

package ptrace

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// handleMemWrite is what a write by descriptor to a file of an in-memory tree that has a size limit comes to.  For any other descriptor it does nothing.
func (s *supervisor) handleMemWrite(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	fd := int32(ctx.Args[0])
	e, ok := ctx.Process.GetFD(simulation.VirtualFD(fd))
	if !ok || e.Hold == nil || !e.Hold.Tree.Limited() {
		return
	}
	info, err := e.Hold.Handle().Info() // which brings the tree up to date with the file
	if err != nil {
		return
	}
	size := info.Size
	ctx.Thread.MemSyncHold = e.Hold // asked again when the call is done
	room := e.Hold.Tree.Headroom()

	if ctx.Nr == unix.SYS_FALLOCATE {
		// mode 0 makes the file at least offset+length long
		if ctx.Args[1]&^unix.FALLOC_FL_KEEP_SIZE == 0 && ctx.Args[1]&unix.FALLOC_FL_KEEP_SIZE == 0 {
			length := 3 // the argument the length is, which a 32-bit ABI splits in two after the offset's two
			if isNarrow(ctx) {
				length = 4
			}
			if end := wideArg(ctx, 2) + wideArg(ctx, length); end-size > room {
				s.intercept(ctx.Thread, regs, negErrno(syscall.ENOSPC))
			}
		}
		return
	}

	// where the write is made, if it can be told
	var pos int64
	known := false
	switch ctx.Nr {
	case unix.SYS_WRITE, unix.SYS_WRITEV:
		pos, known = guestOffset(ctx.Process.HostTGID(), fd, size)
	case unix.SYS_PWRITE64:
		// a 32-bit ABI passes the offset in two registers, which the EABI starts at an even one
		first := 3
		if isNarrow(ctx) && narrowPadsWideArgs {
			first = 4
		}
		pos, known = wideArg(ctx, first), true
	case unix.SYS_PWRITEV, unix.SYS_PWRITEV2:
		pos, known = wideArg(ctx, 3), true // two longs, which no ABI pads
	}
	switch ctx.Nr {
	case unix.SYS_WRITE, unix.SYS_PWRITE64:
		if !known {
			if room <= 0 {
				s.intercept(ctx.Thread, regs, negErrno(syscall.ENOSPC))
			}
			return
		}
		count := int64(ctx.Args[2])
		if fit := size + room - pos; pos+count > size && fit < count {
			if fit <= 0 {
				s.intercept(ctx.Thread, regs, negErrno(syscall.ENOSPC))
				return
			}
			setArg(ctx.Thread, regs, 2, uint64(fit)) // a short write
		}
	default:
		// a vector: the room is checked for what could be written before it, and what it grew the file to is taken after
		if room <= 0 && (!known || pos >= size) {
			s.intercept(ctx.Thread, regs, negErrno(syscall.ENOSPC))
		}
	}
}

// wideArg is the 64-bit argument that starts at argument i of the call: that one, or for a 32-bit ABI the pair of registers from i, low half first.
func wideArg(ctx *simulation.SyscallCtx, i int) int64 {
	if !isNarrow(ctx) {
		return int64(ctx.Args[i])
	}
	return int64(uint64(uint32(ctx.Args[i+1]))<<32 | uint64(uint32(ctx.Args[i])))
}

// guestOffset is the offset of the file open as fd in the process tgid, where its next write goes: the end for a file open for appending.
func guestOffset(tgid int, fd int32, size int64) (int64, bool) {
	// ISOLATION: read of the host's /proc for one descriptor of one supervised process.
	// Checked against: the supervisor file access rule -- the path is built from the ID of a supervised process and one of its descriptors.
	// Safe because: nothing is modified, and what is read, an offset and the open flags, decides only how much of a write the size limit lets through.
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/fdinfo/%d", tgid, fd))
	if err != nil {
		return 0, false
	}
	pos, havePos := int64(0), false
	for line := range strings.Lines(string(data)) {
		key, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		switch key {
		case "pos":
			if n, err := strconv.ParseInt(value, 10, 64); err == nil {
				pos, havePos = n, true
			}
		case "flags":
			if n, err := strconv.ParseUint(value, 8, 32); err == nil && n&unix.O_APPEND != 0 {
				return size, true
			}
		}
	}
	return pos, havePos
}

// limitTruncate fails ftruncate with ENOSPC where it would make a file of a tree that has a size limit longer than the limit has room for, and reports whether it did.  Otherwise the kernel truncates the guest's descriptor, and the size it was made is taken when the call is done.
func (s *supervisor) limitTruncate(ctx *simulation.SyscallCtx, regs *ptraceRegs, hold *simulation.MemHold) bool {
	if hold == nil || !hold.Tree.Limited() || narrowIs(regs, "ftruncate64") { // a 64-bit length in two registers is not read
		return false
	}
	info, err := hold.Handle().Info()
	if err != nil {
		return false
	}
	size, tree := info.Size, hold.Tree
	ctx.Thread.MemSyncHold = hold
	length := int64(ctx.Args[1])
	if isNarrow(ctx) {
		length = int64(int32(ctx.Args[1]))
	}
	if length-size > tree.Headroom() {
		s.intercept(ctx.Thread, regs, negErrno(syscall.ENOSPC))
		return true
	}
	return false
}
