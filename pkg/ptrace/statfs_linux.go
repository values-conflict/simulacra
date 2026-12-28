//go:build linux

// statfs(2) and fstatfs(2) of what an in-memory tree owns: what a tmpfs says of itself, in the structure of the guest's ABI.  What the host's own files say stays the kernel's to answer, with the host path put in place of the guest's; for a file of the tree there is no host path, and what the kernel would say of the supervisor's anonymous file or of the host's root is the host's own, and none of the guest's to see.

package ptrace

import (
	"encoding/binary"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

const (
	tmpfsPage    = 4096 // the unit of a tmpfs's blocks, the page of the machines it is served on
	tmpfsNameMax = 255

	// the flags a statfs reports (ST_RDONLY and its relatives of the C library)
	stRdonly   = 0x1
	stNosuid   = 0x2
	stNodev    = 0x4
	stNoexec   = 0x8
	stValid    = 0x20   // which the kernel always sets
	stRelatime = 0x1000 // which a tmpfs has unless its mount says otherwise
)

// kstatfs is what a filesystem says of itself, as the kernel holds it before it is put in the structure of an ABI.
type kstatfs struct {
	typ, bsize, blocks, bfree, bavail, files, ffree, namelen, frsize, flags uint64
}

// ramPages is how many pages of memory the host has, which is what a tmpfs that has no `size=` is half of (and its `nr_inodes=` too, as the kernel's own is).
func ramPages() uint64 {
	var si unix.Sysinfo_t
	if unix.Sysinfo(&si) != nil { // coverage exception: sysinfo(2) fails only for a bad address, which a variable of this function's is not
		return 0
	}
	return uint64(si.Totalram) * uint64(si.Unit) / tmpfsPage
}

// tmpfsStatfs is what the tree says of itself, as a tmpfs does: its size and what is left of it in pages, the files it may have and how many it has left, and the flags of the mount (m, the layer's mount, and the layer in it; nil when the mount is not known, which a file that outlived its names may be in).  A tmpfs's blocks are counted in pages, so that a file of one byte is a block, and a tree that is `size=100` is one block and full when a file has one.
func tmpfsStatfs(tree *mem.Backend, m *vfs.Mount, layer int) kstatfs {
	used, limit := tree.Usage()
	usedBlocks := uint64(used+tmpfsPage-1) / tmpfsPage
	blocks := ramPages() / 2
	if limit > 0 {
		blocks = uint64(limit+tmpfsPage-1) / tmpfsPage
	}
	files := ramPages() / 2
	if max := tree.MaxInodes(); max > 0 {
		files = uint64(max)
	}
	k := kstatfs{
		typ:     unix.TMPFS_MAGIC,
		bsize:   tmpfsPage,
		blocks:  blocks,
		bfree:   blocks - min(blocks, usedBlocks),
		files:   files,
		ffree:   files - min(files, uint64(tree.Inodes())),
		namelen: tmpfsNameMax,
		frsize:  tmpfsPage,
		flags:   stValid | stRelatime,
	}
	k.bavail = k.bfree
	if m != nil {
		if m.ReadOnly || (layer >= 0 && layer < len(m.Layers) && !m.Layers[layer].Writable) {
			k.flags |= stRdonly
		}
		if m.NoSUID {
			k.flags |= stNosuid
		}
		if m.NoDev {
			k.flags |= stNodev
		}
		if m.NoExec {
			k.flags |= stNoexec
		}
	}
	return k
}

// statfsForm is how a structure of an ABI lays the fields out.
type statfsForm int

const (
	statfsWide     statfsForm = iota // struct statfs of a 64-bit ABI: 15 words of 8 bytes
	statfsNarrow                     // struct statfs of a 32-bit ABI: 16 words of 4 bytes, which cannot hold a count of 32 bits and more
	statfsNarrow64                   // struct statfs64 of a 32-bit ABI: 84 bytes, packed, with the counts of blocks and files in 8
)

// statfs64Size is the size of struct statfs64 of a 32-bit ABI, which the call is given and refuses any other of, with one exception: the ARM EABI aligns 64-bit fields to 8 bytes, so its userland's struct statfs64 has 4 bytes of padding at the end and is 88 (Go's has it, as C's does), and the kernel takes that size for 84, as the kernel's wrappers of the call do.  What is written is the 84 either way.
const statfs64Size = 84

// statfs64SizeOK reports whether sz is a size of struct statfs64 the call accepts.
func statfs64SizeOK(sz uintptr) bool {
	return sz == statfs64Size || narrowPadsWideArgs && sz == statfs64Size+4 // the EABI's padded one
}

// statfsBytes lays k out as a structure of the form, or says it cannot (EOVERFLOW, for a count that the old structure has no room for, as the kernel says; a count of files that is -1 is let through, since that is what a filesystem without a count says).
func statfsBytes(k kstatfs, form statfsForm) ([]byte, syscall.Errno) {
	le := binary.LittleEndian
	switch form {
	case statfsWide:
		b := make([]byte, 15*8)
		for i, v := range []uint64{k.typ, k.bsize, k.blocks, k.bfree, k.bavail, k.files, k.ffree, 0 /* fsid */, k.namelen, k.frsize, k.flags} {
			le.PutUint64(b[i*8:], v)
		}
		return b, 0
	case statfsNarrow:
		const high = 0xffffffff00000000
		if (k.blocks|k.bfree|k.bavail|k.bsize|k.frsize)&high != 0 ||
			(k.files != ^uint64(0) && k.files&high != 0) ||
			(k.ffree != ^uint64(0) && k.ffree&high != 0) {
			return nil, syscall.EOVERFLOW
		}
		b := make([]byte, 16*4)
		for i, v := range []uint64{k.typ, k.bsize, k.blocks, k.bfree, k.bavail, k.files, k.ffree, 0, 0 /* fsid */, k.namelen, k.frsize, k.flags} {
			le.PutUint32(b[i*4:], uint32(v))
		}
		return b, 0
	default:
		b := make([]byte, statfs64Size)
		le.PutUint32(b[0:], uint32(k.typ))
		le.PutUint32(b[4:], uint32(k.bsize))
		for i, v := range []uint64{k.blocks, k.bfree, k.bavail, k.files, k.ffree} {
			le.PutUint64(b[8+i*8:], v)
		}
		// the fsid at 48 is zero
		le.PutUint32(b[56:], uint32(k.namelen))
		le.PutUint32(b[60:], uint32(k.frsize))
		le.PutUint32(b[64:], uint32(k.flags))
		return b, 0
	}
}

// serveTmpfsStatfs answers a statfs or fstatfs of a file of the tree, in the structure of the task's ABI.  A 32-bit task's statfs64 and fstatfs64 have the size of the structure before the buffer.
func (s *supervisor) serveTmpfsStatfs(ctx *simulation.SyscallCtx, regs *ptraceRegs, tree *mem.Backend, m *vfs.Mount, layer int) {
	form, buf := statfsWide, ctx.Args[1]
	switch {
	case narrowIs(regs, "statfs64"), narrowIs(regs, "fstatfs64"):
		if !statfs64SizeOK(ctx.Args[1]) {
			s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
			return
		}
		form, buf = statfsNarrow64, ctx.Args[2]
	case isNarrow(ctx):
		form = statfsNarrow
	}
	data, errno := statfsBytes(tmpfsStatfs(tree, m, layer), form)
	if errno != 0 {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return
	}
	s.serveStat(ctx.Thread, regs, buf, data)
}

// handleStatfs serves statfs(2), and statfs64(2) of a 32-bit task: the answer of the tmpfs for a name the tree owns, and for any other the kernel's, of the host path.
func (s *supervisor) handleStatfs(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	vpath, byFD, ok := s.virtualPath(ctx, regs, atFDCWD, ctx.Args[0], false)
	if !ok || byFD {
		return
	}
	r, ok := s.resolve(ctx, regs, vpath, true)
	if !ok {
		return
	}
	if r.Mem != nil {
		s.serveTmpfsStatfs(ctx, regs, r.Mem, r.Mount, r.Layer)
		return
	}
	s.redirectPath(ctx, regs, 0, r.HostPath)
}

// handleFstatfs serves fstatfs(2), and fstatfs64(2) of a 32-bit task: the answer of the tmpfs for a descriptor of a file of the tree, the guest's own descriptor of the supervisor's anonymous file included, and for any other the kernel's.
func (s *supervisor) handleFstatfs(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	e, ok := ctx.Process.GetFD(simulation.VirtualFD(int32(ctx.Args[0])))
	if !ok {
		return
	}
	if e.Hold != nil { // the file itself, with the mount it was opened in, whatever it is called now
		s.serveTmpfsStatfs(ctx, regs, e.Hold.Tree, e.Hold.Mount, e.Hold.Layer)
		return
	}
	if e.VFSPath == "" {
		return
	}
	// a directory, or some other file of a tree
	if r, err := ctx.Sim.VFS.Resolve(e.VFSPath, resolveOpts(ctx.Process, false)); err == nil && r.Mem != nil {
		s.serveTmpfsStatfs(ctx, regs, r.Mem, r.Mount, r.Layer)
	}
}
