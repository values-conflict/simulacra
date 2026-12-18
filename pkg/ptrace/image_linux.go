//go:build linux

// Reading a program file as the kernel's binary format handlers do, for what it names to run it with.  Where this reads a file differently from the kernel, the kernel looks that name up on the host; so it follows them, and gives no opinion only on files they refuse or leave to binfmt_misc.

package ptrace

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"syscall"
)

const (
	imageHeaderSize = 256     // BINPRM_BUF_SIZE: all the kernel reads to choose a handler
	maxPhdrBytes    = 1 << 16 // the kernel's cap on a program header table
	phdr64Size      = 56
	phdr32Size      = 32
)

// image is what a program file says about how to run it.
type image struct {
	script bool   // it starts "#!"
	native bool   // it is a 64-bit program of the supervised architecture
	interp string // the script's interpreter, or the program's ELF loader ("" if it has none)
	arg    string // the single argument a script gives its interpreter ("" if none)
}

// parseImage reads the program file r.  A file the kernel would not run through a path of its own choosing yields the zero image; 32-bit programs are ENOEXEC.
func parseImage(r io.ReaderAt) (image, syscall.Errno) {
	head := make([]byte, imageHeaderSize) // zero filled, as the kernel's is
	if _, err := r.ReadAt(head, 0); err != nil && !errors.Is(err, io.EOF) {
		return image{}, syscall.EIO
	}
	switch {
	case bytes.HasPrefix(head, []byte("#!")):
		return parseScript(head)
	case bytes.HasPrefix(head, []byte(elf.ELFMAG)):
		return parseELF(r, head)
	}
	return image{}, 0
}

// parseScript reads the "#!" line in head.
func parseScript(head []byte) (image, syscall.Errno) {
	line, _, ended := bytes.Cut(head[2:], []byte("\n"))
	if !ended {
		line = head[2 : len(head)-1]
		// without the end of the line, the end of the interpreter's name must be in sight
		if !bytes.ContainsAny(bytes.TrimLeft(line, " \t"), " \t\x00") {
			return image{}, syscall.ENOEXEC
		}
	}
	line, _, _ = bytes.Cut(line, []byte{0})
	text := strings.Trim(string(line), " \t")
	if text == "" {
		return image{}, syscall.ENOEXEC
	}
	img := image{script: true, interp: text}
	if i := strings.IndexAny(text, " \t"); i >= 0 {
		img.interp, img.arg = text[:i], strings.TrimLeft(text[i:], " \t")
	}
	return img, 0
}

// parseELF reads the program headers of the ELF file r for its loader.
func parseELF(r io.ReaderAt, head []byte) (image, syscall.Errno) {
	le := binary.LittleEndian
	machine := elf.Machine(le.Uint16(head[18:]))
	// the kernel's native handler goes by the machine and the program header size, not the class byte
	var phdrSize, table int
	var offset int64
	switch {
	case machine == nativeMachine && le.Uint16(head[54:]) == phdr64Size:
		phdrSize, table, offset = phdr64Size, int(le.Uint16(head[56:])), int64(le.Uint64(head[32:]))
	case isNarrowMachine(machine) && le.Uint16(head[42:]) == phdr32Size:
		phdrSize, table, offset = phdr32Size, int(le.Uint16(head[44:])), int64(le.Uint32(head[28:]))
	case isRefusedNarrowMachine(machine) && le.Uint16(head[42:]) == phdr32Size,
		isRefusedWideMachine(machine) && le.Uint16(head[54:]) == phdr64Size:
		return image{}, syscall.ENOEXEC // an ABI with no table, or one that this build cannot trace: its syscalls would all be refused, or none seen
	default:
		return image{}, 0
	}
	table *= phdrSize
	if table == 0 || table > maxPhdrBytes {
		return image{}, 0
	}
	phdrs := make([]byte, table)
	if _, err := r.ReadAt(phdrs, offset); err != nil {
		return image{}, 0
	}
	img := image{native: true}
	for p := phdrs; len(p) >= phdrSize; p = p[phdrSize:] {
		if elf.ProgType(le.Uint32(p)) != elf.PT_INTERP {
			continue
		}
		var offset, size uint64
		if phdrSize == phdr32Size {
			offset, size = uint64(le.Uint32(p[4:])), uint64(le.Uint32(p[16:]))
		} else {
			offset, size = le.Uint64(p[8:]), le.Uint64(p[32:])
		}
		if size < 2 || size > pathMax {
			return image{}, syscall.ENOEXEC
		}
		name := make([]byte, size)
		if _, err := r.ReadAt(name, int64(offset)); err != nil || name[size-1] != 0 {
			return image{}, syscall.ENOEXEC
		}
		name, _, _ = bytes.Cut(name, []byte{0})
		img.interp = string(name)
		break // the kernel uses the first
	}
	return img, 0
}
