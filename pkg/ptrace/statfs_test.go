//go:build linux

package ptrace

import (
	"encoding/binary"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// a statfs of a tmpfs, in each of the three structures, has each field where the kernel's own puts it: the offsets here are those of the structures of the 64-bit ABIs, of the 32-bit ABIs' statfs, and of their packed statfs64, which differ by what holds a count
func TestStatfsLayouts(t *testing.T) {
	k := kstatfs{typ: unix.TMPFS_MAGIC, bsize: 4096, blocks: 1000, bfree: 900, bavail: 800, files: 700, ffree: 600, namelen: 255, frsize: 4096, flags: stValid | stNosuid}
	le := binary.LittleEndian

	b, errno := statfsBytes(k, statfsWide)
	if errno != 0 || len(b) != 120 {
		t.Fatalf("wide: %d bytes, %v, want 120", len(b), errno)
	}
	for off, want := range map[int]uint64{0: unix.TMPFS_MAGIC, 8: 4096, 16: 1000, 24: 900, 32: 800, 40: 700, 48: 600, 56: 0, 64: 255, 72: 4096, 80: stValid | stNosuid, 88: 0} {
		if got := le.Uint64(b[off:]); got != want {
			t.Errorf("wide: field at %d = %d, want %d", off, got, want)
		}
	}

	b, errno = statfsBytes(k, statfsNarrow)
	if errno != 0 || len(b) != 64 {
		t.Fatalf("narrow: %d bytes, %v, want 64", len(b), errno)
	}
	for off, want := range map[int]uint32{0: unix.TMPFS_MAGIC, 4: 4096, 8: 1000, 12: 900, 16: 800, 20: 700, 24: 600, 28: 0, 32: 0, 36: 255, 40: 4096, 44: stValid | stNosuid, 48: 0} {
		if got := le.Uint32(b[off:]); got != want {
			t.Errorf("narrow: field at %d = %d, want %d", off, got, want)
		}
	}

	b, errno = statfsBytes(k, statfsNarrow64)
	if errno != 0 || len(b) != statfs64Size {
		t.Fatalf("narrow64: %d bytes, %v, want %d", len(b), errno, statfs64Size)
	}
	for off, want := range map[int]uint32{0: unix.TMPFS_MAGIC, 4: 4096, 48: 0, 52: 0, 56: 255, 60: 4096, 64: stValid | stNosuid, 68: 0, 80: 0} {
		if got := le.Uint32(b[off:]); got != want {
			t.Errorf("narrow64: field at %d = %d, want %d", off, got, want)
		}
	}
	for off, want := range map[int]uint64{8: 1000, 16: 900, 24: 800, 32: 700, 40: 600} {
		if got := le.Uint64(b[off:]); got != want {
			t.Errorf("narrow64: count at %d = %d, want %d", off, got, want)
		}
	}
}

// the old 32-bit statfs has no room for a count of 32 bits and more, and says so as the kernel does; the new one has, and a count of files of -1 is passed on
func TestStatfsOverflow(t *testing.T) {
	big := kstatfs{typ: unix.TMPFS_MAGIC, bsize: 4096, blocks: 1 << 32, bfree: 1, bavail: 1, files: 1, ffree: 1, namelen: 255, frsize: 4096}
	if _, errno := statfsBytes(big, statfsNarrow); errno != syscall.EOVERFLOW {
		t.Errorf("a count of 1<<32 blocks in the old structure: %v, want EOVERFLOW", errno)
	}
	if _, errno := statfsBytes(big, statfsNarrow64); errno != 0 {
		t.Errorf("a count of 1<<32 blocks in statfs64: %v, want none", errno)
	}
	if _, errno := statfsBytes(big, statfsWide); errno != 0 {
		t.Errorf("a count of 1<<32 blocks in a 64-bit ABI's: %v, want none", errno)
	}
	files := kstatfs{blocks: 1, files: 1 << 33, ffree: 1}
	if _, errno := statfsBytes(files, statfsNarrow); errno != syscall.EOVERFLOW {
		t.Errorf("1<<33 files in the old structure: %v, want EOVERFLOW", errno)
	}
	files.files, files.ffree = ^uint64(0), ^uint64(0)
	if _, errno := statfsBytes(files, statfsNarrow); errno != 0 {
		t.Errorf("-1 files in the old structure: %v, want none", errno)
	}
}

// what a tree says of itself: pages for a size, the half of the memory for no size, and a file taking the pages it has bytes for
func TestTmpfsStatfs(t *testing.T) {
	_, tree := tmpfsVFS(t, false)
	k := tmpfsStatfs(tree, nil, -1)
	if k.typ != unix.TMPFS_MAGIC || k.bsize != 4096 || k.frsize != 4096 || k.namelen != 255 {
		t.Errorf("tmpfsStatfs = %+v", k)
	}
	if k.blocks == 0 || k.blocks != k.bfree || k.bavail != k.bfree || k.files != k.blocks || k.ffree != k.files-1 {
		t.Errorf("a tree with no limit and nothing in it: %+v, want all of the memory's half free, and the root a file", k)
	}
	if k.flags != stValid|stRelatime {
		t.Errorf("flags %#x for no known mount, want ST_VALID and ST_RELATIME", k.flags)
	}
}

// a 32-bit task passes the size of its struct statfs64: 84, and where the ABI pads it (the ARM EABI), 88, and no other
func TestStatfs64SizeOK(t *testing.T) {
	for sz, want := range map[uintptr]bool{84: true, 88: narrowPadsWideArgs, 0: false, 64: false, 120: false, 85: false} {
		if got := statfs64SizeOK(sz); got != want {
			t.Errorf("statfs64SizeOK(%d) = %t, want %t", sz, got, want)
		}
	}
}
