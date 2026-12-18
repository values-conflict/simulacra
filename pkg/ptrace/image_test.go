//go:build linux

package ptrace

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
)

// elfWithLoader is the least of an ELF file naming a loader: a header and one program header.
func elfWithLoader(machine elf.Machine, phentsize int, interp string) []byte {
	b := make([]byte, 128, 128+len(interp))
	copy(b, elf.ELFMAG)
	le := binary.LittleEndian
	le.PutUint16(b[18:], uint16(machine))
	if phentsize == phdr32Size {
		le.PutUint32(b[28:], 64) // e_phoff
		le.PutUint16(b[42:], phdr32Size)
		le.PutUint16(b[44:], 1)
		le.PutUint32(b[64:], uint32(elf.PT_INTERP))
		le.PutUint32(b[64+4:], 128)
		le.PutUint32(b[64+16:], uint32(len(interp)))
		return append(b, interp...)
	}
	le.PutUint64(b[32:], 64) // e_phoff
	le.PutUint16(b[54:], uint16(phentsize))
	le.PutUint16(b[56:], 1)
	le.PutUint32(b[64:], uint32(elf.PT_INTERP))
	le.PutUint64(b[64+8:], 128)
	le.PutUint64(b[64+32:], uint64(len(interp)))
	return append(b, interp...)
}

// imageRow is one program file and what parseImage says of it.
type imageRow struct {
	name  string
	file  []byte
	want  image
	errno syscall.Errno
}

func TestParseImage(t *testing.T) {
	tests := []imageRow{
		{"script", []byte("#!/bin/sh\necho\n"), image{script: true, interp: "/bin/sh"}, 0},
		{"script with one argument, spaces and all", []byte("#! \t/usr/bin/env  -S a b \t\n"), image{script: true, interp: "/usr/bin/env", arg: "-S a b"}, 0},
		{"script without a newline", []byte("#!/bin/sh"), image{script: true, interp: "/bin/sh"}, 0},
		{"long argument is cut off", []byte("#!/bin/sh " + strings.Repeat("a", 300)), image{script: true, interp: "/bin/sh", arg: strings.Repeat("a", 245)}, 0},
		{"interpreter name may be cut off", []byte("#!/" + strings.Repeat("a", 300)), image{}, syscall.ENOEXEC},
		{"no interpreter", []byte("#!  \n/bin/sh\n"), image{}, syscall.ENOEXEC},
		{"loader", elfWithLoader(nativeMachine, phdr64Size, "/lib/ld.so\x00"), image{native: true, interp: "/lib/ld.so"}, 0},
		{"loader name ends at its first NUL", elfWithLoader(nativeMachine, phdr64Size, "/a\x00/b\x00"), image{native: true, interp: "/a"}, 0},
		{"unterminated loader name", elfWithLoader(nativeMachine, phdr64Size, "/lib/ld.so"), image{}, syscall.ENOEXEC},
		{"another architecture is binfmt_misc's", elfWithLoader(foreignMachine, phdr64Size, "/lib/ld.so\x00"), image{}, 0},
		{"neither", []byte("text"), image{}, 0},
		{"empty", nil, image{}, 0},
	}
	tests = append(tests, narrowImageRows...)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, errno := parseImage(bytes.NewReader(tt.file))
			if got != tt.want || errno != tt.errno {
				t.Errorf("parseImage = %+v, %v; want %+v, %v", got, errno, tt.want, tt.errno)
			}
		})
	}
}

func TestReadPointers(t *testing.T) {
	for _, w := range []uintptr{8, 4} {
		t.Run(fmt.Sprintf("%d-byte pointers", w), func(t *testing.T) {
			memory := make([]byte, 2*pageSize) // guest memory is [pageSize, 3*pageSize)
			read := func(addr uintptr, buf []byte) error {
				if addr < pageSize || addr+uintptr(len(buf)) > 3*pageSize {
					return errors.New("unmapped")
				}
				copy(buf, memory[addr-pageSize:])
				return nil
			}
			put := func(addr uintptr, words ...uint64) {
				for i, v := range words {
					copy(memory[addr-pageSize+w*uintptr(i):], appendWord(nil, uintptr(v), w))
				}
			}
			put(3*pageSize-3*w, 1, 2, 0)   // ends at the last mapped byte
			put(2*pageSize-3*w/2, 7, 8, 0) // unaligned, with an entry straddling a page
			put(pageSize+8*w, 1, 2, 3, 0)  // more than the limit below

			tests := []struct {
				name  string
				addr  uintptr
				want  []uintptr
				errno syscall.Errno
			}{
				{"null", 0, nil, 0},
				{"ends at the last mapped byte", 3*pageSize - 3*w, []uintptr{1, 2}, 0},
				{"straddles a page", 2*pageSize - 3*w/2, []uintptr{7, 8}, 0},
				{"unmapped", 3 * pageSize, nil, syscall.EFAULT},
				{"too many", pageSize + 8*w, nil, syscall.E2BIG},
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					got, errno := readPointers(read, tt.addr, 2, w)
					if len(got) != len(tt.want) || errno != tt.errno {
						t.Fatalf("readPointers(%#x) = %v, %v; want %v, %v", tt.addr, got, errno, tt.want, tt.errno)
					}
					for i := range got {
						if got[i] != tt.want[i] {
							t.Errorf("entry %d = %d, want %d", i, got[i], tt.want[i])
						}
					}
				})
			}
		})
	}
}
