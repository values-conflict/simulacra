//go:build linux

package ptrace

import (
	"encoding/binary"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// control messages as an ABI lays them out: a header of its own length, the level, and the type, with the data aligned after it and each message padded to the alignment of a size_t
func TestCredentialOffsets(t *testing.T) {
	for _, tt := range []struct {
		name string
		l    msgLayout
	}{
		{"64-bit", nativeMsgLayout},
		{"32-bit", narrowMsgLayout},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := tt.l
			w := uintptr(l.align)
			message := func(level, kind int32, data []byte) []byte {
				header := appendWord(nil, uintptr(l.cmsgHeader+len(data)), w)
				header = binary.LittleEndian.AppendUint32(header, uint32(level))
				header = binary.LittleEndian.AppendUint32(header, uint32(kind))
				m := append(header, data...)
				for len(m)%l.align != 0 {
					m = append(m, 0)
				}
				return m
			}
			// a message that is not credentials, padded, then one that is, then a rights message
			first := message(unix.SOL_SOCKET, unix.SCM_RIGHTS, []byte{1, 2, 3, 4, 5})
			creds := message(unix.SOL_SOCKET, unix.SCM_CREDENTIALS, make([]byte, ucredSize))
			control := slices.Concat(first, creds, message(unix.SOL_SOCKET, unix.SCM_RIGHTS, []byte{9, 9, 9, 9}))

			want := []int{len(first) + (l.cmsgHeader+l.align-1)&^(l.align-1)}
			if got := credentialOffsets(control, l); !slices.Equal(got, want) {
				t.Errorf("credential messages at %v, want %v", got, want)
			}
			// a length that runs past the buffer ends the walk
			truncated := slices.Concat(first, creds[:len(creds)-8])
			if got := credentialOffsets(truncated, l); len(got) != 0 {
				t.Errorf("a truncated message was found: %v", got)
			}
		})
	}
}

// the msghdr of an ABI has its control buffer where the ABI puts it, and its length
func TestReadControl(t *testing.T) {
	for _, tt := range []struct {
		name string
		l    msgLayout
	}{
		{"64-bit", nativeMsgLayout},
		{"32-bit", narrowMsgLayout},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := tt.l
			w := uintptr(l.align)
			m := newFakeMemory(w)
			const header, control = 0x10100, 0x10400
			copy(m.mem[control-0x10000:], []byte("0123456789abcdef0123456789abcdef"))
			m.putWord(header+uintptr(l.control), control)
			m.putWord(header+uintptr(l.controllen), 32)
			got, addr, ok := readControl(m.read, header, l)
			if !ok || addr != control || string(got) != "0123456789abcdef0123456789abcdef" {
				t.Errorf("readControl = %q at %#x (%v)", got, addr, ok)
			}
			m.putWord(header+uintptr(l.controllen), uintptr(l.cmsgHeader)-1) // too short to hold a message
			if _, _, ok := readControl(m.read, header, l); ok {
				t.Error("a control buffer shorter than a header was read")
			}
		})
	}
}
