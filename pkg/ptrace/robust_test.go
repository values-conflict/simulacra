//go:build linux

package ptrace

import (
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// fakeMemory is guest memory of 64 KiB at 0x10000, little-endian, whose pointers are w bytes wide.
type fakeMemory struct {
	w   uintptr
	mem []byte
}

func newFakeMemory(w uintptr) *fakeMemory { return &fakeMemory{w: w, mem: make([]byte, 1<<16)} }

func (m *fakeMemory) read(addr uintptr, buf []byte) error {
	if addr < 0x10000 || addr+uintptr(len(buf)) > 0x20000 {
		return errors.New("unmapped")
	}
	copy(buf, m.mem[addr-0x10000:])
	return nil
}

func (m *fakeMemory) putWord(addr, v uintptr) { copy(m.mem[addr-0x10000:], appendWord(nil, v, m.w)) }

func (m *fakeMemory) putU32(addr uintptr, v uint32) {
	binary.LittleEndian.PutUint32(m.mem[addr-0x10000:], v)
}

// the robust list of a thread (`struct robust_list_head`, which libc keeps in its thread structure): entries are the lists inside the locks a thread holds, at a fixed offset from the lock word, and the list ends where it began
func TestRobustLocks(t *testing.T) {
	const (
		head   = 0x10100
		entryA = 0x10200 // in a lock whose word is 8 bytes before it: the offset is negative
		entryB = 0x10300
		lockA  = entryA - 8
		lockB  = entryB - 8
		lockC  = 0x10500 // being taken when the thread stopped
		owner  = 7
	)
	for _, w := range []uintptr{8, 4} {
		t.Run(map[uintptr]string{8: "64-bit", 4: "32-bit"}[w], func(t *testing.T) {
			m := newFakeMemory(w)
			m.putWord(head, entryA)           // the list
			m.putWord(head+w, ^uintptr(8-1))  // futex_offset: -8
			m.putWord(head+2*w, lockC+8)      // list_op_pending: the entry inside lockC
			m.putWord(entryA, entryB)         // A's link
			m.putWord(entryB, head)           // B's link: back to the head
			m.putU32(lockA, owner|0x80000000) // owned by 7, with waiters
			m.putU32(lockB, 9)                // someone else's
			m.putU32(lockC, owner)            // owned, being taken
			if w == 4 {
				// the offset is a signed 32-bit word, and the walk wraps at its width
				m.putWord(head+w, 0xfffffff8)
			}
			got := robustLocks(m.read, head, w, owner)
			want := []uintptr{lockA, lockC}
			if !slices.Equal(got, want) {
				t.Errorf("owned locks %#x, want %#x", got, want)
			}
		})
	}

	if got := robustLocks(newFakeMemory(4).read, 0, 4, 7); got != nil {
		t.Errorf("no list has locks: %#x", got)
	}
}

// a thread that exits has a list that loops back on itself or points nowhere, which must end the walk
func TestRobustLocksEndsOnBadLists(t *testing.T) {
	m := newFakeMemory(4)
	const head, entry = 0x10100, 0x10200
	m.putWord(head, entry)
	m.putWord(head+4, 0)
	m.putWord(entry, entry) // loops on itself, never reaching the head
	if got := robustLocks(m.read, head, 4, simulation.VirtualPID(7)); len(got) > robustListLimit {
		t.Errorf("a looping list gave %d locks", len(got))
	}
	m.putWord(head, 0x30000) // unmapped
	if got := robustLocks(m.read, head, 4, 7); got != nil {
		t.Errorf("a list at unmapped memory gave %#x", got)
	}
}
