//go:build linux

package ptrace

import "testing"

// A 64-bit argument of a 32-bit ABI is in two registers, the low half first, and where the ABI pads its wide arguments to an even register the pair starts at the next one when the argument's place is odd: the ARM EABI does so and i386 does not, and the answer is the same for a place that is even already.
func TestRegisterPair(t *testing.T) {
	a := []uintptr{0xaaaa, 0x11111111, 0x22222222, 0x33333333}
	for name, tt := range map[string]struct {
		first int
		pads  bool
		want  uint64
	}{
		"unpadded, from an odd register":  {1, false, 0x2222222211111111},
		"padded, from an odd register":    {1, true, 0x3333333322222222},
		"padded, from an even register":   {2, true, 0x3333333322222222},
		"unpadded, from an even register": {2, false, 0x3333333322222222},
	} {
		if got := registerPair(a, tt.first, tt.pads); got != tt.want {
			t.Errorf("%s: %#x, want %#x", name, got, tt.want)
		}
	}
	// only the low 32 bits of a register count, which a 64-bit kernel leaves garbage above
	if got := registerPair([]uintptr{0, ^uintptr(0) &^ 0xffffffff, 1}, 1, false); got != 1<<32 {
		t.Errorf("the high bits of a register reached the pair: %#x", got)
	}
}
