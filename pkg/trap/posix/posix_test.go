//go:build linux && posix_trap

package posix

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unsafe"
)

// regOffset is where register reg sits in a ucontext, as this package computes it.
func regOffset(uc *ucontext, reg int) uintptr {
	return unsafe.Offsetof(uc.Mcontext) + uintptr(reg)*regSize
}

// The register indices and the struct's layout are what the kernel puts on a signal handler's stack, so the C library's own ucontext_t is the reference: every register the package reads or writes must be where the C library says it is, as must the mcontext it all sits in.  layoutProgram and layoutRegs, which say how to ask, are the architecture's.
func TestUcontextLayoutMatchesTheCLibrary(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler to ask for the real layout")
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "layout.c")
	if err := os.WriteFile(source, []byte(layoutProgram), 0o600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "layout")
	if out, err := exec.Command(cc, append(slices.Clone(layoutFlags), "-o", binary, source)...).CombinedOutput(); err != nil {
		if len(layoutFlags) > 0 {
			t.Skipf("this machine's C compiler cannot build a program of this architecture (it needs %v, and the headers of its C library): %v\n%s", layoutFlags, err, out)
		}
		t.Fatalf("cannot compile the layout program: %v\n%s", err, out)
	}
	out, err := exec.Command(binary).Output()
	if err != nil {
		t.Fatal(err)
	}
	c := map[string]uintptr{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		var name string
		var value uintptr
		if _, err := fmt.Sscanf(line, "%s %d", &name, &value); err != nil {
			t.Fatalf("cannot read %q: %v", line, err)
		}
		c[name] = value
	}

	if got, want := unsafe.Sizeof(uintptr(0)), c["pointer"]; got != want {
		t.Skipf("the C compiler here builds programs with %d-byte pointers, and this is a %d-byte build, so it cannot say what the C library's ucontext_t is", want, got)
	}
	var uc ucontext
	if got := unsafe.Offsetof(uc.Mcontext); got != c["mcontext"] {
		t.Errorf("uc_mcontext is at %d here, %d in the C library", got, c["mcontext"])
	}
	if got := unsafe.Sizeof(uc.Mcontext); got != c["size"] {
		t.Errorf("mcontext is %d bytes here, %d in the C library", got, c["size"])
	}
	for name, reg := range layoutRegs {
		if got := regOffset(&uc, reg); got != c[name] {
			t.Errorf("%s is at %d here, %d in the C library", name, got, c[name])
		}
	}
}

// The six arguments come from the registers regArgs names, in that order, and the number from regNr.
func TestSyscallRegisters(t *testing.T) {
	var uc ucontext
	for i, reg := range regArgs {
		mcontextSetReg(&uc, reg, uint64(100+i))
	}
	mcontextSetReg(&uc, regNr, 39)

	if got := syscallNr(&uc); got != 39 {
		t.Errorf("syscallNr = %d, want 39", got)
	}
	if got, want := syscallArgs(&uc), [6]uint64{100, 101, 102, 103, 104, 105}; got != want {
		t.Errorf("syscallArgs = %v, want %v", got, want)
	}
}

// Finishing a syscall puts the result in its register and steps over the instruction that stood in for the syscall instruction.
func TestSetSyscallReturnSkipsTheTrappingInstruction(t *testing.T) {
	var uc ucontext
	mcontextSetReg(&uc, regPC, 0x400000)
	mcontextSetReg(&uc, regNr, 39)

	setSyscallReturn(&uc, 1234)

	if got := mcontextReg(&uc, regResult); got != 1234 {
		t.Errorf("result register = %d, want the result 1234", got)
	}
	if got, want := mcontextReg(&uc, regPC), uint64(0x400000+trapLen); got != want {
		t.Errorf("program counter = %#x, want %#x", got, want)
	}
}

// The handler is the interface that the frontend will be wired to, and has no dispatch yet: given a context it does nothing, and does not fail on one that is not there.
func TestSIGILLHandlerLeavesTheContextAlone(t *testing.T) {
	SIGILLHandler(nil)
	var uc ucontext
	SIGILLHandler(unsafe.Pointer(&uc))
	if uc != (ucontext{}) {
		t.Error("the handler changed the context it was given")
	}
}
