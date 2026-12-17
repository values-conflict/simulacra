//go:build linux && posix_trap

package posix

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"
)

// regOffset is where register reg sits in a ucontext64, as this package computes it.
func regOffset(uc *ucontext64, reg int) uintptr { return unsafe.Offsetof(uc.Mcontext) + uintptr(reg)*8 }

// The register indices and the struct's layout are what the kernel puts on a signal handler's stack, so the C library's own ucontext_t is the reference: every register the package reads or writes must sit where glibc says.
func TestUcontextLayoutMatchesTheCLibrary(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler to ask for the real layout")
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "layout.c")
	program := `
#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <ucontext.h>
#define SHOW(name, reg) printf(name " %zu\n", offsetof(ucontext_t, uc_mcontext.gregs[reg]))
int main(void) {
	printf("mcontext %zu\n", offsetof(ucontext_t, uc_mcontext));
	printf("size %zu\n", sizeof(((ucontext_t *)0)->uc_mcontext));
	SHOW("r8", REG_R8); SHOW("r9", REG_R9); SHOW("r10", REG_R10);
	SHOW("rdi", REG_RDI); SHOW("rsi", REG_RSI); SHOW("rdx", REG_RDX);
	SHOW("rax", REG_RAX); SHOW("rip", REG_RIP);
	return 0;
}
`
	if err := os.WriteFile(source, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "layout")
	if out, err := exec.Command(cc, "-o", binary, source).CombinedOutput(); err != nil {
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

	var uc ucontext64
	if got := unsafe.Offsetof(uc.Mcontext); got != c["mcontext"] {
		t.Errorf("uc_mcontext is at %d here, %d in the C library", got, c["mcontext"])
	}
	if got := unsafe.Sizeof(uc.Mcontext); got != c["size"] {
		t.Errorf("mcontext is %d bytes here, %d in the C library", got, c["size"])
	}
	for name, reg := range map[string]int{"r8": regR8, "r9": regR9, "r10": regR10, "rdi": regRDI, "rsi": regRSI, "rdx": regRDX, "rax": regRAX, "rip": regRIP} {
		if got := regOffset(&uc, reg); got != c[name] {
			t.Errorf("%s is at %d here, %d in the C library", name, got, c[name])
		}
	}
}

// The six arguments come from RDI, RSI, RDX, R10, R8, R9, in that order, and the number from RAX.
func TestSyscallRegisters(t *testing.T) {
	var uc ucontext64
	for i, reg := range []int{regRDI, regRSI, regRDX, regR10, regR8, regR9} {
		mcontextSetReg(&uc, reg, uint64(100+i))
	}
	mcontextSetReg(&uc, regRAX, 39)

	if got := syscallNr(&uc); got != 39 {
		t.Errorf("syscallNr = %d, want 39", got)
	}
	if got, want := syscallArgs(&uc), [6]uint64{100, 101, 102, 103, 104, 105}; got != want {
		t.Errorf("syscallArgs = %v, want %v", got, want)
	}
}

// Finishing a syscall puts the result in RAX and steps over the two bytes of the ud2 that stood in for the syscall instruction.
func TestSetSyscallReturnSkipsTheTrappingInstruction(t *testing.T) {
	var uc ucontext64
	mcontextSetReg(&uc, regRIP, 0x400000)
	mcontextSetReg(&uc, regRAX, 39)

	setSyscallReturn(&uc, 1234)

	if got := mcontextReg(&uc, regRAX); got != 1234 {
		t.Errorf("RAX = %d, want the result 1234", got)
	}
	if got := mcontextReg(&uc, regRIP); got != 0x400002 {
		t.Errorf("RIP = %#x, want %#x", got, 0x400002)
	}
}
