//go:build linux && posix_trap && arm64

package posix

// layoutFlags are what the C compiler needs to build a program of this architecture: nothing, where the machine's own compiler is one for it.
var layoutFlags []string

const layoutProgram = `
#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <ucontext.h>
#define SHOW(name, n) printf(name " %zu\n", offsetof(ucontext_t, uc_mcontext.regs[n]))
int main(void) {
	printf("pointer %zu\n", sizeof(void *));
	printf("mcontext %zu\n", offsetof(ucontext_t, uc_mcontext));
	printf("size %zu\n", sizeof(((ucontext_t *)0)->uc_mcontext));
	SHOW("x0", 0); SHOW("x1", 1); SHOW("x2", 2); SHOW("x3", 3); SHOW("x4", 4); SHOW("x5", 5); SHOW("x8", 8);
	printf("pc %zu\n", offsetof(ucontext_t, uc_mcontext.pc));
	return 0;
}
`

// layoutRegs are the registers layoutProgram reports, by name.
var layoutRegs = map[string]int{"x0": regX0, "x1": regX1, "x2": regX2, "x3": regX3, "x4": regX4, "x5": regX5, "x8": regX8, "pc": regPCr}
