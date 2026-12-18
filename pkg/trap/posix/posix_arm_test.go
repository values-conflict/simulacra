//go:build linux && posix_trap && arm

package posix

// layoutFlags are what the C compiler needs to build a program of this architecture: nothing, where the machine's own compiler is one for it.
var layoutFlags []string

const layoutProgram = `
#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <ucontext.h>
#define SHOW(name, reg) printf(name " %zu\n", offsetof(ucontext_t, uc_mcontext.arm_##reg))
int main(void) {
	printf("pointer %zu\n", sizeof(void *));
	printf("mcontext %zu\n", offsetof(ucontext_t, uc_mcontext));
	printf("size %zu\n", sizeof(((ucontext_t *)0)->uc_mcontext));
	SHOW("r0", r0); SHOW("r1", r1); SHOW("r2", r2); SHOW("r3", r3); SHOW("r4", r4); SHOW("r5", r5); SHOW("r7", r7);
	SHOW("pc", pc);
	return 0;
}
`

// layoutRegs are the registers layoutProgram reports, by name.
var layoutRegs = map[string]int{"r0": regR0, "r1": regR1, "r2": regR2, "r3": regR3, "r4": regR4, "r5": regR5, "r7": regR7, "pc": regPCr}
