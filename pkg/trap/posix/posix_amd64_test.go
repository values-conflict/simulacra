//go:build linux && posix_trap && amd64

package posix

// layoutFlags are what the C compiler needs to build a program of this architecture: nothing, where the machine's own compiler is one for it.
var layoutFlags []string

const layoutProgram = `
#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <ucontext.h>
#define SHOW(name, reg) printf(name " %zu\n", offsetof(ucontext_t, uc_mcontext.gregs[reg]))
int main(void) {
	printf("pointer %zu\n", sizeof(void *));
	printf("mcontext %zu\n", offsetof(ucontext_t, uc_mcontext));
	printf("size %zu\n", sizeof(((ucontext_t *)0)->uc_mcontext));
	SHOW("r8", REG_R8); SHOW("r9", REG_R9); SHOW("r10", REG_R10);
	SHOW("rdi", REG_RDI); SHOW("rsi", REG_RSI); SHOW("rdx", REG_RDX);
	SHOW("rax", REG_RAX); SHOW("rip", REG_RIP);
	return 0;
}
`

// layoutRegs are the registers layoutProgram reports, by name.
var layoutRegs = map[string]int{"r8": regR8, "r9": regR9, "r10": regR10, "rdi": regRDI, "rsi": regRSI, "rdx": regRDX, "rax": regRAX, "rip": regRIP}
