//go:build linux && posix_trap && 386

package posix

// layoutFlags are what the C compiler needs to build a program of this architecture where it is the machine's own (as the compiler of a 64-bit machine with the 32-bit headers installed is, with -m32).
var layoutFlags = []string{"-m32"}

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
	SHOW("edi", REG_EDI); SHOW("esi", REG_ESI); SHOW("ebp", REG_EBP);
	SHOW("ebx", REG_EBX); SHOW("edx", REG_EDX); SHOW("ecx", REG_ECX);
	SHOW("eax", REG_EAX); SHOW("eip", REG_EIP);
	return 0;
}
`

// layoutRegs are the registers layoutProgram reports, by name.
var layoutRegs = map[string]int{"edi": regEDI, "esi": regESI, "ebp": regEBP, "ebx": regEBX, "edx": regEDX, "ecx": regECX, "eax": regEAX, "eip": regEIP}
