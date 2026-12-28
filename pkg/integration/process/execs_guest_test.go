//go:build linux && !posix_trap

package process_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
)

// execsStaticGuest compiles source as a program that has no libraries to find, which is what a guest that has little room to start in needs to be, and returns where it is; the test is skipped where there is no C compiler or no static C library.
func execsStaticGuest(t *testing.T, source string) string {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	dir := t.TempDir()
	src, bin := filepath.Join(dir, "guest.c"), filepath.Join(dir, "guest")
	if err := os.WriteFile(src, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-static", "-o", bin, src).CombinedOutput(); err != nil {
		t.Skipf("cannot compile a static program: %v\n%s", err, out)
	}
	supervisable.Require(t, bin)
	return bin
}

// execsScratchGuest runs a program, and then another that it makes from itself with less than a program of the supervisor's needs: either no descriptor to spare (the supervisor makes the scratch memory of a new image of a memory file, and maps it into the guest) or no room in its address space.  The program then asks to open a file of its own tree by name, which the supervisor can only do by writing the host's path for it, and has no memory to write it in.  The exit status of the second says what it was told: 0 where the call was made, or the error.
const execsScratchGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc > 1 && !strcmp(argv[1], "child")) return open("/data", O_RDONLY) >= 0 ? 0 : errno;
	struct rlimit limit;
	limit.rlim_cur = limit.rlim_max = argc > 2 ? atol(argv[2]) : RLIM_INFINITY;
	if (argc > 1 && !strcmp(argv[1], "nofile") && setrlimit(RLIMIT_NOFILE, &limit) != 0) return 90;
	if (argc > 1 && !strcmp(argv[1], "as") && setrlimit(RLIMIT_AS, &limit) != 0) return 91;
	execl("/guest", "/guest", "child", (char *)0);
	return 100 + errno;
}
`

// A new image that the supervisor cannot give scratch memory runs, and a call that needs the memory fails (ENOMEM), as it must: it is never passed on to the kernel with the name that the guest gave it, which the kernel would look up on the host.
func TestExecsScratchMemoryThatCannotBeMade(t *testing.T) {
	guest := execsStaticGuest(t, execsScratchGuest)
	for _, tt := range []struct {
		name string
		args []string
		want int
	}{
		{"with room", []string{"none"}, 0},
		{"with no descriptor left for the memory file", []string{"nofile", "3"}, int(syscall.ENOMEM)},
		{"with no room in the address space for the mapping", []string{"as", "4000000"}, int(syscall.ENOMEM)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			data, err := os.ReadFile(guest)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "guest"), data, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "data"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			rt := supervisor.New(simulation.Config{Mounts: []simulation.MountSpec{simulation.BindMount(root, "/").RO(), simulation.BindMount("/proc", "/proc").RO()}})
			defer rt.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			result, err := rt.Run(ctx, "/guest", tt.args...)
			if err != nil {
				t.Fatal(err)
			}
			if result.ExitCode != tt.want {
				t.Errorf("exit status %d, want %d (0: the call was made; 12: ENOMEM; 100 and more: the exec of the second program failed)", result.ExitCode, tt.want)
			}
		})
	}
}

// execsEmulatorGuest runs the program it is given in the ways that the supervisor has to take care over when the kernel has no emulator for it and the supervisor runs it in one: by execveat, with an environment that is too big for the kernel to take, and with more arguments than the supervisor can lay out again.
const execsEmulatorGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

extern char **environ;

int main(int argc, char **argv) {
	char *program = argv[2];
	if (!strcmp(argv[1], "execveat")) {
		char *args[] = {program, "x", 0};
		syscall(SYS_execveat, AT_FDCWD, program, args, environ, 0);
	} else if (!strcmp(argv[1], "big-environment")) {
		static char big[100000];
		memset(big, 'e', sizeof big - 1);
		char *args[] = {program, 0}, *env[] = {big, big, big, big, 0};
		setrlimit(RLIMIT_STACK, &(struct rlimit){256 << 10, 256 << 10});
		execve(program, args, env);
	} else if (!strcmp(argv[1], "many-arguments")) {
		static char *args[40001];
		args[0] = program;
		for (int i = 1; i < 40000; i++) args[i] = "a";
		execve(program, args, environ);
	}
	return 100 + errno;
}
`

// A foreign program is run in an emulator by the way the guest asked for it too (execveat: the retry names the emulator by a path, with no descriptor and no flags), and where the kernel answers something other than ENOEXEC, which is that no emulator is registered, it is that answer and not a run in the emulator; and arguments that are too many to be laid out again are the kernel's ENOEXEC.
func TestExecsForeignProgramThatTheGuestRunsInOtherWays(t *testing.T) {
	host := bigEndianProgram(t, filepath.Join(t.TempDir(), "prog"), emMicroblaze, microblazeExit7)
	requireEmulation(t, host)
	buildFakeEmulator(t)
	guest := compileCGuest(t, execsEmulatorGuest)
	for _, tt := range []struct {
		how  string
		want int
	}{
		{"execveat", 41}, // the fake emulator's report of how it was run, with the program's one argument
		{"big-environment", 100 + int(syscall.E2BIG)}, // the kernel's answer, which is not ENOEXEC
		{"many-arguments", 100 + int(syscall.ENOEXEC)},
	} {
		t.Run(tt.how, func(t *testing.T) {
			rt := newRT()
			defer rt.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			result, err := rt.Run(ctx, guest, tt.how, host)
			if err != nil {
				t.Fatal(err)
			}
			if result.ExitCode != tt.want {
				t.Errorf("exit status %d, want %d", result.ExitCode, tt.want)
			}
		})
	}
}
