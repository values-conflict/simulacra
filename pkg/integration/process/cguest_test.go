//go:build linux && !posix_trap

package process_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
)

// cGuest is a C guest for what Go guests cannot observe: SA_SIGINFO sender PIDs, and the C library's cached thread IDs (CLONE_PARENT_SETTID / CLONE_CHILD_SETTID).
const cGuest = `
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile int sender = -1;
static volatile pthread_t handled_on;
static void handler(int sig, siginfo_t *info, void *context) { sender = info->si_pid; handled_on = pthread_self(); }

static int fail(const char *what, int got) { fprintf(stderr, "%s: %d\n", what, got); return 1; }

static pthread_barrier_t barrier;
static void *waiter(void *arg) { pthread_barrier_wait(&barrier); pthread_barrier_wait(&barrier); return 0; }

int main(void) {
	struct sigaction sa = { .sa_sigaction = handler, .sa_flags = SA_SIGINFO | SA_RESTART };
	sigaction(SIGCHLD, &sa, 0);
	sigaction(SIGUSR1, &sa, 0);

	pid_t child = fork();
	if (child == 0) {
		/* raise() uses the C library's cached thread ID, set through CLONE_CHILD_SETTID */
		signal(SIGUSR2, SIG_IGN);
		_exit(pthread_kill(pthread_self(), SIGUSR2));
	}
	int status = 0, err = 0;
	if (waitpid(child, &status, 0) != child) return fail("waitpid", child);
	if (!WIFEXITED(status) || WEXITSTATUS(status)) return fail("pthread_kill(self) in a forked child", status);
	usleep(100000);
	if (sender != child) return fail("SIGCHLD si_pid", sender);

	kill(getpid(), SIGUSR1);
	if (sender != getpid()) return fail("si_pid of a signal to itself", sender);

	kill(0, SIGUSR1); /* expanded by the supervisor, on the caller's behalf */
	usleep(100000);
	if (sender != getpid()) return fail("si_pid of a process group signal", sender);

	/* priority-inheritance lock words would hold virtual thread IDs: refused up front rather than hanging under contention */
	pthread_mutexattr_t attr;
	pthread_mutex_t pi;
	pthread_mutexattr_init(&attr);
	pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT);
	if ((err = pthread_mutex_init(&pi, &attr)) != ENOTSUP) return fail("PI mutex init", err);

	/* pthread_kill uses the thread ID the library read from CLONE_PARENT_SETTID */
	pthread_t thread;
	pthread_barrier_init(&barrier, 0, 2);
	pthread_create(&thread, 0, waiter, 0);
	pthread_barrier_wait(&barrier);
	sender = -1;
	err = pthread_kill(thread, SIGUSR1);
	if (err) return fail("pthread_kill", err);
	usleep(100000);
	if (sender != getpid() || !pthread_equal(handled_on, thread)) return fail("thread signal", sender);
	pthread_barrier_wait(&barrier);
	return pthread_join(thread, 0);
}
`

func TestCGuest(t *testing.T) { runCGuest(t, cGuest) }

// runCGuest compiles source and runs it as a guest, expecting success.
func runCGuest(t *testing.T, program string) { runCGuestIn(t, simulation.Config{}, program) }

// compileCGuest builds the C program and returns where it is, or skips the test where there is no C compiler.
func compileCGuest(t testing.TB, program string, flags ...string) string {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	dir := reachable(t, t.TempDir())
	source, binary := filepath.Join(dir, "guest.c"), filepath.Join(dir, "guest")
	if err := os.WriteFile(source, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, append(append([]string{"-pthread"}, flags...), "-o", binary, source)...).CombinedOutput(); err != nil {
		t.Fatalf("cannot compile the C guest: %v\n%s", err, out)
	}
	supervisable.Require(t, binary)
	return binary
}

// runCGuestIn is runCGuest in a simulation of the configuration cfg.
func runCGuestIn(t testing.TB, cfg simulation.Config, program string) {
	t.Helper()
	binary := compileCGuest(t, program)
	cfg.ReadOnly = true // a run that is not asked to changes the host's own files, and these are tests
	rt := supervisor.New(cfg)
	defer rt.Close()
	result, err := rt.Run(context.Background(), binary)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("guest exited %d (its stderr above names the failure)", result.ExitCode)
	}
}

// reachable makes the directory that t.TempDir returned, and the one this test made above it, traversable by every user, and returns dir.  A guest that runs as a virtual user other than the real one reaches host paths through the same permission checks as any other path, and that parent is private to the real user, so a guest that is "uid 1000" cannot walk down to a file that the runner (uid 1001) made, however the file's own mode reads.  (Only those two: what is above them is not this test's, and a test that moves TMPDIR makes os.TempDir a poor place to stop.)
func reachable(t testing.TB, dir string) string {
	t.Helper()
	for _, d := range []string{dir, filepath.Dir(dir)} {
		fi, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, fi.Mode().Perm()|0o055); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}
