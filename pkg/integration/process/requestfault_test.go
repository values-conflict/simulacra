//go:build linux && !posix_trap

package process_test

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"math/bits"
	"os"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/internal/fault"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
)

// The guests that a sweep makes the requests go wrong for.  Each does what the supervisor has the most to say about: a thread, a file of a tmpfs (whose descriptor the supervisor hands over with calls of its own), a process that is made and runs a program, and is waited for; threads that are made by threads, in numbers, which is where a thread that is killed after it has made another leaves a task that no event told of; and processes that make processes.
var sweepGuests = []struct{ name, source string }{
	{"files and a program", `
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void *worker(void *arg) {
	int fd = open("/mnt/t", O_CREAT | O_WRONLY, 0600);
	if (fd >= 0) {
		if (write(fd, "x", 1) != 1) _exit(3);
		close(fd);
	}
	return 0;
}

int main(void) {
	pthread_t thread;
	if (pthread_create(&thread, 0, worker, 0) == 0) pthread_join(thread, 0);
	pid_t child = fork();
	if (child == 0) {
		execl("/bin/true", "true", (char *)0);
		_exit(127);
	}
	int status;
	if (child > 0) waitpid(child, &status, 0);
	struct stat st;
	char c;
	int fd = open("/mnt/t", O_RDONLY);
	if (fd >= 0) {
		if (read(fd, &c, 1) != 1 || fstat(fd, &st) != 0) _exit(4);
		close(fd);
	}
	return 0;
}
`},
	{"threads of threads", `
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>

static void *leaf(void *arg) {
	int fd = open("/mnt/leaf", O_CREAT | O_WRONLY, 0600);
	if (fd >= 0) close(fd);
	return 0;
}

static void *branch(void *arg) {
	pthread_t threads[2];
	int n = 0;
	for (int i = 0; i < 2; i++)
		if (pthread_create(&threads[n], 0, leaf, 0) == 0) n++;
	for (int i = 0; i < n; i++) pthread_join(threads[i], 0);
	return 0;
}

int main(void) {
	pthread_t threads[3];
	int n = 0;
	for (int i = 0; i < 3; i++)
		if (pthread_create(&threads[n], 0, branch, 0) == 0) n++;
	for (int i = 0; i < n; i++) pthread_join(threads[i], 0);
	return 0;
}
`},
	{"identities in a message and a timer", `
#define _GNU_SOURCE
#include <signal.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

int main(void) {
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) _exit(5);
	int on = 1;
	setsockopt(sv[1], SOL_SOCKET, SO_PASSCRED, &on, sizeof on);
	struct ucred cred = { getpid(), getuid(), getgid() };
	char c = 'x', control[CMSG_SPACE(sizeof cred)];
	struct iovec iov = { &c, 1 };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control };
	memset(control, 0, sizeof control);
	struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_CREDENTIALS;
	cm->cmsg_len = CMSG_LEN(sizeof cred);
	memcpy(CMSG_DATA(cm), &cred, sizeof cred);
	if (sendmsg(sv[0], &msg, 0) != 1) _exit(6);
	char got[CMSG_SPACE(sizeof cred)];
	struct msghdr in = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = got, .msg_controllen = sizeof got };
	if (recvmsg(sv[1], &in, 0) != 1) _exit(7);

	struct sigevent sev;
	memset(&sev, 0, sizeof sev);
	sev.sigev_notify = SIGEV_THREAD_ID;
	sev.sigev_signo = SIGUSR1;
	sev._sigev_un._tid = syscall(SYS_gettid);
	timer_t timer;
	if (timer_create(CLOCK_MONOTONIC, &sev, &timer) != 0) _exit(8);
	timer_delete(timer);
	return 0;
}
`},
	{"processes of processes", `
#define _GNU_SOURCE
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
	for (int i = 0; i < 3; i++) {
		pid_t child = fork();
		if (child == 0) {
			pid_t grandchild = fork();
			if (grandchild == 0) _exit(0);
			if (grandchild > 0) waitpid(grandchild, 0, 0);
			_exit(0);
		}
	}
	while (wait(0) > 0) {}
	return 0;
}
`},
}

// sweepBudget is how long the runs of one guest may take, which is all of them where the machine is fast: `-sweep.budget=10m` is for finding what a few seconds do not.
var sweepBudget = flag.Duration("sweep.budget", 3*time.Second, "how long the runs of one guest, with each request gone wrong in turn, may take")

// spread is 1 to n in an order that has the first of them spread over the whole, as far as it goes: the bits of a count, reversed.
func spread(n int64) []int64 {
	if n <= 0 {
		return nil
	}
	width := bits.Len64(uint64(n - 1))
	out := make([]int64, 0, n)
	for i := uint64(0); i < 1<<width; i++ {
		if r := int64(bits.Reverse64(i) >> (64 - width)); r < n {
			out = append(out, r+1)
		}
	}
	return out
}

// tracedTasks is what every task that this process traces is doing, one to a line.
func tracedTasks() []string {
	ours := map[string]bool{}
	threads, _ := os.ReadDir("/proc/self/task")
	for _, th := range threads {
		ours[th.Name()] = true
	}
	var tasks []string
	procs, _ := os.ReadDir("/proc")
	for _, p := range procs {
		entries, _ := os.ReadDir("/proc/" + p.Name() + "/task")
		for _, task := range entries {
			status, err := os.ReadFile("/proc/" + p.Name() + "/task/" + task.Name() + "/status")
			if err != nil {
				continue
			}
			var name, state, tracer string
			for line := range strings.Lines(string(status)) {
				switch {
				case strings.HasPrefix(line, "Name:"):
					name = strings.TrimSpace(line[5:])
				case strings.HasPrefix(line, "State:"):
					state = strings.TrimSpace(line[6:])
				case strings.HasPrefix(line, "TracerPid:"):
					tracer = strings.TrimSpace(line[10:])
				}
			}
			if ours[tracer] {
				tasks = append(tasks, fmt.Sprintf("task %s of process %s (%s) is %s, traced by %s", task.Name(), p.Name(), name, state, tracer))
			}
		}
	}
	return tasks
}

// goroutines is what every goroutine is doing, and every task that this process traces, for a run that does not end.
func goroutines() string {
	var out bytes.Buffer
	pprof.Lookup("goroutine").WriteTo(&out, 2) //nolint:errcheck // a buffer
	return out.String() + "\n" + strings.Join(tracedTasks(), "\n")
}

// dies waits for the task that has been sent SIGKILL to be gone, so that a request about it is answered as the kernel answers for a task that is, and not as it does for one that is still on its way out.  A task that is killed is stopped once more, at its exit, for the tracer to see, and the tracer's thread is the one that this is called on, so it lets the task go on.
func dies(pid int) {
	for range 200 {
		stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			return
		}
		switch stat[bytes.LastIndexByte(stat, ')')+2] {
		case 'Z', 'X':
			return
		case 't':
			unix.PtraceCont(pid, 0) //nolint:errcheck // a task that is gone has nothing to resume
		}
		time.Sleep(50 * time.Microsecond)
	}
}

// reachesExit waits for the task that has been sent SIGKILL to be stopped at its exit event, which it goes on from only when it is resumed.  A task that is killed while the supervisor deals with the stop that it is in goes on to this one at once, and a request made of it there is answered, with what the exit event has: the message of an event is the exit status then, and not what the stop that was taken for was to say.
func reachesExit(pid int) {
	for range 20000 {
		stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			return
		}
		switch stat[bytes.LastIndexByte(stat, ')')+2] {
		case 'Z', 'X', 't': // the stop that it was in when it was killed is gone by the time that kill returns
			return
		}
		time.Sleep(50 * time.Microsecond)
	}
}

// A breakage is a way for a request to go wrong, which a sweep makes at each request in turn: counts says which of the requests are numbered, and at is what is done at the one that a run is for, whose answer is the request's.  exits, if there is one, says which statuses a run may end with.
type breakage struct {
	name   string
	counts func(fault.Point) bool
	at     func(p fault.Point, pid int, op uintptr) error
	exits  func(code int) bool
}

var breakages = []breakage{
	// the task is killed, and the request is made of what is left of it
	{"killed", func(fault.Point) bool { return true }, func(p fault.Point, pid int, op uintptr) error {
		syscall.Kill(pid, syscall.SIGKILL) //nolint:errcheck // a task that is gone is what is wanted
		if p == fault.Ptrace {
			dies(pid)
		}
		return nil
	}, func(code int) bool { return code == 0 || code == 128+int(syscall.SIGKILL) }},
	// the task is killed while it is in the stop that the request is about, and goes on to its exit event, where it waits: every request is answered, but not as the stop that it was made for would have it
	{"killed and held at its exit", func(fault.Point) bool { return true }, func(p fault.Point, pid int, op uintptr) error {
		syscall.Kill(pid, syscall.SIGKILL) //nolint:errcheck // a task that is gone is what is wanted
		reachesExit(pid)
		return nil
	}, func(code int) bool { return code == 0 || code == 128+int(syscall.SIGKILL) }},
	// the address is one that the guest has no memory at, as when it unmaps what the supervisor is about to read or put back: what the guest then sees is its own, and the supervisor is to go on
	{"memory that is not there", func(p fault.Point) bool { return p != fault.Ptrace }, func(fault.Point, int, uintptr) error { return syscall.EFAULT }, nil},
}

// TestAnyRequestThatFailsTheRunEnds makes each request that the supervisor makes of the kernel about a guest go wrong, a run for each, and wants every run to end with the guest gone.  The code for a request that fails is for a task that is dead when the supervisor asks about it, and a memory that is not there, which no test of what a guest does reaches, since it needs a kill or an unmap at the wrong moment, which is found once in a hundred runs and not again; and a mistake in it is a run that never ends, or a task left running where nothing supervises it.
func TestAnyRequestThatFailsTheRunEnds(t *testing.T) {
	if testing.Short() {
		t.Skip("one run for each request of each guest")
	}
	for _, b := range breakages {
		for _, guest := range sweepGuests {
			t.Run(b.name+"/"+guest.name, func(t *testing.T) {
				binary := compileCGuest(t, guest.source, "-static")
				var asked, target atomic.Int64
				var where atomic.Value
				defer fault.Use(func(p fault.Point, pid int, op uintptr) error {
					if !b.counts(p) || asked.Add(1) != target.Load() {
						return nil
					}
					where.Store(fmt.Sprintf("%v of task %d (operation %d)", p, pid, op))
					return b.at(p, pid, op)
				})()

				// run makes a run of the guest in which the request number at is the one that goes wrong (none, if that is 0), and says how long it took
				run := func(at int64) (*simulation.RunResult, time.Duration, error) {
					asked.Store(0)
					target.Store(at)
					rt := supervisor.New(tmpfsConfig())
					defer rt.Close()
					type ended struct {
						result *simulation.RunResult
						err    error
					}
					done := make(chan ended, 1)
					start := time.Now()
					go func() {
						result, err := rt.Run(context.Background(), binary)
						done <- ended{result, err}
					}()
					select {
					case e := <-done:
						return e.result, time.Since(start), e.err
					case <-time.After(30 * time.Second):
						t.Fatalf("the run with request %d of %d (%v) gone wrong does not end:\n%s", at, asked.Load(), where.Load(), goroutines())
						return nil, 0, nil
					}
				}

				result, took, err := run(0)
				if err != nil || result.ExitCode != 0 {
					t.Fatalf("the run in which nothing goes wrong: %v, %+v", err, result)
				}
				// every request, as many as the time allows: the requests are taken in an order that is spread over the run, so that the ones that are left out are not all the last (a run that waits for a task that no event told of takes three seconds, and a slow machine, or the race detector, makes every run slower)
				total := asked.Load()
				deadline := time.Now().Add(*sweepBudget)
				runs := 0
				for _, at := range spread(total) {
					if time.Now().After(deadline) {
						break
					}
					runs++
					result, _, err := run(at)
					if err != nil {
						t.Errorf("the run with request %d (%v) gone wrong fails: %v", at, where.Load(), err)
						continue
					}
					if b.exits != nil && !b.exits(result.ExitCode) {
						t.Errorf("the run with request %d (%v) gone wrong exits %d", at, where.Load(), result.ExitCode)
					}
					// and no task of it is left, which the end of a run is for
					var left []string
					for range 100 {
						if left = tracedTasks(); len(left) == 0 {
							break
						}
						time.Sleep(10 * time.Millisecond)
					}
					if len(left) > 0 {
						t.Fatalf("the run with request %d (%v) gone wrong ends, with tasks left:\n%s", at, where.Load(), strings.Join(left, "\n"))
					}
				}
				t.Logf("%d runs, of the %d requests there are (a run takes %v)", runs, total, took.Round(time.Millisecond))
			})
		}
	}
}

func TestSpreadTakesEachOnceAndTheFirstApart(t *testing.T) {
	if got := spread(0); len(got) != 0 {
		t.Errorf("spread(0) = %v", got)
	}
	if got := spread(1); len(got) != 1 || got[0] != 1 {
		t.Errorf("spread(1) = %v", got)
	}
	for n := int64(1); n <= 100; n++ {
		got := spread(n)
		seen := map[int64]bool{}
		for _, v := range got {
			if v < 1 || v > n || seen[v] {
				t.Fatalf("spread(%d) has %d twice, or out of range: %v", n, v, got)
			}
			seen[v] = true
		}
		if int64(len(got)) != n {
			t.Fatalf("spread(%d) has %d of them", n, len(got))
		}
	}
	// the second is the middle, and the next two are the quarters
	if got := spread(16); got[0] != 1 || got[1] != 9 || got[2] != 5 || got[3] != 13 {
		t.Errorf("spread(16) starts %v", got[:4])
	}
}
