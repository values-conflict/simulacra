//go:build linux && !posix_trap

package process_test

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/integration/supervisable"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
)

// terminalGuestEnv names the program that the helper process, which has a terminal, runs as a guest, and terminalArgsEnv its arguments, which have no spaces in them.
const (
	terminalGuestEnv = "SIMULACRA_TEST_TERMINAL_GUEST"
	terminalArgsEnv  = "SIMULACRA_TEST_TERMINAL_ARGS"
)

// terminal is a pseudo-terminal with a supervisor in a session of its own, as a user's shell starts one in a terminal, and the guest that it runs.  The supervisor is a process of its own, since a process has one controlling terminal, which the test's is not.
type terminal struct {
	t      *testing.T
	master *os.File
	cmd    *exec.Cmd
	done   chan error

	mu   sync.Mutex
	all  bytes.Buffer // everything that the guest has written
	seen string       // what of it has not been matched by expect
	more chan struct{}
}

// startTerminal starts the helper process (the test itself, told to run as the helper), which runs the program binary with args under the supervisor, in a terminal that the test holds the master of.
func startTerminal(t *testing.T, test, binary string, args ...string) *terminal {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skip("no pseudo-terminals:", err)
	}
	t.Cleanup(func() { master.Close() }) //nolint:errcheck // test teardown
	var unlock int
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, unlock); err != nil {
		t.Skip("cannot unlock a pseudo-terminal:", err)
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Skip("cannot number a pseudo-terminal:", err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skip("cannot open the pseudo-terminal:", err)
	}
	defer slave.Close()

	flags := []string{"-test.run=^" + test + "$", "-test.timeout=120s"}
	if f := flag.Lookup("test.gocoverdir"); f != nil && f.Value.String() != "" {
		flags = append(flags, "-test.gocoverdir="+f.Value.String()) // the helper's counters are part of the coverage of the run
	}
	cmd := exec.Command(os.Args[0], flags...)
	cmd.Env = append(os.Environ(), terminalGuestEnv+"="+binary, terminalArgsEnv+"="+strings.Join(args, " "))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Skip("cannot start a session with a terminal:", err)
	}
	tm := &terminal{t: t, master: master, cmd: cmd, done: make(chan error, 1), more: make(chan struct{}, 1)}
	t.Cleanup(func() { cmd.Process.Kill() }) //nolint:errcheck // a helper that is already gone
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			if n > 0 {
				tm.mu.Lock()
				tm.all.Write(buf[:n])
				tm.seen += string(buf[:n])
				tm.mu.Unlock()
				select {
				case tm.more <- struct{}{}:
				default:
				}
			}
			if err != nil { // the terminal says EIO when the last process with it is gone
				return
			}
		}
	}()
	go func() { tm.done <- cmd.Wait() }()
	return tm
}

// wait waits until the guest has written text, and takes what it has written up to the end of it; it says so, or that the time ran out.
func (tm *terminal) wait(text string, within time.Duration) bool {
	deadline := time.After(within)
	for {
		tm.mu.Lock()
		if i := strings.Index(tm.seen, text); i >= 0 {
			tm.seen = tm.seen[i+len(text):]
			tm.mu.Unlock()
			return true
		}
		tm.mu.Unlock()
		select {
		case <-tm.more:
		case <-deadline:
			return false
		}
	}
}

// expect waits for the guest to have written text, and fails the test if it does not.
func (tm *terminal) expect(text string) {
	tm.t.Helper()
	if tm.wait(text, 30*time.Second) {
		return
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()
	ended := "is still running"
	select {
	case err := <-tm.done:
		ended = fmt.Sprintf("has ended: %v", err)
	default:
	}
	tm.t.Fatalf("the guest did not say %q, and the supervisor %s; it has said:\n%s", text, ended, tm.all.String())
}

// sendUntil types key at the terminal until the guest has said text, as a user presses a key again that the shell was not yet ready for: the stop key does nothing to a shell that has not yet given the terminal to its job.
func (tm *terminal) sendUntil(key, text string) {
	tm.t.Helper()
	for range 60 {
		tm.send(key)
		if tm.wait(text, 500*time.Millisecond) {
			return
		}
	}
	tm.expect(text) // says what has been said instead
}

// send types text at the terminal.
func (tm *terminal) send(text string) {
	tm.t.Helper()
	if _, err := tm.master.WriteString(text); err != nil {
		tm.t.Fatalf("typing at the terminal: %v", err)
	}
}

// finish waits for the guest to end, and returns all it wrote, and its status.
func (tm *terminal) finish() (output string, exit int) {
	tm.t.Helper()
	select {
	case err := <-tm.done:
		if ee, ok := err.(*exec.ExitError); ok {
			exit = ee.ExitCode()
		} else if err != nil {
			tm.t.Fatal(err)
		}
	case <-time.After(90 * time.Second):
		tm.cmd.Process.Kill() //nolint:errcheck
		tm.t.Fatal("the supervisor with a terminal did not finish")
	}
	time.Sleep(200 * time.Millisecond) // for the last of what it wrote to be read
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return tm.all.String(), exit
}

// runWithTerminal runs the C guest program in a terminal, and returns what it wrote and its status.
func runWithTerminal(t *testing.T, test, program string) (output string, exit int) {
	t.Helper()
	return startTerminal(t, test, compileCGuest(t, program)).finish()
}

// helperExit is the status that this process is to end with, if it is the helper of startTerminal (negative if it is not): TestMain ends with it when the tests are done, which is after the counters of the coverage of what the supervisor did have been written.
var helperExit = -1

// runTerminalGuest is the helper process's part: it runs the guest that it was given, with the terminal that it has, and says the status that this process is to end with, which is the guest's.
func runTerminalGuest(binary string) int {
	rt := supervisor.New(simulation.Config{ReadOnly: true, VirtualUID: 0, VirtualGID: 0, UnknownSyscall: simulation.UnknownSyscallPassthrough}) // a shell makes calls that the tables do not list
	defer rt.Close()
	result, err := rt.Run(context.Background(), binary, strings.Fields(os.Getenv(terminalArgsEnv))...)
	if err != nil {
		fmt.Fprintln(os.Stderr, "run:", err)
		return 125
	}
	return result.ExitCode
}

// What a terminal says of its process groups is the guest's numbers and not the host's: its foreground group is the guest's own, as getpgrp says, and the session is the guest's; a group that the guest makes is the foreground one when the guest sets it so, and is told by the number that getpgid gives it; a group that is none is ESRCH.  This is what a shell's job control asks of its terminal.
func TestTerminalProcessGroupsAreTheGuests(t *testing.T) {
	if binary := os.Getenv(terminalGuestEnv); binary != "" {
		helperExit = runTerminalGuest(binary)
		return
	}
	output, exit := runWithTerminal(t, "TestTerminalProcessGroupsAreTheGuests", `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { printf("check %d: %s (errno %d, tcgetpgrp %d, getpgrp %d)\n", n, #cond, errno, (int)tcgetpgrp(0), (int)getpgrp()); return n; } } while (0)

/* the terminal that the stat of this task says it has, and the group in front of it */
static int terminal_fields(int *tty, int *tpgid) {
	char text[2048], state;
	int ppid, pgrp, session;
	FILE *f = fopen("/proc/self/stat", "r");
	if (!f) return 0;
	size_t n = fread(text, 1, sizeof text - 1, f);
	fclose(f);
	text[n] = 0;
	char *end = strrchr(text, ')');
	return end && sscanf(end + 1, " %c %d %d %d %d %d", &state, &ppid, &pgrp, &session, tty, tpgid) == 6;
}

int main(void) {
	int sid = -1, out = -1, tty = 0, tpgid = 0;
	signal(SIGTTOU, SIG_IGN); /* a shell does too, for the time it takes the terminal from a job */

	/* the foreground group of the terminal is the guest's own, in its own numbers */
	CHECK(1, tcgetpgrp(0) == getpgrp());
	CHECK(2, ioctl(0, TIOCGSID, &sid) == 0 && sid == getsid(0));
	CHECK(3, getpgrp() == 1 && getsid(0) == 1);

	/* the terminal that it was started in has a name in /dev/pts, which the guest may look at and open, as ttyname and tty do */
	char name[64];
	struct stat sb;
	CHECK(20, isatty(0) && ttyname_r(0, name, sizeof name) == 0 && !strncmp(name, "/dev/pts/", 9));
	CHECK(21, stat(name, &sb) == 0 && S_ISCHR(sb.st_mode));
	int again = open(name, O_RDWR | O_NOCTTY);
	CHECK(22, again >= 0);
	close(again);

	/* it is the terminal of the guest's own in its stat, as ps reads it: the device of the slave, and the group in front of it */
	unsigned m = minor(sb.st_rdev);
	CHECK(23, terminal_fields(&tty, &tpgid) && tty == (int)(136 << 8 | (m & 0xff) | (m & ~0xffu) << 12) && tpgid == getpgrp());

	/* a job: a child in a group of its own, which the terminal is given to and takes back from */
	int hold[2];
	CHECK(4, pipe(hold) == 0);
	pid_t child = fork();
	if (child == 0) {
		char b;
		close(hold[1]);
		setpgid(0, 0);
		read(hold[0], &b, 1);
		_exit(0);
	}
	CHECK(5, setpgid(child, child) == 0 || errno == EACCES); /* EACCES: the child has made it itself */
	CHECK(6, getpgid(child) == child);
	CHECK(7, tcsetpgrp(0, child) == 0);
	CHECK(8, tcgetpgrp(0) == child);
	CHECK(9, ioctl(0, TIOCGPGRP, &out) == 0 && out == child);
	CHECK(24, terminal_fields(&tty, &tpgid) && tpgid == child); /* a group that a task of the guest leads */
	CHECK(10, tcsetpgrp(0, getpgrp()) == 0);
	CHECK(11, tcgetpgrp(0) == getpgrp());

	/* what is no group of the guest's is none */
	errno = 0;
	CHECK(12, tcsetpgrp(0, 99999) == -1 && errno == ESRCH);
	pid_t member = fork();
	if (member == 0) {
		char b;
		close(hold[1]);
		read(hold[0], &b, 1); /* in the guest's group, which it leads itself */
		_exit(0);
	}
	CHECK(13, member > child && getpgid(member) == getpgrp());
	errno = 0;
	CHECK(14, tcsetpgrp(0, member) == -1 && errno == ESRCH); /* a task that leads no group */
	CHECK(15, tcgetpgrp(0) == getpgrp());

	errno = 0;
	CHECK(17, ioctl(0, TIOCSPGRP, (void *)1) == -1 && errno == EFAULT);
	errno = 0;
	CHECK(18, tcsetpgrp(0, -1) == -1 && errno == EINVAL); /* a number that is no group at all is the kernel's to refuse */
	CHECK(19, tcgetpgrp(0) == getpgrp());

	close(hold[1]);
	int status;
	CHECK(16, waitpid(child, &status, 0) == child && waitpid(member, &status, 0) == member);
	printf("ok\n");
	fflush(stdout);

	/* a terminal that no guest holds is the host's: the task has it still, and its stat says none */
	close(0);
	close(1);
	close(2);
	return terminal_fields(&tty, &tpgid) && tty == 0 && tpgid == -1 ? 0 : 30;
}
`)
	if exit != 0 || !strings.Contains(output, "ok\r\n") {
		t.Errorf("the guest with a terminal ended %d, and said:\n%s", exit, output)
	}
}

// An interactive shell in a terminal has job control, which is what its terminal's process groups are for: it makes a job in the background, brings it to the foreground, stops it by the terminal's stop key (which the terminal sends to the group that is in the foreground, and only if the shell gave the terminal to the job by the guest's number for the group), puts it back in the background, and ends it; and it does not say that it has none.
func TestInteractiveBashHasJobControl(t *testing.T) {
	if binary := os.Getenv(terminalGuestEnv); binary != "" { // the helper: this process has the terminal, and runs the shell
		helperExit = runTerminalGuest(binary)
		return
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	bash, _ = filepath.EvalSymlinks(bash)
	supervisable.Require(t, bash)
	tm := startTerminal(t, "TestInteractiveBashHasJobControl", bash, "--norc", "--noprofile", "-i")
	tm.expect("# ")                    // the prompt that a shell of a root has, whichever version it is
	tm.send("PS1='READY$((1+1))> '\n") // the same prompt, in a form that its own echo is not
	tm.expect("READY2> ")
	tm.send("sleep 60 &\n")
	tm.expect("[1] ")
	tm.expect("READY2> ")
	tm.send("jobs\n")
	tm.expect("Running")
	tm.expect("READY2> ")
	tm.send("fg\n")
	tm.expect("sleep 60")
	tm.sendUntil("\x1a", "Stopped") // the stop key, which the terminal turns into SIGTSTP for the group in the foreground
	tm.expect("READY2> ")
	tm.send("bg\n")
	tm.expect("sleep 60 &")
	tm.expect("READY2> ")
	tm.send("kill %1\n")
	tm.expect("Terminated")
	tm.expect("READY2> ")
	tm.send("exit\n")
	output, exit := tm.finish()
	if exit != 0 {
		t.Errorf("the shell ended %d, and said:\n%s", exit, output)
	}
	if strings.Contains(output, "no job control") {
		t.Errorf("the shell says it has no job control:\n%s", output)
	}
}
