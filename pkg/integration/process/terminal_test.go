//go:build linux && !posix_trap

package process_test

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/supervisor"
)

// terminalGuestEnv names the program that the helper process, which has a terminal, runs as a guest.
const terminalGuestEnv = "SIMULACRA_TEST_TERMINAL_GUEST"

// runWithTerminal runs the guest program under a supervisor that is the leader of a session with a pseudo-terminal of its own, as a user's shell starts one in a terminal, and returns what the guest wrote to it.  The supervisor is a process of its own, since a process has one controlling terminal, which the test's is not.
func runWithTerminal(t *testing.T, test, program string) (output string, exit int) {
	t.Helper()
	binary := compileCGuest(t, program)
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skip("no pseudo-terminals:", err)
	}
	defer master.Close()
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

	args := []string{"-test.run=^" + test + "$", "-test.timeout=60s"}
	if f := flag.Lookup("test.gocoverdir"); f != nil && f.Value.String() != "" {
		args = append(args, "-test.gocoverdir="+f.Value.String()) // the helper's counters are part of the coverage of the run
	}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), terminalGuestEnv+"="+binary)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Skip("cannot start a session with a terminal:", err)
	}
	slave.Close() //nolint:errcheck // the child has it
	var out bytes.Buffer
	copied := make(chan struct{})
	go func() {
		io.Copy(&out, master) //nolint:errcheck // the terminal says EIO when the last process with it is gone
		close(copied)
	}()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if ee, ok := err.(*exec.ExitError); ok {
			exit = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
	case <-time.After(90 * time.Second):
		cmd.Process.Kill() //nolint:errcheck
		t.Fatal("the supervisor with a terminal did not finish")
	}
	select {
	case <-copied:
	case <-time.After(5 * time.Second):
	}
	return out.String(), exit
}

// helperExit is the status that this process is to end with, if it is the helper of runWithTerminal (negative if it is not): TestMain ends with it when the tests are done, which is after the counters of the coverage of what the supervisor did have been written.
var helperExit = -1

// runTerminalGuest is the helper process's part: it runs the guest that it was given, with the terminal that it has, and says the status that this process is to end with, which is the guest's.
func runTerminalGuest(binary string) int {
	rt := supervisor.New(simulation.Config{ReadOnly: true, VirtualUID: 0, VirtualGID: 0})
	defer rt.Close()
	result, err := rt.Run(context.Background(), binary)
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
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(n, cond) do { if (!(cond)) { printf("check %d: %s (errno %d, tcgetpgrp %d, getpgrp %d)\n", n, #cond, errno, (int)tcgetpgrp(0), (int)getpgrp()); return n; } } while (0)

int main(void) {
	int sid = -1, out = -1;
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
	return 0;
}
`)
	if exit != 0 || !strings.Contains(output, "ok\r\n") {
		t.Errorf("the guest with a terminal ended %d, and said:\n%s", exit, output)
	}
}
