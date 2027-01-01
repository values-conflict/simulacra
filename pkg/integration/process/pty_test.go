//go:build linux && !posix_trap

package process_test

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// The pseudo-terminals of a guest work: it is given a master by the host's /dev/ptmx, finds the slave in /dev/pts by its number (a character device of the terminals' major, owned by the guest's user and the tty group), opens it, and talks through the pair; /dev/pts lists the terminals that it holds and none of the host's, which it cannot open by their numbers either; and a terminal that it lets go of is gone from /dev/pts.
func TestPseudoTerminalsOfAGuest(t *testing.T) {
	// a terminal of the host's that is not the guest's: it is held by this process, which is the supervisor
	other, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skip("no pseudo-terminals:", err)
	}
	defer other.Close()
	foreign, err := unix.IoctlGetInt(int(other.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Skip("cannot number a pseudo-terminal:", err)
	}
	if err := unix.IoctlSetPointerInt(int(other.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Skip("cannot unlock a pseudo-terminal:", err)
	}
	if _, err := os.Stat(fmt.Sprintf("/dev/pts/%d", foreign)); err != nil {
		t.Skip("the host has no /dev/pts to open slaves in:", err)
	}
	program := strings.NewReplacer("FOREIGN", fmt.Sprint(foreign)).Replace(procHelpers + `
#include <sys/ioctl.h>
#include <sys/sysmacros.h>
#include <termios.h>

/* the terminal that a stat says a task has, and the group in front of it */
static int terminal_fields(const char *file, int *tty, int *tpgid) {
	char text[2048], state;
	int ppid, pgrp, session;
	if (slurp(file, text, sizeof text) <= 0) return 0;
	char *end = strrchr(text, ')');
	return end && sscanf(end + 1, " %c %d %d %d %d %d", &state, &ppid, &pgrp, &session, tty, tpgid) == 6;
}

int main(void) {
	char name[64], path[64], buf[32];
	struct stat sb;
	int n = -1;

	int master = posix_openpt(O_RDWR | O_NOCTTY);
	CHECK(1, master >= 0 && grantpt(master) == 0 && unlockpt(master) == 0);
	CHECK(2, ioctl(master, TIOCGPTN, &n) == 0 && n >= 0 && ptsname_r(master, name, sizeof name) == 0);
	snprintf(path, sizeof path, "/dev/pts/%d", n);
	CHECK(3, !strcmp(name, path));

	/* what the slave is, as /dev/pts says */
	CHECK(4, stat(path, &sb) == 0 && S_ISCHR(sb.st_mode) && major(sb.st_rdev) == 136 && minor(sb.st_rdev) == (unsigned)n);
	CHECK(5, (sb.st_mode & 0777) == 0620 && sb.st_uid == geteuid() && sb.st_gid == 5);
	char num[16];
	snprintf(num, sizeof num, "%d", n);
	CHECK(6, names("/dev/pts", num));

	/* a second terminal is another slave, and both are listed */
	int master2 = posix_openpt(O_RDWR | O_NOCTTY), n2 = -1;
	CHECK(15, master2 >= 0 && grantpt(master2) == 0 && unlockpt(master2) == 0 && ioctl(master2, TIOCGPTN, &n2) == 0 && n2 != n);
	char num2[16];
	snprintf(num2, sizeof num2, "%d", n2);
	CHECK(16, names("/dev/pts", num) && names("/dev/pts", num2));
	close(master2);

	/* a pair that talks, with no line editing between */
	int slave = open(path, O_RDWR | O_NOCTTY);
	CHECK(7, slave >= 0);
	struct termios raw;
	CHECK(8, tcgetattr(slave, &raw) == 0);
	cfmakeraw(&raw);
	CHECK(9, tcsetattr(slave, TCSANOW, &raw) == 0);
	CHECK(10, write(master, "ping", 4) == 4 && read(slave, buf, sizeof buf) == 4 && !memcmp(buf, "ping", 4));
	CHECK(11, write(slave, "pong", 4) == 4 && read(master, buf, sizeof buf) == 4 && !memcmp(buf, "pong", 4));
	CHECK(12, isatty(slave) && ttyname_r(slave, buf, sizeof buf) == 0 && !strcmp(buf, path));
	snprintf(buf, sizeof buf, "/proc/self/fd/%d", slave);
	char link[64];
	ssize_t r = readlink(buf, link, sizeof link - 1);
	CHECK(13, r > 0 && (link[r] = 0, !strcmp(link, path)));

	/* the slave by the master, with no name to find it by */
	int peer = ioctl(master, TIOCGPTPEER, O_RDWR | O_NOCTTY);
	CHECK(14, peer >= 0 || errno == EINVAL);
	if (peer >= 0) close(peer);

	/* the host's terminals are none of the guest's, whether it lists, looks at or opens them */
	CHECK(20, !names("/dev/pts", "FOREIGN"));
	FAILS(21, open("/dev/pts/FOREIGN", O_RDWR | O_NOCTTY), ENOENT);
	FAILS(22, stat("/dev/pts/FOREIGN", &sb), ENOENT);

	/* a task with no terminal has none in its stat, as the kernel writes it; a session leader that opens a slave takes it as its own, and its stat has the device of the slave and the group in front of it, which are what its own calls say */
	int tty = 1, tpgid = 1;
	CHECK(40, terminal_fields("/proc/self/stat", &tty, &tpgid) && tty == 0 && tpgid == -1);
	pid_t child = fork();
	if (child == 0) {
		setsid();
		int own = open(path, O_RDWR);
		int code = own < 0 ? 10
			: !terminal_fields("/proc/self/stat", &tty, &tpgid) ? 11
			: tty != (136 << 8 | (n & 0xff) | (n & ~0xff) << 12) ? 12 /* the kernel's encoding of the device */
			: tpgid != getpgrp() ? 13
			: tcgetpgrp(own) != tpgid ? 14 : 0;
		if (code) fprintf(stderr, "the terminal of a session leader: %d (tty %d, group %d, own group %d)\n", code, tty, tpgid, getpgrp());
		_exit(code);
	}
	int status;
	CHECK(41, waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);

	/* let go of, it is gone from /dev/pts, whose numbers the host gives to others */
	close(slave);
	close(master);
	FAILS(30, stat(path, &sb), ENOENT);
	CHECK(31, !names("/dev/pts", num));
	return 0;
}
`)
	runCGuestIn(t, simulation.Config{VirtualUID: 0, VirtualGID: 0}, program)
}
