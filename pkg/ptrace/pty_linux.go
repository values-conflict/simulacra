//go:build linux

// The pseudo-terminals that a guest may use.  /dev/pts is the guest's view of the host's devpts, and lists only the slaves that a guest could open without the host's help: those whose master it holds (a guest that asks the host's /dev/ptmx for a terminal is given the master, and finds the number of the slave by TIOCGPTN), and those that it holds already (the terminal it was started in, which is no secret from it).  The host's others are not there, and the numbers of them are not to be found by trying: a terminal that another process of the host's user holds is that process's.

package ptrace

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/values-conflict/simulacra/pkg/vfs"
)

// ptyGroup is the group that the slaves of a pseudo-terminal are given by the tty group, which is 5 everywhere that the C library looks for it.
const ptyGroup = 5

// ptySlaves lists the slaves of the host's devpts that the guests can reach, by their numbers: each owned, as a guest's own user would have it, by the effective user of the guest that holds it.
func (s *supervisor) ptySlaves() []vfs.PtySlave {
	var out []vfs.PtySlave
	seen := map[int]bool{}
	for _, p := range s.sim.Leaders() {
		tgid := p.HostTGID()
		// ISOLATION: read of the host's /proc for the descriptors of one supervised process.
		// Checked against: the supervisor file access rule -- the path is built from the ID of a supervised process, not from guest input.
		// Safe because: nothing is modified, and what is read decides only which terminals /dev/pts lists, of those the guest holds.
		fds, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", tgid))
		if err != nil { // coverage exception: a process that ended between the list of the processes and the read of its descriptors, which no test can time
			continue // gone
		}
		for _, fd := range fds {
			n, ok := terminalOf(tgid, fd.Name())
			if !ok || seen[n] {
				continue
			}
			seen[n] = true
			out = append(out, vfs.PtySlave{N: n, UID: p.Creds().Snapshot().EUID, GID: ptyGroup})
		}
	}
	slices.SortFunc(out, func(a, b vfs.PtySlave) int { return a.N - b.N })
	return out
}

// terminalOf is the number of the terminal that the process's descriptor fd is the master or the slave of, if it is one of a host's devpts.
func terminalOf(tgid int, fd string) (int, bool) {
	link, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", tgid, fd))
	if err != nil {
		return 0, false
	}
	switch {
	case strings.HasSuffix(link, "/ptmx"): // a master: the kernel says which it is, in the descriptor's info
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/fdinfo/%s", tgid, fd))
		if err != nil { // coverage exception: a descriptor that was closed between the reading of its link and of its info, which no test can time
			return 0, false
		}
		for line := range strings.Lines(string(data)) {
			if value, ok := strings.CutPrefix(line, "tty-index:"); ok {
				n, err := strconv.Atoi(strings.TrimSpace(value))
				return n, err == nil && n >= 0
			}
		}
	case strings.HasPrefix(link, "/dev/pts/"): // a slave, by its name
		n, err := strconv.Atoi(strings.TrimPrefix(link, "/dev/pts/"))
		return n, err == nil && n >= 0 && strconv.Itoa(n) == strings.TrimPrefix(link, "/dev/pts/")
	}
	return 0, false
}
