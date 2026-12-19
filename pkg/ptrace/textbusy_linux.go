//go:build linux

// ETXTBSY: a file that a task is running is not to be opened for writing, or truncated, while it runs.  Linux says so of the file an exec opened (its text), so a program that is being run is not changed under the one that runs it, and the programs that install files tell it by the error ("Text file busy"), and retry, or replace the file by name, which is allowed since it is another file then.  The supervisor knows what each task runs, since it was at the exec; the identity is the device and inode the guest sees, which a copy of the file (made to be written, below) has not.

package ptrace

import (
	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// textBusy reports whether a task of the simulation runs the file r.
func (s *supervisor) textBusy(r *vfs.Resolved) bool {
	if r.Synthetic || r.Magic || r.Mode&unix.S_IFMT != unix.S_IFREG {
		return false
	}
	st, err := r.StatT()
	if err != nil {
		return false
	}
	dev, ino := uint64(st.Dev), uint64(st.Ino)
	busy := false
	s.sim.RootPIDNS.Range(func(p *simulation.Process) bool {
		if d, i, ok := p.ExeFile(); ok && d == dev && i == ino {
			busy = true
		}
		return !busy
	})
	return busy
}
