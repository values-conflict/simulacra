//go:build linux

package ptrace

import (
	"io/fs"
	"testing"

	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// madeUp is a file that the host did not stat: what it says of itself is not a stat.
type madeUp struct{ fs.FileInfo }

func (madeUp) Sys() any { return nil }

// A program is run from a file of the host or of a layer, and a task that is none of these cannot be running it: what is not a regular file, or whose stat is not to be had, is not busy, and no task is asked.
func TestTextIsNotBusyForWhatIsNoRegularFile(t *testing.T) {
	var s supervisor // no simulation: the answer is given before any task is looked at
	for name, r := range map[string]*vfs.Resolved{
		"synthetic":         {Synthetic: true, Mode: unix.S_IFREG},
		"magic":             {Magic: true, Mode: unix.S_IFREG},
		"directory":         {Mode: unix.S_IFDIR},
		"no stat to be had": {Mode: unix.S_IFREG, Info: madeUp{}},
	} {
		if s.textBusy(r) {
			t.Errorf("%s: busy", name)
		}
	}
}
