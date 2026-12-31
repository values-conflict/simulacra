//go:build linux

package ptrace

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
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

// The kernel wakes the parent of a process when the supervisor reads that the process has ended, and the supervisor retires the process on the process's own goroutine, so a guest that has waited for its child may ask for the file that the child ran before the child is gone from the tables: the file is not busy from the moment that the end is read, which is the order that the guest sees it in.
func TestTextIsNotBusyOnceTheProcessThatRunsItHasEnded(t *testing.T) {
	file := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(file, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	sim, proc := newTestProc(t, 77)
	proc.SetExeFile(uint64(st.Dev), uint64(st.Ino), true)
	s := &supervisor{sim: sim, done: make(chan struct{})}
	r := &vfs.Resolved{Mode: unix.S_IFREG, Info: info}

	if !s.textBusy(r) {
		t.Fatal("the file of a process that runs is not busy")
	}
	s.dispatchStop(stop{pid: 77, wstatus: syscall.WaitStatus(0x7f | (int(syscall.SIGTRAP)|0x80)<<8)}) // a stop of a system call, which is no end
	if !s.textBusy(r) {
		t.Error("the file is not busy after the process stopped at a call")
	}
	s.dispatchStop(stop{pid: 78, wstatus: 0}) // the end of a task that is no process of the simulation
	if !s.textBusy(r) {
		t.Error("the file is not busy after the end of another task")
	}
	s.dispatchStop(stop{pid: 77, wstatus: 0}) // the end, with status 0, and the process is not retired
	if _, there := sim.LoadProcess(77); !there {
		t.Fatal("the process was retired by the dispatch of its end")
	}
	if s.textBusy(r) {
		t.Error("the file is busy after the end of the process that ran it")
	}
}
