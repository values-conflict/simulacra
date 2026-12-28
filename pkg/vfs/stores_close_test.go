package vfs

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/values-conflict/simulacra/pkg/vfs/inode"
)

// Close runs every closer that was added with OnClose, the last added first, whether or not an earlier one failed, and answers the first failure that it met (which is the last added of the failing ones), and a second Close has nothing left to run.
func TestStoresCloseRunsEveryCloserAndSaysTheFirstFailure(t *testing.T) {
	v := New()
	var ran []string
	failure := func(name string, err error) func() error {
		return func() error {
			ran = append(ran, name)
			return err
		}
	}
	errFirstMet, errLater := errors.New("the mount that was added last did not go"), errors.New("the one added before it did not go either")
	v.OnClose(failure("first added", nil))
	v.OnClose(failure("second added", errLater))
	v.OnClose(failure("third added", errFirstMet))
	v.OnClose(failure("last added", nil))

	if err := v.Close(); err != errFirstMet {
		t.Errorf("Close = %v, want the first failure that it met: %v", err, errFirstMet)
	}
	if want := []string{"last added", "third added", "second added", "first added"}; len(ran) != len(want) || ran[0] != want[0] || ran[1] != want[1] || ran[2] != want[2] || ran[3] != want[3] {
		t.Errorf("the closers ran in the order %q, want %q", ran, want)
	}
	if err := v.Close(); err != nil || len(ran) != 4 {
		t.Errorf("a second Close = %v after %d closers had run, want it to run none and answer nil", err, len(ran))
	}
}

// A layer that has changes of its Residual waiting to be written (a burst of changes is one write) writes them when the table is closed, and says so if it cannot: the host directory that holds the file has gone, which the guest's changes then do not outlive.  Every other layer is closed all the same, and so is each of the things made for the mounts.
func TestStoresCloseSaysWhatALayerCouldNotKeep(t *testing.T) {
	f := newDirFixture(t)
	f.Res.SetDelay(time.Hour)
	uid := uint32(4321)
	must(t, f.Res.Set("/file1", &inode.ResidualRecord{UID: &uid}))  // the first change after a quiet time is written at once
	must(t, f.Res.Set("/shadow", &inode.ResidualRecord{UID: &uid})) // this one waits for the delay
	closed := false
	f.V.OnClose(func() error { closed = true; return nil })

	// the directory is replaced by a file, which no user can write a file in, root included
	moved := f.Upper + ".moved"
	must(t, os.Rename(f.Upper, moved))
	must(t, os.WriteFile(f.Upper, nil, 0o600))
	t.Cleanup(func() {
		os.Remove(f.Upper)        //nolint:errcheck
		os.Rename(moved, f.Upper) //nolint:errcheck
	})

	if err := f.V.Close(); err == nil {
		t.Error("Close said nothing of a change that it could not write")
	}
	if !closed {
		t.Error("the closers did not run after a layer failed to close")
	}
}
