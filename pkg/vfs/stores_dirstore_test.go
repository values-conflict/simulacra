//go:build linux

package vfs

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// An entry that the host call said it made, and that is not there when the store looks at it, is not recorded, and the call fails as the host's lookup did.
func TestStoresMakeOfAnEntryThatIsNotThere(t *testing.T) {
	f := newDirFixture(t)
	uid, gid := hostOwner(t, f.Upper)
	if err := f.S.make("/never-made", 0o644, uid, gid, 0, func() error { return nil }); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("make of an entry that the host does not have = %v, want ENOENT", err)
	}
	if f.Res.Has("/never-made") {
		t.Error("the Residual keeps a record of an entry that is not there")
	}
}

// A change to a file of the layer's own is made to the host's file and then recorded as the guest is to see it, and a file that goes between the steps (by whoever else has the directory) fails the change as its lookup does, at whichever of them it is gone.
func TestStoresChangeOfAFileThatGoesAway(t *testing.T) {
	f := newDirFixture(t)
	own := func(name string) (host string) {
		t.Helper()
		host = filepath.Join(f.Upper, name)
		must(t, os.WriteFile(host, []byte("x"), 0o644))
		return host
	}

	// gone after the entry was found, and before the host is asked of it
	host := own("gone-before")
	err := f.S.change("/gone-before", func(*meta) { os.Remove(host) }, nil) //nolint:errcheck
	if !errors.Is(err, syscall.ENOENT) {
		t.Errorf("change of a file that went before the host was asked = %v, want ENOENT", err)
	}

	// gone while the host's file is changed, before what the guest is to see is recorded
	host = own("gone-after")
	err = f.S.change("/gone-after", func(m *meta) { m.mode = m.mode&^0o777 | 0o600 }, func(meta) error { return os.Remove(host) })
	if !errors.Is(err, syscall.ENOENT) {
		t.Errorf("change of a file that went while it was changed = %v, want ENOENT", err)
	}
	if f.Res.Has("/gone-after") {
		t.Error("the Residual keeps a record of a file that went")
	}
}
