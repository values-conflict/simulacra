package upper_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/values-conflict/simulacra/pkg/vfs/upper"
)

// directories whose permissions stop the supervisor part way.  Root is not stopped, so there is nothing to see as root.
func TestPermissionFailures(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("mode bits do not bind root")
	}
	t.Run("a layer that cannot be opened", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "closed")
		if err := os.Mkdir(dir, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := upper.New(dir); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("New = %v, want permission denied", err)
		}
	})
	t.Run("entries that cannot be described fail the listing", func(t *testing.T) {
		layer := t.TempDir()
		dir := filepath.Join(layer, "unsearchable")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "inner"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o400); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, 0o700) }) //nolint:errcheck // so that it can be removed
		b, err := upper.New(layer)
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close() //nolint:errcheck // test teardown
		if entries, err := b.ReadDir("/unsearchable"); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("ReadDir = %v, %v; want permission denied", entries, err)
		}
	})
}

func TestCopyFromUnreadableContent(t *testing.T) {
	b, err := upper.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close() //nolint:errcheck // test teardown
	// a regular file whose content cannot be read from the start
	if err := b.CopyFrom("/proc/self/mem", "/copy"); err == nil {
		t.Error("expected the copy to fail")
	}
	if entries, err := b.ReadDir("/"); err != nil || len(entries) != 0 {
		t.Errorf("a failed copy left %d entries behind (%v), want neither the target nor a temporary file", len(entries), err)
	}
}
