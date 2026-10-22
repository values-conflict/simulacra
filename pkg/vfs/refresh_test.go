package vfs

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// the guest sees what the Residual file says now: an edit made to it while the simulation runs shows in the next stat and the next listing, and a file that goes bad leaves the last good answers in place
func TestResolveFollowsTheResidualFile(t *testing.T) {
	lowerDir := t.TempDir()
	layerTree(t, lowerDir)
	tv := buildTestVFS(t, lowerDir, "", map[string]map[string]any{"/file1": {"uid": 555}}, nil)
	resPath := filepath.Join(lowerDir, ".simulacra-residual.json")

	uid := func() uint32 {
		t.Helper()
		r, err := tv.V.Resolve("/file1", ResolveOpts{Follow: true})
		if err != nil {
			t.Fatal(err)
		}
		return r.UID
	}
	listed := func(name string) bool {
		t.Helper()
		ents, err := tv.V.ReadDirMerged("/", rootCreds)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			if e.Name == name {
				return true
			}
		}
		return false
	}
	replace := func(content string) {
		t.Helper()
		tmp := resPath + ".new"
		if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, resPath); err != nil {
			t.Fatal(err)
		}
	}

	if got := uid(); got != 555 || !listed("hidden") {
		t.Fatalf("to begin with: /file1 uid = %d, hidden listed = %v; want 555, true", got, listed("hidden"))
	}

	replace(`{"version":1,"/file1":{"uid":777},"/hidden":{"whiteout":true}}`)
	if got := uid(); got != 777 {
		t.Errorf("/file1 uid = %d after the file changed, want 777", got)
	}
	if _, err := tv.V.Resolve("/hidden", ResolveOpts{Follow: true}); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("Resolve(/hidden) = %v, want ENOENT from the whiteout that appeared", err)
	}
	if listed("hidden") {
		t.Error("hidden is still listed")
	}

	replace(`{"version":1,"/file1":{"uid":8`) // corrupt: the last good answers stand
	if got := uid(); got != 777 || listed("hidden") {
		t.Errorf("with a corrupt file: /file1 uid = %d, hidden listed = %v; want the last good 777, false", got, listed("hidden"))
	}

	replace(`{"version":1,"/file1":{"uid":9}}`) // and the repair is adopted
	if got := uid(); got != 9 || !listed("hidden") {
		t.Errorf("once repaired: /file1 uid = %d, hidden listed = %v; want 9, true", got, listed("hidden"))
	}
}
