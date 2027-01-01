package vfs

import (
	"testing"

	"golang.org/x/sys/unix"
)

// What the mode bits refuse is overridden as the kernel does it: CAP_DAC_OVERRIDE overrides every bit of a directory and the read and write bits of a file (and the execute bit of one that has an execute bit for somebody), and CAP_DAC_READ_SEARCH a directory's read and search bits and a file's read bit, and neither writes a file that it may read or reads and writes it at once.  A caller with none has what the bits give.
func TestCapabilitiesOverrideTheModeBits(t *testing.T) {
	const override, search = uint64(1) << unix.CAP_DAC_OVERRIDE, uint64(1) << unix.CAP_DAC_READ_SEARCH
	const r, w, x = 0o444, 0o222, 0o111
	owned := func(mode uint32) *Resolved { return &Resolved{Mode: mode, UID: 1000, GID: 1000} }
	file, script, plain, dir := owned(unix.S_IFREG|0o600), owned(unix.S_IFREG|0o700), owned(unix.S_IFREG|0o600), owned(unix.S_IFDIR|0o700)

	for name, tt := range map[string]struct {
		caps uint64
		on   *Resolved
		want uint32
		ok   bool
	}{
		"nothing reads a file of another":                    {0, file, r, false},
		"nothing searches a directory of another":            {0, dir, x, false},
		"override reads":                                     {override, file, r, true},
		"override writes":                                    {override, file, w, true},
		"override reads and writes":                          {override, file, r | w, true},
		"override executes a file that somebody may execute": {override, script, x, true},
		"override does not execute a file that nobody may":   {override, plain, x, false},
		"override searches a directory":                      {override, dir, x, true},
		"override writes a directory":                        {override, dir, w, true},
		"search reads a file":                                {search, file, r, true},
		"search does not write a file":                       {search, file, w, false},
		"search does not read and write a file":              {search, file, r | w, false},
		"search does not execute a file":                     {search, script, x, false},
		"search reads a directory":                           {search, dir, r, true},
		"search searches a directory":                        {search, dir, x, true},
		"search does not write a directory":                  {search, dir, w, false},
		"search does not search and write a directory":       {search, dir, x | w, false},
		"both write a file":                                  {override | search, file, w, true},
	} {
		c := &Creds{EUID: 5, EGID: 5, Caps: tt.caps}
		if got := tt.on.HasAccessPerm(c, tt.want); got != tt.ok {
			t.Errorf("%s: %v, want %v", name, got, tt.ok)
		}
	}
	// the owner keeps what the bits give whatever the capabilities are
	if !file.HasAccessPerm(&Creds{EUID: 1000, EGID: 1000}, r|w) {
		t.Error("the owner is refused what its own bits give")
	}
	if (&Creds{Caps: 1 << 3}).Capable(-1) || (&Creds{Caps: 1 << 3}).Capable(64) || !(&Creds{Caps: 1 << 3}).Capable(3) {
		t.Error("Capable disagrees with the set")
	}
}
