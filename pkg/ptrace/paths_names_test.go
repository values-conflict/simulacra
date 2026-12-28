//go:build linux

package ptrace

import (
	"syscall"
	"testing"
	"time"
)

func TestPathsJoinVPath(t *testing.T) {
	for _, tt := range []struct{ base, name, want string }{
		{"/usr/bin", "env", "/usr/bin/env"},
		{"/", "env", "/env"},
		{"", "env", "/env"},
		{"/usr/bin", "/etc/passwd", "/etc/passwd"},
		{"/usr/bin", "../lib", "/usr/bin/../lib"}, // for the resolution to apply, once it has followed what links there are
		{"/usr/bin", "", "/usr/bin"},              // a program that is run by an empty name is looked for in each directory of the path
	} {
		if got := joinVPath(tt.base, tt.name); got != tt.want {
			t.Errorf("joinVPath(%q, %q) = %q, want %q", tt.base, tt.name, got, tt.want)
		}
	}
}

// What the times of utimensat ask for is as the kernel has it: a time that is chosen is the owner's to set, and the time now (UTIME_NOW, as when no times are given) is anyone's who may write the file, whether it is for both times or for one that the other is not changed with.
func TestPathsTimesThatAreNow(t *testing.T) {
	v, b := tmpfsVFS(t, false)
	owner, group, stranger := creds(1000, 1000), creds(3000, 2000, 2000), creds(4000, 4000)
	mustFile(t, b, "/f", 0o664, 1000, 2000)
	at := time.Unix(50, 0)
	now := func(times []*time.Time, omit [2]bool) layerOp {
		return layerOp{kind: opUtimens, path: "/mnt/f", follow: true, times: times, omit: omit}
	}
	do(t, v, group, now([]*time.Time{nil, nil}, [2]bool{}), 0)                 // both are the time now
	do(t, v, group, now([]*time.Time{nil, nil}, [2]bool{true, false}), 0)      // one is, and the other is let be
	do(t, v, group, now([]*time.Time{nil, &at}, [2]bool{}), syscall.EPERM)     // one is, and the other is a time that is chosen
	do(t, v, stranger, now([]*time.Time{nil, nil}, [2]bool{}), syscall.EACCES) // no right to write the file
	do(t, v, stranger, now([]*time.Time{nil, nil}, [2]bool{true, false}), syscall.EACCES)
	do(t, v, stranger, now([]*time.Time{nil, nil}, [2]bool{true, true}), 0) // nothing is asked of the file, so nothing is refused
	do(t, v, owner, now([]*time.Time{nil, &at}, [2]bool{}), 0)
	if info, _ := b.Lstat("/f"); !info.Mtime.Equal(at) || info.Atime.Equal(at) || time.Since(info.Atime) > time.Minute {
		t.Errorf("times %v, %v: want the access time now and the modification time chosen", info.Atime, info.Mtime)
	}
}
