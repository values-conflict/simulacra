//go:build linux

package ptrace

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A descriptor is told by what /proc says of it, and one that is not open, or is not of the kind that a call takes, is none of that kind: the call is the kernel's to refuse.
func TestDescriptorLink(t *testing.T) {
	pid := os.Getpid()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(pair[0]); unix.Close(pair[1]) })
	watcher, err := unix.InotifyInit1(unix.IN_CLOEXEC)
	if err != nil {
		t.Skipf("no inotify: %v", err)
	}
	t.Cleanup(func() { unix.Close(watcher) })
	file, err := os.CreateTemp(t.TempDir(), "file")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	closed, err := unix.Open(os.DevNull, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	unix.Close(closed)

	tests := []struct {
		name         string
		fd           uintptr
		inotify      bool
		socket       bool
		linkContains string
	}{
		{"a socket", uintptr(pair[0]), false, true, "socket:["},
		{"an inotify instance", uintptr(watcher), true, false, "anon_inode:inotify"},
		{"a file", file.Fd(), false, false, file.Name()},
		{"a descriptor that is closed", uintptr(closed), false, false, ""},
		{"one that was never open", 99999, false, false, ""},
		{"-1, as a 64-bit register holds it", ^uintptr(0), false, false, ""},
		{"-1, as a 32-bit one does, in the low half of a wider register", uintptr(uint32(1<<32 - 1)), false, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			link := descriptorLink(pid, tt.fd)
			if tt.linkContains == "" && link != "" || tt.linkContains != "" && !strings.Contains(link, tt.linkContains) {
				t.Errorf("descriptorLink = %q, want one with %q", link, tt.linkContains)
			}
			if got := isSocket(pid, tt.fd); got != tt.socket {
				t.Errorf("isSocket = %t, want %t", got, tt.socket)
			}
			if got := link == "anon_inode:inotify"; got != tt.inotify {
				t.Errorf("an inotify instance = %t, want %t (link %q)", got, tt.inotify, link)
			}
		})
	}
	if descriptorLink(1<<30, uintptr(pair[0])) != "" {
		t.Error("a descriptor of a process that is not there has a link")
	}
}
