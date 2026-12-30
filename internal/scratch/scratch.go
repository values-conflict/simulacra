// Package scratch is where the supervisor keeps what it makes on the host for one run: a directory of its own (simulacra-ID, in the temporary directory or in another), which the run takes away when it ends, and which the next supervisor to look takes away when the run did not end, because the supervisor was killed.
//
// A run that ends without its own cleanup leaves the directory and, for the mount backend of the tmpfs mounts, the mounts on it, which the kernel keeps until the container or the machine goes: a leak as big as what the guest had in its tmpfs.  What says that a supervisor is gone, with no process ID to be reused, is a lock: each holds an flock on a file in its directory, which the kernel drops when the process dies however it dies.
package scratch

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// Prefix begins the name of every directory that a supervisor makes for itself.
const Prefix = "simulacra-"

const (
	lockName = ".lock"
	// held is what a supervisor writes in its lock file once it has the lock, so that a lock file that has been made and not yet locked, which anyone could take, is not taken for one that a supervisor has let go.
	held = "held\n"
)

// Hold says that a supervisor is alive in dir, which it has made (with the mode 0700, as [os.MkdirTemp] does), for as long as it is: release lets go of the lock, as the end of the process does.  It is to be called before anything is put in dir.  What is held is the supervisor's own, and [Own] says so of it.
func Hold(dir string) (release func(), err error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	id, ok := idOf(info)
	if !ok { // coverage exception: a host that has no device and inode to name a directory by is not one that this runs on
		return nil, errors.New("no way to tell which directory " + dir + " is")
	}
	above, err := os.Stat(filepath.Join(dir, "..")) // the directory that it is in, whatever name dir is reached by
	if err != nil {                                 // coverage exception: it was made in that directory a moment ago
		return nil, err
	}
	aboveID, _ := idOf(above)
	f, err := os.OpenFile(filepath.Join(dir, lockName), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) // close-on-exec, so no guest has it
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { // coverage exception: the file is new, and no one else has its name
		f.Close() //nolint:errcheck // what could not be locked is not kept
		return nil, err
	}
	if _, err := f.WriteString(held); err != nil {
		f.Close() //nolint:errcheck // as above
		return nil, err
	}
	count(own, id, 1)
	count(holders, aboveID, 1)
	return sync.OnceFunc(func() {
		count(own, id, -1)
		count(holders, aboveID, -1)
		f.Close() //nolint:errcheck // nothing to do about it at the end
	}), nil
}

// fileID is what names a file for the kernel, whatever name it is reached by: its device and its inode.
type fileID struct{ dev, ino uint64 }

func idOf(info fs.FileInfo) (fileID, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, false
	}
	return fileID{uint64(st.Dev), uint64(st.Ino)}, true //nolint:unconvert // the types of the fields are not the same on every architecture
}

var (
	ownMu    sync.RWMutex
	own      = map[fileID]int{}      // the directories that this process holds, by how many holds each has
	holders  = map[fileID]int{}      // the directories that those are in, by how many of them each has
	expected = map[fileID]struct{}{} // the directories that one is yet to be made in
)

// count changes what m says of id by n, and forgets an id that has none.
func count(m map[fileID]int, id fileID, n int) {
	ownMu.Lock()
	defer ownMu.Unlock()
	if m[id] += n; m[id] <= 0 {
		delete(m, id)
	}
}

// Own says whether info is of a directory that this process holds, which is the supervisor's own and no guest's to see: it is known by the device and the inode, so that a name that goes through a link, or a mount of the same directory, is no way around it.
func Own(info fs.FileInfo) bool {
	id, ok := idOf(info)
	if !ok || !info.IsDir() {
		return false
	}
	ownMu.RLock()
	defer ownMu.RUnlock()
	return own[id] > 0
}

// Expect says that a supervisor of this process may make a directory in parent, and not yet have: [Holds] says it of parent from now on, so that what lists it never has to be told of the directory when it is made, and a listing that was begun before it was made is of a directory that the supervisor serves.
func Expect(parent string) {
	info, err := os.Stat(parent)
	if err != nil {
		return // nothing to make a directory in
	}
	if id, ok := idOf(info); ok && info.IsDir() {
		ownMu.Lock()
		expected[id] = struct{}{}
		ownMu.Unlock()
	}
}

// Holds says whether info is of a directory that has a directory of the supervisor's own in it, or may have (see [Expect]): a listing of it by the kernel is not the guest's, since the supervisor's own is not in the guest's view (see [Own]).
func Holds(info fs.FileInfo) bool {
	id, ok := idOf(info)
	if !ok || !info.IsDir() {
		return false
	}
	ownMu.RLock()
	defer ownMu.RUnlock()
	_, comes := expected[id]
	return comes || holders[id] > 0
}

// swept is the directories that this process has looked in, which it does once each: what a supervisor leaves is found by the next one to start, and a directory with a hundred thousand names in it is not read for each mount.
var swept sync.Map

// Sweep takes away what a supervisor that was killed left in parent: each directory simulacra-ID of the user's own whose lock is not held, with any mount on it (or below it) taken away first.  A directory that has no lock file, or has not been marked as held yet, is never taken: it is one of a supervisor that has not locked it, or one that nothing here made.  It does this once for each parent, whatever the number of calls.
func Sweep(parent string) {
	if _, done := swept.LoadOrStore(parent, true); done {
		return
	}
	sweep(parent, osHost())
}

// host is what the sweep asks of the host, which a test of it replaces.
type host struct {
	mounts  func() ([]string, error) // the mount points of this process's mount namespace
	unmount func(target string) error
}

func osHost() host {
	return host{
		mounts: func() ([]string, error) { return readMountPoints("/proc/self/mountinfo") },
		unmount: func(target string) error {
			// ISOLATION: unmount of a tmpfs that a supervisor which is gone mounted (the mount backend).
			// Checked against: the isolation invariant -- the mount table is shared, and only the mounts that a supervisor made are taken out of it.
			// Safe because: target is a mount point at or below a directory that the supervisor made for the purpose (simulacra-ID, mode 0700, the user's own), whose lock no supervisor holds, and MNT_DETACH leaves a mount that a file still holds to go when the last is closed.
			return unix.Unmount(target, unix.MNT_DETACH)
		},
	}
}

func sweep(parent string, h host) {
	entries, err := os.ReadDir(parent)
	if err != nil {
		slog.Debug("no sweep of what a supervisor that was killed left", "dir", parent, "err", err)
		return
	}
	// the mount points are named as the mount table has them, with no link in the way
	real := parent
	if r, err := filepath.EvalSymlinks(parent); err == nil {
		real = r
	}
	var table []string
	var tableRead bool
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), Prefix) || !e.IsDir() { // a link is not a directory here, and is not followed
			continue
		}
		dir := filepath.Join(parent, e.Name())
		if !ours(dir) {
			continue
		}
		lock, ok := gone(dir)
		if !ok {
			continue
		}
		if !tableRead {
			tableRead = true
			var err error
			if table, err = h.mounts(); err != nil {
				slog.Debug("the mount table cannot be read, so no mount is taken away", "err", err)
			}
		}
		unmounted := 0
		for _, m := range under(table, filepath.Join(real, e.Name())) {
			if err := h.unmount(m); err != nil {
				slog.Warn("a mount that a supervisor which was killed left cannot be taken away", "mount", m, "err", err)
				continue
			}
			unmounted++
		}
		err := RemoveTree(dir)
		lock.Close() //nolint:errcheck // the lock is let go with the file, which is gone
		if err != nil {
			slog.Warn("what a supervisor that was killed left cannot be taken away", "dir", dir, "err", err)
			continue
		}
		slog.Info("took away what a supervisor that was killed left", "dir", dir, "unmounted", unmounted)
	}
}

// ours says whether dir is a directory of the running user's own, with the mode that [os.MkdirTemp] gives: one that a supervisor made, and not another user's, or one that something else named so.
func ours(dir string) bool {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

// gone says whether the supervisor of dir is gone, which it is when dir has the lock file that a supervisor writes once it holds it and the lock can be taken; the lock is then this process's, until the file it is on is closed.
func gone(dir string) (lock *os.File, ok bool) {
	f, err := os.OpenFile(filepath.Join(dir, lockName), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, false
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { // held: EWOULDBLOCK, a supervisor that is there
		f.Close() //nolint:errcheck // nothing was done with it
		return nil, false
	}
	got, err := io.ReadAll(io.LimitReader(f, int64(len(held)+1)))
	if err != nil || !bytes.Equal(got, []byte(held)) {
		f.Close() //nolint:errcheck // as above
		return nil, false
	}
	return f, true
}

// under is the mount points that are dir, or are below it, the deepest first, which is the order that they are taken away in.
func under(table []string, dir string) []string {
	var out []string
	for _, m := range table {
		if m == dir || strings.HasPrefix(m, dir+"/") {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// readMountPoints reads the mount points that the mountinfo file at path lists.
func readMountPoints(path string) ([]string, error) {
	table, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return mountPoints(table), nil
}

// mountPoints reads the mount points from the text of a mountinfo file: the fifth field of each line, with the characters that it escapes (a space is \040) as they were.
func mountPoints(table []byte) []string {
	var out []string
	for line := range strings.SplitSeq(string(table), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		out = append(out, unescape(fields[4]))
	}
	return out
}

// unescape undoes the octal escapes (\040) that the kernel makes of the characters that would end a field of a mountinfo line.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// RemoveTree takes away a directory that the supervisor made, and all that a guest made in it, whatever modes the guest gave them (a directory that has none for its owner cannot be listed or emptied).
func RemoveTree(dir string) error {
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error { //nolint:errcheck // what cannot be walked is left to RemoveAll to say
		if d != nil && d.IsDir() {
			os.Chmod(p, 0o700) //nolint:errcheck // a directory of the host's own, which only a guest's mode has made unreadable
		}
		return nil
	})
	// ISOLATION: removal of a directory tree of the host's.
	// Checked against: the supervisor file access rule -- the path is one that the supervisor made (simulacra-ID, in a temporary directory), and what is below it a guest made.
	// Safe because: RemoveAll does not follow a symbolic link, so a link that a guest made in it is removed and not what it names, and the directory is the supervisor's, taken away at the end of the run that made it, or by the next supervisor when its own was killed.
	return os.RemoveAll(dir)
}
