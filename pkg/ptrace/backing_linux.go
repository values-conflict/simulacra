//go:build linux

// The real FIFOs and sockets behind the FIFOs and sockets of an in-memory tree.  A FIFO or a unix socket is an object of the kernel, which an anonymous file of the supervisor's cannot be: so a guest's FIFO or socket in a tree is a node of the tree (what a stat, a listing and an unlink of it find) with a real one behind it, which is made in a directory of the supervisor's own and which the guest's kernel is given to open, bind, or connect to in place of the name the guest used.  The directory is made when the first is wanted, is the supervisor's alone (mode 0700), and goes with the supervisor, whatever the tree still holds; the file of each goes with its node.

package ptrace

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// backingStore is where the real FIFOs and sockets are made, and the copies of the programs of a tree that the kernel is to run.
type backingStore struct {
	mu       sync.Mutex
	dir      string
	next     uint64
	programs map[programKey]program
	names    map[string]string // the name a guest bound each real socket by, by the real one's path
}

// programKey is which file of which tree a copy is of, and program the copy and the version of the file it has.
type (
	programKey struct {
		tree *mem.Backend
		ino  uint64
	}
	program struct {
		path  string
		size  int64
		mtime time.Time
	}
)

// name records that the real socket at host is the one the guest bound by name, which is what it is to be told its address is.
func (b *backingStore) name(host, name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.names == nil {
		b.names = map[string]string{}
	}
	b.names[host] = name
}

// virtual is the name the guest bound the real socket at the host path by.  A path that has been cut short (a guest's buffer was too small for it) is the one it is the beginning of, if there is exactly one: with several that begin so (the beginning is the same directory for all of them) it is not known which, and ambiguous says so.
func (b *backingStore) virtual(host string, truncated bool) (name string, found, ambiguous bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if name, ok := b.names[host]; ok {
		return name, true, false
	}
	if truncated {
		matches := 0
		for real, n := range b.names {
			if len(real) > len(host) && real[:len(host)] == host {
				name, matches = n, matches+1
			}
		}
		switch matches {
		case 0:
		case 1:
			return name, true, false
		default:
			return "", false, true
		}
	}
	return "", false, false
}

// path is a new, short host path in the store (a unix socket address holds 107 bytes), in a directory that is made if this is the first.
func (b *backingStore) path() (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.dir == "" {
		// ISOLATION: a directory of the supervisor's own, made in the host's temporary directory.
		// Checked against: the supervisor file access rule -- nothing of the guest's choosing is in the path.
		// Safe because: it is made with mode 0700 by the supervisor's user, which is the guest's too, and holds only what the supervisor made in it; it is removed when the supervisor ends.
		dir, err := os.MkdirTemp("", "simulacra-")
		if err != nil {
			return "", err
		}
		b.dir = dir
	}
	b.next++
	return filepath.Join(b.dir, "n"+strconv.FormatUint(b.next, 36)), nil
}

// fifo makes a real FIFO in the store and returns its host path.
func (b *backingStore) fifo() (string, error) {
	p, err := b.path()
	if err != nil {
		return "", err
	}
	// ISOLATION: mkfifo of a name the supervisor chose, in its own directory.
	// Checked against: the supervisor file access rule -- the name is the store's own counter, not the guest's.
	// Safe because: a FIFO holds no data, and it is only opened by a guest that the tree's permissions let open it.
	if err := unix.Mkfifo(p, 0o600); err != nil { // coverage exception: a name the store just made is free, so only the disk can fail it
		return "", err
	}
	return p, nil
}

// program is the host path of a file with what the regular file at rel of tree holds, for the kernel to run: a file of a tree is an anonymous file of the supervisor's, which the guest's kernel has no path to (the supervisor's descriptors are not open to it), so what a guest runs that it made, a program it built or a script it wrote, is run from a copy.  The copy is made once for each version of the file (its size and time of modification are what say which) and the one it replaces is removed, which a program that runs from it is not troubled by.
func (b *backingStore) program(tree *mem.Backend, rel string) (string, error) {
	info, err := tree.Lstat(rel)
	if err != nil {
		return "", err
	}
	key := programKey{tree, info.Ino}
	b.mu.Lock()
	old, had := b.programs[key]
	b.mu.Unlock()
	if had && old.size == info.Size && old.mtime.Equal(info.Mtime) {
		return old.path, nil
	}
	h, err := tree.Open(rel)
	if err != nil {
		return "", err
	}
	defer h.Close() //nolint:errcheck // it only read
	p, err := b.path()
	if err != nil {
		return "", err
	}
	// ISOLATION: a file of the supervisor's own private directory, made to hold what a program of an in-memory tree is, which the kernel can run and a memory file cannot be.
	// Checked against: the supervisor file access rule -- the name is the store's own counter, and what is copied into it is a file of the tree that the guest was allowed to run.
	// Safe because: it is made with mode 0700 in a directory of mode 0700 that holds only what the supervisor made, and it goes with the supervisor, which removes the directory.
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil { // coverage exception: as for the FIFO's
		return "", err
	}
	buf := make([]byte, 128<<10)
	for off := int64(0); ; {
		n, rerr := h.ReadAt(buf, off)
		if _, werr := f.Write(buf[:n]); werr != nil { // coverage exception: a full disk, which no test is to fill
			f.Close()    //nolint:errcheck // the copy failed
			os.Remove(p) //nolint:errcheck // and is not left
			return "", werr
		}
		off += int64(n)
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil { // coverage exception: the anonymous file of a tree does not fail to be read
			f.Close()    //nolint:errcheck
			os.Remove(p) //nolint:errcheck
			return "", rerr
		}
	}
	if err := f.Close(); err != nil { // coverage exception: a close of a file written with no error
		os.Remove(p) //nolint:errcheck
		return "", err
	}
	b.mu.Lock()
	if b.programs == nil {
		b.programs = map[programKey]program{}
	}
	b.programs[key] = program{p, info.Size, info.Mtime}
	b.mu.Unlock()
	if had {
		os.Remove(old.path) //nolint:errcheck // the version it replaces
	}
	return p, nil
}

// close removes the store, and everything left in it.
func (b *backingStore) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.dir != "" {
		// ISOLATION: removal of the supervisor's own directory, by the name it made it with.
		// Checked against: the supervisor file access rule -- the path is the one the store made, not a guest's.
		// Safe because: it is a directory this supervisor made, and holds only what it made.
		os.RemoveAll(b.dir) //nolint:errcheck // there is nothing to do about it
		b.dir = ""
	}
}
