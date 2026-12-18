//go:build linux

// The real FIFOs and sockets behind the FIFOs and sockets of an in-memory tree.  A FIFO or a unix socket is an object of the kernel, which an anonymous file of the supervisor's cannot be: so a guest's FIFO or socket in a tree is a node of the tree (what a stat, a listing and an unlink of it find) with a real one behind it, which is made in a directory of the supervisor's own and which the guest's kernel is given to open, bind, or connect to in place of the name the guest used.  The directory is made when the first is wanted, is the supervisor's alone (mode 0700), and goes with the supervisor, whatever the tree still holds; the file of each goes with its node.

package ptrace

import (
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"
)

// backingStore is where the real FIFOs and sockets are made.
type backingStore struct {
	mu   sync.Mutex
	dir  string
	next uint64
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
	if err := unix.Mkfifo(p, 0o600); err != nil {
		return "", err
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
