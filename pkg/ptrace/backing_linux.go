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

	"github.com/values-conflict/simulacra/internal/scratch"
	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"golang.org/x/sys/unix"
)

// backingStore is where the real FIFOs and sockets are made, and the copies of the programs of a tree that the kernel is to run.
type backingStore struct {
	mu      sync.Mutex
	dir     string
	release func() // lets go of the lock that says to a later supervisor that this one is alive in dir
	next    uint64
	names   map[string]string // the name a guest bound each real socket by, by the real one's path

	// programsMu is held while a copy is looked for or made, and while a description of one is opened, so that the copy a changed file replaces is never closed from under a description being opened of it.
	programsMu sync.Mutex
	programs   map[programKey]program
	noMemory   bool // the host does not let a file of memory be run, which a first try found out
}

// programKey is which file of which tree a copy is of, and in which of its two forms (a file of memory, or one of the store's directory), and program the copy and the version of the file it has.
type (
	programKey struct {
		tree *mem.Backend
		ino  uint64
		disk bool
	}
	program struct {
		fd    int    // the sealed file of memory, when the copy is that
		path  string // the file of the store's directory, when it is that
		size  int64
		mtime time.Time
	}
)

// errNoMemoryPrograms says that a program cannot be run from memory on this host: it will not make, or give the supervisor a description of, a memory file that may be run (vm.memfd_noexec, a kernel without memfd_create, a /proc that is not mounted).
var errNoMemoryPrograms = errors.New("this host does not run programs from memory")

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
		scratch.Sweep(os.TempDir())
		dir, err := os.MkdirTemp("", scratch.Prefix)
		if err != nil {
			return "", err
		}
		release, err := scratch.Hold(dir)
		if err != nil {
			scratch.RemoveTree(dir) //nolint:errcheck // what could not be locked is not kept
			return "", err
		}
		b.dir, b.release = dir, release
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

// program is what the kernel is to run for the regular file at rel of tree.  A file of a tree is an anonymous file of the supervisor's, which the guest's kernel has no path to (the supervisor's descriptors are not open to it), so what a guest runs that it made, a program it built or a script it wrote, is run from a copy.
//
// The copy is a sealed file of memory (which nothing can write again), and the guest's kernel is given a description of it to run, so that nothing of the program is on the host's disk and what the program is cannot change under a process that runs it (the file of the tree can, since it is the guest's to write: a real file that is run cannot be written, ETXTBSY, and a copy no one can write is as safe).  file is a description of it, for the caller to close, and host is where the supervisor itself reads that by (the path of its own descriptor, which is never the guest's kernel's to be given: it would name the guest's own).  Where the host will not run a file of memory (vm.memfd_noexec=2), or the caller asks for a name (disk), the copy is a file of the store's directory instead, which host is the path of, and file is nil.
//
// The copy is made once for each version of the file (its size and time of modification are what say which) and the one it replaces is dropped, which a program that runs from it is not troubled by.
func (b *backingStore) program(tree *mem.Backend, rel string, disk bool) (host string, file *os.File, err error) {
	info, err := tree.Lstat(rel)
	if err != nil {
		return "", nil, err
	}
	b.programsMu.Lock()
	defer b.programsMu.Unlock()
	if !disk && !b.noMemory {
		host, file, err = b.memoryProgram(tree, rel, info)
		if !errors.Is(err, errNoMemoryPrograms) {
			return host, file, err
		}
		b.noMemory = true
	}
	host, err = b.diskProgram(tree, rel, info)
	return host, nil, err
}

// memoryProgram is program in memory.  The lock is held.
func (b *backingStore) memoryProgram(tree *mem.Backend, rel string, info mem.Info) (string, *os.File, error) {
	key := programKey{tree, info.Ino, false}
	cur, had := b.programs[key]
	if !had || cur.size != info.Size || !cur.mtime.Equal(info.Mtime) {
		h, err := tree.Open(rel)
		if err != nil {
			return "", nil, err
		}
		defer h.Close() //nolint:errcheck // it only read
		// ISOLATION: a file of memory, made to hold what a program of an in-memory tree is, which the kernel can run and the tree's own file cannot be.
		// Checked against: the supervisor file access rule -- it has no name, is of the supervisor's own, and what is copied into it is a file of the tree that the guest was allowed to run.
		// Safe because: it is made close-on-exec and is never given to a guest but as a read-only description, and it is sealed against every change, so that no description of it can write it.
		fd, err := unix.MemfdCreate("simulacra-program", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_EXEC)
		if errors.Is(err, unix.EINVAL) { // a kernel before 6.3 does not know MFD_EXEC, and runs every memory file
			fd, err = unix.MemfdCreate("simulacra-program", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
		}
		switch {
		case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM), errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EINVAL):
			return "", nil, errNoMemoryPrograms
		case err != nil: // coverage exception: the kernel is out of memory or of descriptors
			return "", nil, err
		}
		if err := copyFile(fdWriter(fd), h); err != nil { // coverage exception: as for a copy on disk
			unix.Close(fd) //nolint:errcheck // it was not made
			return "", nil, err
		}
		// ISOLATION: seals on the supervisor's own file of memory.
		// Checked against: the supervisor file access rule -- the descriptor is the one made above.
		// Safe because: sealing only takes away what could be done to the file.
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE); err != nil { // coverage exception: a memory file that allows sealing can be sealed
			unix.Close(fd) //nolint:errcheck
			return "", nil, err
		}
		if had {
			unix.Close(cur.fd) //nolint:errcheck // the version it replaces: what runs from it has its own description
		}
		if b.programs == nil {
			b.programs = map[programKey]program{}
		}
		cur = program{fd: fd, size: info.Size, mtime: info.Mtime}
		b.programs[key] = cur
	}
	// ISOLATION: open of the supervisor's own descriptor through its own /proc, for a description that can only read.
	// Checked against: the supervisor file access rule -- the file is the sealed memory file of the program, which the guest was allowed to run.
	// Safe because: it is opened read-only, and the supervisor opens only its own descriptors this way (which the supervisor's being non-dumpable does not keep it from).
	fd, err := unix.Open("/proc/self/fd/"+strconv.Itoa(cur.fd), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
		return "", nil, errNoMemoryPrograms // no /proc to open it by
	case err != nil: // coverage exception: out of descriptors
		return "", nil, err
	}
	return "/proc/self/fd/" + strconv.Itoa(fd), os.NewFile(uintptr(fd), "program"), nil
}

// fdWriter writes to a descriptor that no os.File owns, which would close it when it was collected.
type fdWriter int

func (w fdWriter) Write(p []byte) (int, error) { return unix.Write(int(w), p) }

// copyFile writes everything in the file h of a tree to w.
func copyFile(w io.Writer, h *mem.Handle) error {
	buf := make([]byte, 128<<10)
	for off := int64(0); ; {
		n, rerr := h.ReadAt(buf, off)
		if _, werr := w.Write(buf[:n]); werr != nil { // coverage exception: a full disk, which no test is to fill
			return werr
		}
		off += int64(n)
		if errors.Is(rerr, io.EOF) {
			return nil
		}
		if rerr != nil { // coverage exception: the anonymous file of a tree does not fail to be read
			return rerr
		}
	}
}

// diskProgram is program in the store's directory.  The lock is held.
func (b *backingStore) diskProgram(tree *mem.Backend, rel string, info mem.Info) (string, error) {
	key := programKey{tree, info.Ino, true}
	old, had := b.programs[key]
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
	if err := copyFile(f, h); err != nil { // coverage exception: as above
		f.Close()    //nolint:errcheck // the copy failed
		os.Remove(p) //nolint:errcheck // and is not left
		return "", err
	}
	if err := f.Close(); err != nil { // coverage exception: a close of a file written with no error
		os.Remove(p) //nolint:errcheck
		return "", err
	}
	if b.programs == nil {
		b.programs = map[programKey]program{}
	}
	b.programs[key] = program{path: p, size: info.Size, mtime: info.Mtime}
	if had {
		os.Remove(old.path) //nolint:errcheck // the version it replaces
	}
	return p, nil
}

// close removes the store, and everything left in it.
func (b *backingStore) close() {
	b.programsMu.Lock()
	for key, p := range b.programs {
		if !key.disk {
			unix.Close(p.fd) //nolint:errcheck // the supervisor's own descriptor, at the end
		}
	}
	b.programs = nil
	b.programsMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.dir != "" {
		// ISOLATION: removal of the supervisor's own directory, by the name it made it with.
		// Checked against: the supervisor file access rule -- the path is the one the store made, not a guest's.
		// Safe because: it is a directory this supervisor made, and holds only what it made.
		os.RemoveAll(b.dir) //nolint:errcheck // there is nothing to do about it
		b.release()
		b.dir, b.release = "", nil
	}
}
