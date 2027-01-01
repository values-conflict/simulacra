package simulation

import "sync"

// guest clone(2) and unshare(2) flag: the Linux ABI value, whatever the host
const cloneFS = 0x00000200 // CLONE_FS

// fsContext is what tasks share under CLONE_FS, as in the kernel's fs_struct: the working directory and the root directory.  Threads normally do; so may separate processes.
type fsContext struct {
	mu   sync.RWMutex
	cwd  string // virtual working directory (clean absolute virtual path); AT_FDCWD resolves against it
	root string // the directory that "/" is for the task, as a virtual path ("" is "/"): where chroot(2) has put it
}

// inheritFS applies the kernel's rule for a new task made by parent, which depends on CLONE_FS alone.
func inheritFS(parent *Process, cloneFlags uint64) *fsContext {
	if cloneFlags&cloneFS != 0 {
		return parent.filesystem()
	}
	return &fsContext{cwd: parent.CWD(), root: parent.Root()}
}

// filesystem returns the context p uses now.
func (p *Process) filesystem() *fsContext {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.fs
}

// unshareFS gives p a context of its own.
func (p *Process) unshareFS() {
	own := &fsContext{cwd: p.CWD(), root: p.Root()}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fs = own
}

// CWD returns the task's virtual working directory.
func (p *Process) CWD() string {
	f := p.filesystem()
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.cwd
}

// SeenFromRoot is the virtual path p as a task whose root directory is root sees it: from the root, or as unreachable, which is what the kernel says of a directory that is not under it.
func SeenFromRoot(root, p string) string {
	switch {
	case root == "/":
		return p
	case p == root:
		return "/"
	case len(p) > len(root) && p[:len(root)] == root && p[len(root)] == '/':
		return p[len(root):]
	}
	return "(unreachable)" + p
}

// Root returns the task's root directory as a virtual path: "/" unless chroot(2) has moved it.
func (p *Process) Root() string {
	f := p.filesystem()
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.root == "" {
		return "/"
	}
	return f.root
}

// SetRoot sets the task's root directory (a clean absolute virtual path), for every task sharing it.
func (p *Process) SetRoot(v string) {
	f := p.filesystem()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.root = v
}

// SetCWD sets the task's virtual working directory (a clean absolute virtual path), for every task sharing it.
func (p *Process) SetCWD(v string) {
	f := p.filesystem()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cwd = v
}
