package simulation

import "sync"

// guest clone(2) and unshare(2) flag: the Linux ABI value, whatever the host
const cloneFS = 0x00000200 // CLONE_FS

// fsContext is what tasks share under CLONE_FS, as in the kernel's fs_struct: so far the working directory.  Threads normally do; so may separate processes.
type fsContext struct {
	mu  sync.RWMutex
	cwd string // virtual working directory (clean absolute virtual path); AT_FDCWD resolves against it
}

// inheritFS applies the kernel's rule for a new task made by parent, which depends on CLONE_FS alone.
func inheritFS(parent *Process, cloneFlags uint64) *fsContext {
	if cloneFlags&cloneFS != 0 {
		return parent.filesystem()
	}
	return &fsContext{cwd: parent.CWD()}
}

// filesystem returns the context p uses now.
func (p *Process) filesystem() *fsContext {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.fs
}

// unshareFS gives p a context of its own.
func (p *Process) unshareFS() {
	own := &fsContext{cwd: p.CWD()}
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

// SetCWD sets the task's virtual working directory (a clean absolute virtual path), for every task sharing it.
func (p *Process) SetCWD(v string) {
	f := p.filesystem()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cwd = v
}
