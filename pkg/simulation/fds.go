package simulation

// Operations on a process's descriptor table, which keep the reference counts of what its entries refer to: directory listing cursors, and holds on the files of in-memory trees.

// ReleaseEntry lets go of what the descriptor of e refers to, which is to say that it is gone.
func (s *Simulation) ReleaseEntry(e FDEntry) {
	s.ReleaseDirCursor(e.DirCursorKey)
	e.Hold.Release()
}

// CloseFD forgets the descriptor fd.
func (s *Simulation) CloseFD(p *Process, fd VirtualFD) {
	if e, ok := p.GetFD(fd); ok {
		s.ReleaseEntry(e)
		p.DeleteFD(fd)
	}
}

// CloseFDRange forgets every descriptor from first to last inclusive.
func (s *Simulation) CloseFDRange(p *Process, first, last uint32) {
	for _, fd := range p.fds.numbers() {
		if uint32(fd) >= first && uint32(fd) <= last {
			s.CloseFD(p, fd)
		}
	}
}

// PruneFDs forgets the descriptors for which open returns false.
func (s *Simulation) PruneFDs(p *Process, open func(VirtualFD) bool) {
	for _, fd := range p.fds.numbers() {
		if !open(fd) {
			s.CloseFD(p, fd)
		}
	}
}

// CopyFD records that dst now refers to what src does, as after a successful dup.  An untracked src leaves dst untracked too.
func (s *Simulation) CopyFD(p *Process, src, dst VirtualFD) {
	if src == dst {
		return
	}
	e, ok := p.GetFD(src)
	if ok && e.DirCursorKey != 0 && !s.DirCursorRef(e.DirCursorKey) {
		e.DirCursorKey = 0
	}
	if ok {
		e.Hold.retain()
	}
	s.CloseFD(p, dst)
	if ok {
		e.HostFD = int(dst)
		p.SetFD(dst, e)
	}
}

// UnshareFDs gives p a table of its own if it shares one, as execve and CLOSE_RANGE_UNSHARE do.
func (s *Simulation) UnshareFDs(p *Process) {
	if own := p.fds.unshare(); own != p.fds {
		p.fds = own
		for _, key := range own.cursorKeys() {
			s.DirCursorRef(key)
		}
		for _, hold := range own.holds() {
			hold.retain()
		}
	}
}

// ReleaseFDs gives up p's use of its table when the task exits.  The last user releases what the table refers to.
func (s *Simulation) ReleaseFDs(p *Process) {
	if p.fds.drop() {
		for _, key := range p.fds.cursorKeys() {
			s.ReleaseDirCursor(key)
		}
		for _, hold := range p.fds.holds() {
			hold.Release()
		}
	}
}

// numbers returns the tracked descriptors.
func (t *virtualFDTable) numbers() []VirtualFD {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]VirtualFD, 0, len(t.entries))
	for fd := range t.entries {
		out = append(out, fd)
	}
	return out
}

// unshare returns t if it has a single user, and otherwise gives up one use of it for a copy.
func (t *virtualFDTable) unshare() *virtualFDTable {
	t.mu.Lock()
	shared := t.refCount > 1
	if shared {
		t.refCount--
	}
	t.mu.Unlock()
	if !shared {
		return t
	}
	return t.clone()
}

// drop gives up one use of t, reporting whether it was the last.
func (t *virtualFDTable) drop() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.refCount--
	return t.refCount == 0
}
