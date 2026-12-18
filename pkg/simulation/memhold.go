package simulation

import (
	"sync/atomic"

	"github.com/values-conflict/simulacra/pkg/vfs"
	"github.com/values-conflict/simulacra/pkg/vfs/mem"
)

// MemHold is the supervisor's hold on a file of an in-memory tree that a guest has a descriptor of: the open handle, kept for as long as some descriptor of the guest's has the file, so that it is there to be asked about, and to be changed, by that descriptor, whatever its name has become (none, once it is unlinked; another, once it is renamed), and so that it counts against the tree's size limit until the last descriptor is closed, as a tmpfs's file does.  The descriptors that a dup, a fork, or a shared table makes of one are the one hold, with a count of them.
type MemHold struct {
	// Tree is the tree the file is of, and Mount and Layer the mount that has the tree as a layer and its index there (for the flags of the mount).
	Tree  *mem.Backend
	Mount *vfs.Mount
	Layer int

	h    *mem.Handle
	refs atomic.Int32
}

// NewMemHold takes the handle of a file of tree into a hold with one descriptor's reference.
func NewMemHold(h *mem.Handle, tree *mem.Backend, m *vfs.Mount, layer int) *MemHold {
	hold := &MemHold{Tree: tree, Mount: m, Layer: layer, h: h}
	hold.refs.Store(1)
	return hold
}

// Handle is the open file.  It answers EBADF once the last descriptor has been closed.
func (m *MemHold) Handle() *mem.Handle { return m.h }

// retain counts another descriptor of the file.  It does nothing for no hold.
func (m *MemHold) retain() {
	if m != nil {
		m.refs.Add(1)
	}
}

// Release counts one descriptor less, and lets go of the file when there is none left.  It does nothing for no hold.
func (m *MemHold) Release() {
	if m != nil && m.refs.Add(-1) == 0 {
		m.h.Close() //nolint:errcheck // there is nothing to do about it
	}
}
