// Package vfs implements the virtual filesystem: the mount table (longest-prefix-match, newest-entry-wins), the overlay layer stack with Residual metadata overlaying, whiteout/opaque suppression, symlink resolution, the synthetic /dev (devtmpfs), and getdents64 merging.  /proc is the host's with the tasks of the reader's PID namespace in the place of the host's (phase 6, and more of it is synthetic as the phase goes on), and /sys and /sys/fs/cgroup are reserved here and pass through to the real kernel until phase 7.
package vfs

import (
	"path"
	"sync"
	"sync/atomic"

	"github.com/values-conflict/simulacra/internal/scratch"
	"github.com/values-conflict/simulacra/pkg/vfs/inode"
	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"github.com/values-conflict/simulacra/pkg/vfs/upper"
)

// FSType is a virtual filesystem type (the fstype string of a Mount entry).
type FSType string

const (
	FSTypeBind     FSType = "bind"
	FSTypeTmpfs    FSType = "tmpfs" // phase 3 (MemBackend); rejected at construction until then
	FSTypeDevtmpfs FSType = "devtmpfs"
	FSTypeDevpts   FSType = "devpts" // phase 6 (PTY allocation); mounted at /dev/pts by default
	FSTypeProc     FSType = "proc"   // synthetic from phase 6
	FSTypeSysfs    FSType = "sysfs"  // synthetic from phase 6
	FSTypeCgroup   FSType = "cgroup" // synthetic from phase 7
	FSTypeCgroup2  FSType = "cgroup2"
	FSTypeMqueue   FSType = "mqueue"
)

// SyntheticInoBase is the base of the reserved inode-number range for synthetic (supervisor-generated) entries.  Real layer files use their real host ino; synthetic entries allocate sequentially from here.  The range is below 2^32, so that a 32-bit program built without large-file support, whose `stat` and `readdir` say EOVERFLOW of an inode number that its `ino_t` cannot hold, can list and stat what is synthetic (every entry of /dev, say), as it can on a kernel whose devtmpfs numbers are small.
const SyntheticInoBase uint64 = 0xF000_0000

// Layer is one directory layer of a mount's read stack, in priority order (index 0 = topmost).  Writable marks the topmost writable overlay (the layer guest writes land in, phase 4); at most one layer per mount is writable, and it is always index 0 when present.
type Layer struct {
	Backend  *upper.DirBackend // the layer's host directory; nil for an in-memory layer
	Mem      *mem.Backend      // the layer's in-memory tree (phase 3); nil for a host directory
	Residual *inode.Residual   // nil = residual disabled for this layer (residual=off)
	Writable bool
}

// Mount is one entry in the virtual mount table.  Multiple Mount entries may share a Target (stacked mounts); the newest (highest ID) wins for path resolution.
type Mount struct {
	ID              uint64
	FSType          FSType
	Target          string // virtual path, "/"
	ReadOnly        bool
	NoSUID          bool
	NoExec          bool
	NoDev           bool
	SupervisorOwned bool // CLI-configured; guest umount() is rejected with EPERM

	// Layers: the read stack, top first.  For a plain bind mount this is a single entry; for an overlay it is upper (if any) + lowers, top first.
	Layers []Layer

	// DevFS is non-nil for FSTypeDevtmpfs mounts.  Shared across mount-namespace clones (do not deep-copy on unshare).
	DevFS *DevFS

	// ProcBelow is, for an FSTypeProc mount, where in the host's /proc the mount is the root of: "" for /proc itself (whose numbers are the guest's, and whose masked names are hidden), and the path of a directory that has a mount of its own ("/sys").
	ProcBelow string
}

// ResidualFor returns the residual of layer i (nil if that layer has none).
func (m *Mount) ResidualFor(i int) *inode.Residual {
	if i < 0 || i >= len(m.Layers) {
		return nil
	}
	return m.Layers[i].Residual
}

// WritableIndex returns the index of the mount's topmost writable layer, or -1 when it has none.
func (m *Mount) WritableIndex() int {
	for i := range m.Layers {
		if m.Layers[i].Writable {
			return i
		}
	}
	return -1
}

// DirNeedsMerge reports whether a resolved directory needs a supervisor-served getdents64 view, because the host's own listing of it would differ from the guest's: synthetic mounts; directories present in more than one layer, holding whiteouts, or holding a mount point; layer roots with a Residual file to hide; and a directory of the host that has a directory of the supervisor's own in it (or may, see [scratch.Expect]).
func (v *VirtualFS) DirNeedsMerge(r *Resolved) bool {
	if r.Synthetic || r.Mem != nil || r.ProcList { // a directory of an in-memory layer has no host directory to list, and the host's /proc lists the host's tasks
		return true
	}
	for _, m := range v.Mounts() {
		if m.Target != "/" && path.Dir(m.Target) == r.VPath {
			return true
		}
	}
	dirs := 0
	for _, l := range r.Mount.Layers {
		if info, err := l.lstat(r.Rel); err == nil && info.IsDir() {
			if l.Mem == nil && scratch.Holds(info) {
				return true // the host would list the supervisor's own directory, which is not in the guest's view
			}
			if !whitedOut(l, r.Rel) {
				dirs++
			}
		}
		if _, err := l.lstat("/" + ReservedFileName); r.Rel == "/" && err == nil {
			return true
		}
		if l.Residual == nil {
			continue
		}
		for name, rec := range l.Residual.Entries() {
			if rec.Whiteout && !rec.Opaque && name != "/" && path.Dir(name) == r.Rel {
				return true
			}
		}
	}
	return dirs > 1
}

// whitedOut reports whether l's Residual records a whiteout at rel.
func whitedOut(l Layer, rel string) bool {
	if l.Residual == nil {
		return false
	}
	rec := l.Residual.Get(rel)
	return rec != nil && rec.Whiteout
}

// Caps is what the VFS asks of the host's capabilities that the supervisor has (CAP_CHOWN, CAP_FOWNER and the like): whether the host's files can be given an owner, and are the supervisor's to change whoever's they are.
type Caps interface {
	Has(capability int) bool
}

// SetCaps tells the VFS what the supervisor has.
func (v *VirtualFS) SetCaps(c Caps) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.caps = c
}

// has reports whether the supervisor has the capability.
func (v *VirtualFS) has(capability int) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.caps != nil && v.caps.Has(capability)
}

// VirtualFS is the per-mount-namespace virtual filesystem: the ordered mount table plus per-Simulation counters.
type VirtualFS struct {
	mu     sync.RWMutex
	mounts []*Mount
	caps   Caps // nil: none

	nextMountID      uint64
	nextSyntheticIno atomic.Uint64

	// closers are what the supervisor made for the mounts it built, which the host keeps until it is told (a mount of a real tmpfs, a directory of the host's), and which Close undoes after the layers are closed, the last made first
	closers []func() error

	// stableSyntheticInos: synthetic ino numbers cached per (mount, name) so repeated stat/getdents calls agree -- key: mountID/name, value: uint64
	stableSyntheticInos sync.Map
}

// New creates an empty VirtualFS (no mounts).  The caller installs the initial table (typically a base bind at "/" and the default devtmpfs at /dev).
func New() *VirtualFS {
	v := &VirtualFS{}
	v.nextSyntheticIno.Store(SyntheticInoBase)
	return v
}

// AllocateSyntheticIno returns the next synthetic inode number (sequential from SyntheticInoBase).
func (v *VirtualFS) AllocateSyntheticIno() uint64 {
	return v.nextSyntheticIno.Add(1)
}

// stableSyntheticIno returns a deterministic synthetic ino for (mountID, name) for the life of the VFS (current is used when non-zero, e.g. a guest entry that stored one).
func (v *VirtualFS) stableSyntheticIno(mountID uint64, name string, current uint64) uint64 {
	if current != 0 {
		return current
	}
	key := itoa(mountID) + "/" + name
	if ino, ok := v.stableSyntheticInos.Load(key); ok {
		return ino.(uint64)
	}
	ino := v.AllocateSyntheticIno()
	v.stableSyntheticInos.Store(key, ino)
	return ino
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

// AddMount appends m to the table (newest position; it shadows any older entry at the same or less-specific Target per the resolution rules) and returns it with its ID assigned.
func (v *VirtualFS) AddMount(m *Mount) *Mount {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.nextMountID++
	m.ID = v.nextMountID
	v.mounts = append(v.mounts, m)
	return m
}

// Mounts returns a snapshot of the mount table in creation order (oldest first).
func (v *VirtualFS) Mounts() []*Mount {
	v.mu.RLock()
	defer v.mu.RUnlock()
	out := make([]*Mount, len(v.mounts))
	copy(out, v.mounts)
	return out
}

// ReplaceMount puts m in the table in the place of old, with old's ID, for a remount: a resolution that holds old goes on with it, and the next one finds m.  It reports whether old was in the table.
func (v *VirtualFS) ReplaceMount(old, m *Mount) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i, x := range v.mounts {
		if x == old {
			m.ID = old.ID
			v.mounts[i] = m
			return true
		}
	}
	return false
}

// RemoveMount deletes m from the table (guest umount path, phase 6+).
func (v *VirtualFS) RemoveMount(m *Mount) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i, x := range v.mounts {
		if x == m {
			v.mounts = append(v.mounts[:i], v.mounts[i+1:]...)
			return
		}
	}
}

// MountForPath finds the winning mount for p: the newest (highest ID) mount whose Target is a "/"-aligned prefix of p, preferring the longest Target (most specific).  Returns nil when no mount covers p (a misconfigured table; the base mount at "/" should always cover everything).
func (v *VirtualFS) MountForPath(p string) *Mount {
	v.mu.RLock()
	defer v.mu.RUnlock()
	var best *Mount
	bestLen := -1
	for _, m := range v.mounts {
		if !pathMatches(m.Target, p) {
			continue
		}
		l := len(m.Target)
		if l > bestLen || (l == bestLen && best != nil && m.ID > best.ID) {
			best = m
			bestLen = l
		}
	}
	return best
}

// pathMatches reports whether target t is "/"-aligned and covers p (t == "/" covers all; otherwise p == t or strings.HasPrefix(p, t+"/")).
func pathMatches(t, p string) bool {
	if t == "/" {
		return true
	}
	if p == t {
		return true
	}
	return len(p) > len(t) && p[:len(t)] == t && p[len(t)] == '/'
}

// pathWithin returns p relative to mount target t (t="/" -> p; t=/foo, p=/foo/bar -> "/bar").  Callers must ensure pathMatches(t, p).
func pathWithin(t, p string) string {
	if t == "/" {
		return p
	}
	rel := p[len(t):]
	if rel == "" {
		return "/"
	}
	return rel
}

// joinPaths joins a virtual base path and a relative name into an absolute virtual path ("a" + "b" = "/a/b", base "/" + "b" = "/b").  An empty or "/" name returns base.
func joinPaths(base, name string) string {
	if name == "" || name == "/" {
		return base
	}
	if base == "/" {
		return "/" + name
	}
	return base + "/" + name
}

// OnClose has f run when the VirtualFS is closed, after its layers are, and before what was added earlier: for what the supervisor made on the host for a mount, and has to take away.
func (v *VirtualFS) OnClose(f func() error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.closers = append(v.closers, f)
}

// Close releases all layer backends, and then undoes what was made for them ([VirtualFS.OnClose]), once.
func (v *VirtualFS) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	var first error
	for _, m := range v.mounts {
		for _, l := range m.Layers {
			if err := l.close(); err != nil && first == nil {
				first = err
			}
		}
	}
	closers := v.closers
	v.closers = nil
	for i := len(closers) - 1; i >= 0; i-- {
		if err := closers[i](); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// PathIsUnder reports whether the path p is the mount target t or below it.
func PathIsUnder(t, p string) bool { return pathMatches(t, p) }
