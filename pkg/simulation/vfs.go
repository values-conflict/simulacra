package simulation

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/values-conflict/simulacra/pkg/vfs"
	"github.com/values-conflict/simulacra/pkg/vfs/inode"
	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"github.com/values-conflict/simulacra/pkg/vfs/upper"
	"golang.org/x/sys/unix"
)

// BuildVFS constructs the per-Simulation virtual filesystem from cfg.Mounts:
//
//   - bind and tmpfs mounts; other types are a startup error.  A tmpfs is kept in the first backend that the host allows and that can hold what it asks for ([TmpfsBackend], tmpfsbackend.go): the kernel's own tmpfs, mounted for it, or a directory on a tmpfs of the host's (each a directory layer with its Residual, as a bind mount's is), or an in-memory layer (pkg/vfs/mem), which has no host source and no Residual (its metadata is in its inodes)
//   - the single non-overlay mount per destination is the base layer; ,overlay mounts stack on top (declaration order = layer order, last = topmost)
//   - when no non-overlay dst=/ mount exists, an implicit type=bind,src=/,dst=/ passthrough base is added
//   - Config.InMemory is a tmpfs overlay at / above every other layer, wherever in cfg.Mounts the others are declared
//   - a synthetic devtmpfs is mounted at /dev unconditionally (layer-1 synthetic; guest-visible even when no layer carries a /dev entry)
//
// Each bind layer loads its Residual from <src>/.simulacra-residual.json when present; absent files load as in-memory Residuals (no persistence target).
func BuildVFS(cfg Config) (*vfs.VirtualFS, error) {
	return buildVFS(cfg, runtimeCaps(cfg), osBackendHost())
}

// runtimeCaps is what the supervisor has of the host's capabilities: what the host says, unless the config gives it in place of that.
func runtimeCaps(cfg Config) RuntimeCaps {
	if cfg.ForceCaps != nil {
		return *cfg.ForceCaps
	}
	return DetectRuntimeCaps()
}

func buildVFS(cfg Config, caps RuntimeCaps, host backendHost) (*vfs.VirtualFS, error) {
	v := vfs.New()
	v.SetCaps(caps)
	backing, err := newTmpfsBacking(cfg, caps, v, host)
	if err != nil {
		return nil, err
	}

	mounts := cfg.Mounts
	if cfg.InMemory {
		mounts = append(slices.Clone(mounts), TmpfsMount("/").AsOverlay())
	}

	type dstMounts struct {
		base     *MountSpec
		overlays []*MountSpec
	}
	byDst := map[string]*dstMounts{}
	hasBaseRoot := false

	for i := range mounts {
		ms := &mounts[i]
		if ms.Type != "bind" && ms.Type != "tmpfs" {
			return nil, fmt.Errorf("mount type %q is not implemented", ms.Type)
		}
		if err := checkMountOptions(ms); err != nil {
			return nil, err
		}
		d, ok := byDst[ms.Destination]
		if !ok {
			d = &dstMounts{}
			byDst[ms.Destination] = d
		}
		if ms.Overlay {
			d.overlays = append(d.overlays, ms)
		} else {
			if d.base != nil {
				return nil, fmt.Errorf("duplicate base mount at %s: only one non-overlay mount is allowed per destination; declare the additional mount as an overlay", ms.Destination)
			}
			d.base = ms
		}
		if ms.Destination == "/" && !ms.Overlay {
			hasBaseRoot = true
		}
	}

	// implicit passthrough base: the host root is the base when the user gave no base at /.  Its mode is the run's (--read-only makes it read-only, and it is read-write otherwise, as a chroot of it would be); a layer over it (--overlay, --in-memory) is the one that takes the changes, and the base is then its lower layer.  The host's own files are not a directory to keep a Residual in, and nothing is pretended of them: the guest is the host's own user, as the host's files say, so the layer has no Residual and a change is the host's to make or refuse (a guest that is anyone else is refused below, unless a layer is there to take what it pretends)
	if !hasBaseRoot {
		d := byDst["/"]
		if d == nil {
			byDst["/"] = &dstMounts{base: &MountSpec{Type: "bind", Source: "/", Destination: "/", Residual: ResidualModeOff}}
		} else if d.base == nil {
			d.base = &MountSpec{Type: "bind", Source: "/", Destination: "/", Residual: ResidualModeOff}
		}
		// the guest of a tree that it changes is who the tree says it is: another identity is a pretence, which needs a place to be kept
		if len(byDst["/"].overlays) == 0 && !cfg.ReadOnly && (cfg.VirtualUID != uint32(os.Geteuid()) || cfg.VirtualGID != uint32(os.Getegid())) {
			return nil, fmt.Errorf("the guest is %d:%d, and the host's own files, which it may change, say only that it is the host's own user (%d:%d): they have nowhere to keep what a guest only pretends of them; add a layer for that (--in-memory, --overlay DIR), make the tree read-only (--read-only), or run as the host's own user",
				cfg.VirtualUID, cfg.VirtualGID, os.Geteuid(), os.Getegid())
		}
	}

	// the shared memory of POSIX (shm_open) is a tmpfs at /dev/shm, as it is in every container, unless the user mounted something there: the synthetic /dev has nowhere to make a file
	if _, ok := byDst["/dev/shm"]; !ok {
		mode := uint32(0o1777)
		byDst["/dev/shm"] = &dstMounts{base: &MountSpec{Type: "tmpfs", Destination: "/dev/shm", Size: defaultShmSize, Mode: &mode}}
	}

	// /proc is the host's, with the tasks of the guest's PID namespace in the place of the host's, unless the user mounted something there
	if _, ok := byDst["/proc"]; !ok {
		byDst["/proc"] = &dstMounts{base: &MountSpec{Type: "bind", Source: "/proc", Destination: "/proc", Residual: ResidualModeOff}}
	}

	var procMounts []*vfs.Mount // the mounts of the host's /proc, each to have the read-only mounts below it that a container's /proc has
	dsts := make([]string, 0, len(byDst))
	for dst := range byDst {
		dsts = append(dsts, dst)
	}
	sortStrings(dsts) // deterministic mount ID assignment (longest-prefix wins at lookup regardless of ID; newest wins on target ties)

	for _, dst := range dsts {
		dm := byDst[dst]
		if dm.base == nil {
			continue // overlay-only dst: layers over an empty base (valid: the base is nothing)
		}
		// layer stack, topmost first: later-declared overlays are upper (the CLI's --root/--overlay order means "later = upper"), the base is the bottom layer
		for i, j := 0, len(dm.overlays)-1; i < j; i, j = i+1, j-1 {
			dm.overlays[i], dm.overlays[j] = dm.overlays[j], dm.overlays[i]
		}
		specs := make([]*MountSpec, 0, 1+len(dm.overlays))
		specs = append(specs, dm.overlays...)
		specs = append(specs, dm.base)
		mount := &vfs.Mount{FSType: vfs.FSTypeBind, Target: dst, SupervisorOwned: true}
		for i, ms := range specs {
			// the flags of any layer restrict the mount they make up
			mount.NoSUID, mount.NoExec, mount.NoDev = mount.NoSUID || ms.NoSUID, mount.NoExec || ms.NoExec, mount.NoDev || ms.NoDev
			var layer vfs.Layer
			var err error
			if ms.Type == "tmpfs" {
				layer, err = backing.layer(ms)
			} else {
				layer, err = buildBindLayer(ms, cfg.ReadOnly, i == 0 && ms.Overlay)
			}
			if err != nil {
				v.Close() //nolint:errcheck // what the layers built so far hold
				src := ms.Source
				if ms.Type == "tmpfs" {
					src = "tmpfs" // there is no source to name
				}
				return nil, fmt.Errorf("mount %s -> %s: %w", src, dst, err)
			}
			mount.Layers = append(mount.Layers, layer)
		}
		// only the topmost layer is changed by the guest: the ones under it are the lower layers of an overlay, whatever mode their own flags gave them
		for i := 1; i < len(mount.Layers); i++ {
			mount.Layers[i].Writable = false
		}
		if specs[len(specs)-1].Type == "tmpfs" && len(specs) == 1 {
			mount.FSType = vfs.FSTypeTmpfs
		}
		if len(specs) == 1 && specs[0].Type == "bind" && filepath.Clean(specs[0].Source) == "/proc" {
			mount.FSType = vfs.FSTypeProc // the host's /proc, whose numbers are the host's: the guest's are its PID namespace's
			procMounts = append(procMounts, mount)
		}
		v.AddMount(mount)
	}

	for _, pm := range procMounts {
		for _, name := range vfs.ProcReadOnly {
			src := "/proc/" + name
			if _, ok := byDst[pm.Target+"/"+name]; ok { // the user mounted something there, which is theirs
				continue
			}
			if _, err := os.Stat(src); err != nil { // coverage exception: a host that has not got one of these directories is none that a test can make
				continue
			}
			layer, err := buildBindLayer(&MountSpec{Type: "bind", Source: src, Destination: pm.Target + "/" + name, Residual: ResidualModeOff}, true, false)
			if err != nil { // coverage exception: the directory was seen a moment ago, and the host user may list what /proc lists
				v.Close() //nolint:errcheck // what the layers built so far hold
				return nil, fmt.Errorf("mount %s -> %s/%s: %w", src, pm.Target, name, err)
			}
			v.AddMount(&vfs.Mount{FSType: vfs.FSTypeProc, Target: pm.Target + "/" + name, ProcBelow: "/" + name, ReadOnly: true, NoSUID: true, NoExec: true, NoDev: true, SupervisorOwned: true, Layers: []vfs.Layer{layer}})
		}
	}

	// the synthetic /dev is always present (devtmpfs defaults + guest-state table)
	v.AddMount(&vfs.Mount{FSType: vfs.FSTypeDevtmpfs, Target: "/dev", DevFS: vfs.NewDevFS()})
	return v, nil
}

// checkMountOptions refuses the options a mount type does not take.
func checkMountOptions(ms *MountSpec) error {
	if ms.Type == "tmpfs" {
		if ms.Source != "" {
			return fmt.Errorf("mount at %s: src= is not valid for type=tmpfs; tmpfs mounts have no source path", ms.Destination)
		}
		if ms.Residual != ResidualModeDefault && ms.Residual != ResidualModeOff {
			return fmt.Errorf("mount at %s: residual= on type=tmpfs may only be off: there is no source directory to keep a Residual in", ms.Destination)
		}
		if ms.Size < 0 {
			return fmt.Errorf("mount at %s: size= is negative", ms.Destination)
		}
		if ms.Inodes < 0 {
			return fmt.Errorf("mount at %s: nr_inodes= is negative", ms.Destination)
		}
		return nil
	}
	if ms.NoAtime || ms.NoDirAtime || ms.Relatime {
		return fmt.Errorf("mount %s -> %s: access time options are for tmpfs mounts; a bind mount keeps the host's", ms.Source, ms.Destination)
	}
	if ms.Size != 0 || ms.Inodes != 0 || ms.Mode != nil || ms.UID != nil || ms.GID != nil {
		return fmt.Errorf("mount %s -> %s: size=, nr_inodes=, mode=, uid=, and gid= are for tmpfs mounts", ms.Source, ms.Destination)
	}
	return nil
}

// buildTmpfsLayer makes one tmpfs layer: an in-memory tree, with the limit and root directory the spec gives.  It is writable unless it is asked to be read-only (Config.ReadOnly, which is about the host's files, does not ask), and has no Residual, since what a Residual records is in its inodes.
// anonymousDevices numbers the filesystems that have no device of the host's, as the kernel's anonymous devices (major 0) are.  The minors start high, since a host has some of its own in the low ones, which a file of the host and a file of a tmpfs must not share.
var anonymousDevices atomic.Uint32

const firstAnonymousMinor = 0xF0000

// nextAnonymousDevice is a device number no other filesystem of this process has.
func nextAnonymousDevice() uint64 {
	return unix.Mkdev(0, firstAnonymousMinor+anonymousDevices.Add(1)-1)
}

func buildTmpfsLayer(ms *MountSpec) (vfs.Layer, error) {
	ro := false // --read-only is for mounts of the host's files: a tmpfs is writable unless it says otherwise
	if ms.ReadOnly != nil {
		ro = *ms.ReadOnly
	}
	opts := mem.Options{Limit: ms.Size, MaxInodes: ms.Inodes, Dev: nextAnonymousDevice()}
	if ms.Mode != nil {
		opts.Mode = *ms.Mode & 0o7777
	}
	if ms.UID != nil {
		opts.UID = *ms.UID
	}
	if ms.GID != nil {
		opts.GID = *ms.GID
	}
	b, err := mem.New(opts)
	if err != nil { // coverage exception: a negative limit is refused before this
		return vfs.Layer{}, err
	}
	return vfs.Layer{Mem: b, Writable: !ro}, nil
}

// defaultShmSize is the size of the tmpfs at /dev/shm that the guest has unless it was given one, which is what Docker gives a container.
const defaultShmSize = 64 << 20

// residualDelay is how long a layer's Residual keeps a change back to write it with the others that come: every write replaces the whole file, so a program that makes thousands of files (an install, an extraction) would otherwise write it thousands of times, and its cost grows with the square of the count (3000 files took 14 seconds).  The first change after a quiet time is written at once, so that a Residual that cannot be written fails that change, and a crash loses what was made in this long, or in ten times what a write took if that is longer (a large layer, a slow disk: see `inode.Residual.SetDelay`).
const residualDelay = 100 * time.Millisecond

// buildBindLayer opens one bind-mount layer: the os.Root-confined backend plus its Residual.  residual=off suppresses the Residual entirely (no load, no write target); a present file loads read-only for ro mounts and residual=ro; an absent file becomes an in-memory writable Residual only on writable mounts (writes land in Phase 4).
func buildBindLayer(ms *MountSpec, cfgReadOnly, topmost bool) (vfs.Layer, error) {
	return buildBindLayerWith(ms, cfgReadOnly, topmost, filepath.Join(ms.Source, inode.ResidualFileName))
}

// buildBindLayerWith is [buildBindLayer] with the file that the Residual is kept in named: it is in the directory for a bind mount, which is where the host's user looks for it, and is not for a directory that is a tmpfs's backing, where a watch of the directory would be told of it.
func buildBindLayerWith(ms *MountSpec, cfgReadOnly, topmost bool, residualPath string) (vfs.Layer, error) {
	ro := cfgReadOnly
	if ms.ReadOnly != nil {
		ro = *ms.ReadOnly
	}
	if topmost && !ro { // the topmost writable overlay is state that grows from empty, so that it is not there yet is how it starts
		if _, err := os.Stat(ms.Source); errors.Is(err, fs.ErrNotExist) {
			if err := os.MkdirAll(ms.Source, 0o700); err != nil {
				return vfs.Layer{}, fmt.Errorf("make the upper layer: %w", err)
			}
		}
	}
	b, err := upper.New(ms.Source)
	if err != nil {
		return vfs.Layer{}, fmt.Errorf("open source: %w", err)
	}
	var res *inode.Residual
	if ms.Residual != ResidualModeOff {
		writable := !ro && ms.Residual != ResidualModeRO
		if residualPath == "" {
			res = inode.New("", writable) // kept in memory, and never written
		} else if res, err = inode.Load(residualPath, writable); err != nil { // absent file: empty in-memory Residual (no error)
			b.Close() //nolint:errcheck
			return vfs.Layer{}, fmt.Errorf("load Residual: %w", err)
		}
		res.SetDelay(residualDelay)
	}
	return vfs.Layer{Backend: b, Residual: res, Writable: !ro}, nil
}

// sortStrings is an insertion sort for the small, unsorted destination-key list (avoids a sort package import for two or three entries).
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// dirCursor is one merged/synthetic directory listing with a read position.  entries is materialized at open() time (phase 2 VFS is read-only: the listing cannot change under an open fd); pos advances per getdents64 call and is the d_off→cursor mapping target for lseek.
type dirCursor struct {
	mu       sync.Mutex
	refCount int
	entries  []vfs.DirEntry
	pos      int
}

// DirentForm is the layout of the records that a getdents call writes.
type DirentForm uint8

const (
	Dirent64     DirentForm = iota // linux_dirent64, which getdents64 writes, and which has one layout in every ABI
	DirentLong                     // linux_dirent of the old getdents, in a program whose long is 8 bytes
	DirentLong32                   // and in one whose long is 4 bytes (the kernel's compat_linux_dirent), where an inode number that does not fit is ErrDirentOverflow
)

// ErrDirentOverflow is what Serve says when the next entry has an inode number of more than 32 bits and the form is DirentLong32, which the kernel answers EOVERFLOW to.  It is said only where no entry comes before it in the call, as the kernel does, so that a listing that has entries to give gives them first, and the call after them is the one that is refused.
var ErrDirentOverflow = errors.New("an inode number does not fit the entry of the old getdents")

// DirCursor is the supervisor-facing handle to one materialized directory listing cursor.
type DirCursor interface {
	// ServeGetdents64 atomically serializes linux_dirent64 records from the cursor position, advancing the position as far as fits within count bytes, and returns the serialized records (len 0 when exhausted or when the buffer is too small for the next record).  The final entry carries the kernel's INT_MAX d_off sentinel.
	ServeGetdents64(count int) []byte
	// ServeGetdents is the legacy linux_dirent variant, of a program whose long is 8 bytes.
	ServeGetdents(count int) []byte
	// Serve is ServeGetdents64 (ServeGetdents, if the form is not Dirent64) with the delivery inside it: deliver is given the records while the position is held, and the position moves past them only if it returns nil, so that a buffer that cannot be written leaves the listing where it was, as it does in the kernel.  It returns the number of bytes delivered and whether entries remain, which tells a buffer too small for the next one (none delivered, and some left) from the end of the listing.
	Serve(form DirentForm, count int, deliver func([]byte) error) (n int, pending bool, err error)
	// Pending reports whether entries remain, which tells a buffer too small for the next one from the end of the listing.
	Pending() bool
	// Reposition moves the cursor as lseek(2) does on a directory, to an offset its entries reported, returning the new offset.  ok is false for what it cannot do.
	Reposition(offset int64, whence int) (int64, bool)
}

// ServeGetdents64 atomically serializes linux_dirent64 records into buf from the cursor position, advancing the position as far as fits, and returns the number of bytes written (0 when exhausted or when the buffer is too small for the next record).  The final entry carries the kernel's INT_MAX d_off sentinel.
func (c *dirCursor) ServeGetdents64(count int) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out, next, _ := c.records(Dirent64, count)
	c.pos = next
	return out
}

// ServeGetdents is the legacy linux_dirent variant of ServeGetdents64.
func (c *dirCursor) ServeGetdents(count int) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out, next, _ := c.records(DirentLong, count)
	c.pos = next
	return out
}

// Serve hands the records that fit in count bytes to deliver, and moves the position past them if it succeeds.  The entries come in the form asked for, and an inode number that the form cannot hold is ErrDirentOverflow where it is the first of the call.
func (c *dirCursor) Serve(form DirentForm, count int, deliver func([]byte) error) (int, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out, next, overflow := c.records(form, count)
	if len(out) == 0 && overflow {
		return 0, true, ErrDirentOverflow
	}
	if len(out) > 0 {
		if err := deliver(out); err != nil {
			return 0, c.pos < len(c.entries), err
		}
	}
	c.pos = next
	return len(out), c.pos < len(c.entries), nil
}

// records serializes the entries from the position that fit in count bytes, and says where the position is after them, which it does not move: the caller holds c.mu.  It says too whether it stopped at an entry that the form cannot hold (an inode number of more than 32 bits, in DirentLong32), which the kernel checks after it has seen that the entry fits.  The final entry carries the kernel's INT_MAX d_off sentinel.
func (c *dirCursor) records(form DirentForm, count int) (out []byte, next int, overflow bool) {
	out = make([]byte, 0, min(max(count, 0), 4096)) // not what a caller asks for: a count is a limit, and a guest's can be 2 GiB
	for next = c.pos; next < len(c.entries); next++ {
		e := c.entries[next]
		var reclen int
		switch form {
		case DirentLong:
			reclen = vfs.DirentReclen(len(e.Name))
		case DirentLong32:
			reclen = vfs.Dirent32Reclen(len(e.Name))
		default:
			reclen = vfs.Dirent64Reclen(len(e.Name))
		}
		if len(out)+reclen > count {
			break
		}
		if form == DirentLong32 && e.Ino > math.MaxUint32 {
			return out, next, true
		}
		doff := int64(next + 1)
		if next+1 == len(c.entries) {
			doff = math.MaxInt32
		}
		wire := vfs.DirentWire{Ino: e.Ino, Off: doff, Type: vfs.DirentType(e.Mode), Name: e.Name}
		switch form {
		case DirentLong:
			out = vfs.SerializeDirent(out, wire)
		case DirentLong32:
			out = vfs.SerializeDirent32(out, wire)
		default:
			out = vfs.SerializeDirent64(out, wire)
		}
	}
	return out, next, false
}

// Pending reports whether entries remain.
func (c *dirCursor) Pending() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pos < len(c.entries)
}

// Reposition moves the cursor.  Offsets are those in d_off: the index of the next entry, with INT_MAX for the end.
func (c *dirCursor) Reposition(offset int64, whence int) (int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case whence == 0 && offset >= 0: // SEEK_SET
		c.pos = int(min(offset, int64(len(c.entries))))
	case whence == 1 && offset == 0: // SEEK_CUR, as telldir uses it
	default:
		return 0, false
	}
	if c.pos == len(c.entries) && c.pos > 0 {
		return math.MaxInt32, true
	}
	return int64(c.pos), true
}

// AllocateDirCursor registers a fresh cursor (refCount 1) and returns its key.
func (s *Simulation) AllocateDirCursor(entries []vfs.DirEntry) uint64 {
	key := s.nextDirCursorKey.Add(1)
	s.dirCursors.Store(key, &dirCursor{refCount: 1, entries: entries})
	return key
}

// DirCursorFor returns the supervisor-facing cursor handle for key (nil when absent or key == 0).
func (s *Simulation) DirCursorFor(key uint64) DirCursor {
	if key == 0 {
		return nil
	}
	if c, ok := s.dirCursors.Load(key); ok {
		return c.(*dirCursor)
	}
	return nil
}

// DirCursorRef increments the cursor's refcount (dup).  Returns false when the cursor was concurrently reclaimed.
func (s *Simulation) DirCursorRef(key uint64) bool {
	if key == 0 {
		return false
	}
	for {
		cAny, ok := s.dirCursors.Load(key)
		if !ok {
			return false
		}
		c := cAny.(*dirCursor)
		c.mu.Lock()
		if c.refCount == 0 {
			c.mu.Unlock()
			continue // concurrently deleted; retry
		}
		c.refCount++
		c.mu.Unlock()
		return true
	}
}

// RetainFDs takes a reference on every listing cursor, and every hold on a file of an in-memory tree, in child's fd table when that table is a copy of forker's: each copied descriptor refers to the same open file, and will be released on its own.
func (s *Simulation) RetainFDs(child, forker *Process) {
	if child.fds == forker.fds {
		return // CLONE_FILES: one table, one set of references
	}
	for _, key := range child.fds.cursorKeys() {
		s.DirCursorRef(key)
	}
	for _, hold := range child.fds.holds() {
		hold.retain()
	}
}

// ReleaseDirCursor decrements the cursor's refcount and deletes it at zero (close).
func (s *Simulation) ReleaseDirCursor(key uint64) {
	if key == 0 {
		return
	}
	cAny, ok := s.dirCursors.Load(key)
	if !ok {
		return
	}
	c := cAny.(*dirCursor)
	c.mu.Lock()
	c.refCount--
	if c.refCount == 0 {
		c.mu.Unlock()
		s.dirCursors.Delete(key)
	} else {
		c.mu.Unlock()
	}
}
