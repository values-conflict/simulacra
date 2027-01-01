package vfs

import (
	"io/fs"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// DirEntry is one merged directory listing entry (no "."/".."; the supervisor adds them).
type DirEntry struct {
	Name          string
	Ino           uint64
	Mode          uint32
	UID           uint32
	GID           uint32
	SymlinkTarget string
}

// ReadDirMerged returns the merged listing for directory virtual path p: the layer stack merged top-down (first layer claiming a name wins), whiteout/opaque suppression from Residuals, and mount-point name injection for any mount whose parent directory is p.  Name-sorted; "." and ".." excluded.
func (v *VirtualFS) ReadDirMerged(p string, creds *Creds) ([]DirEntry, error) {
	return v.ReadDirMergedFor(p, ResolveOpts{Follow: true, Creds: creds})
}

// ReadDirMergedFor is [VirtualFS.ReadDirMerged] for a reader that resolves as opts say: one that is a task of a PID namespace is listed the tasks of it in /proc, in place of the host's.
func (v *VirtualFS) ReadDirMergedFor(p string, opts ResolveOpts) ([]DirEntry, error) {
	r, err := v.Resolve(p, opts)
	if err != nil {
		return nil, err
	}
	if r.Synthetic {
		if r.Entry.Kind != DevDir {
			return nil, syscall.ENOTDIR
		}
		return v.readDirSynthetic(r)
	}
	if r.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, syscall.ENOTDIR
	}
	entries, err := v.readDirLayers(r)
	if err == nil && r.ProcList && opts.Self != nil && opts.Self.Procs != nil {
		entries = v.procListing(r, entries, opts.Self.Procs)
	}
	return entries, err
}

// readDirSynthetic lists a devtmpfs directory (guest state merged over the static defaults, whiteouts applied).
func (v *VirtualFS) readDirSynthetic(r *Resolved) ([]DirEntry, error) {
	// /dev/pts, /dev/net, ...: what a guest has made in them (PTY allocation and the mqueue backend arrive in phase 6)
	list := r.Mount.DevFS.list(devName(pathWithin(r.Mount.Target, r.VPath)))
	out := make([]DirEntry, 0, len(list))
	for _, e := range list {
		out = append(out, DirEntry{
			Name: e.name,
			Ino:  v.stableSyntheticIno(r.Mount.ID, e.name, e.entry.Ino),
			Mode: e.entry.Mode,
			UID:  e.entry.UID,
			GID:  e.entry.GID,
		})
	}
	return out, nil
}

// readDirLayers merges the layer stack for a directory owned by layer r.Layer.  The opaque rule: a Residual opaque flag at the directory path in layer i hides every layer BELOW i (the guest sees the directory as empty unless upper layers at/above i carry their own entries).
func (v *VirtualFS) readDirLayers(r *Resolved) ([]DirEntry, error) {
	m := r.Mount
	ownerLayer := r.Layer
	atLayerRoot := r.Rel == "/"

	// the smallest layer index carrying the opaque flag for this directory (-1 = none)
	opaqueAt := -1
	for i, l := range m.Layers {
		if l.isOpaque(r.Rel) {
			opaqueAt = i
			break
		}
	}

	seen := make(map[string]bool)
	var out []DirEntry
	add := func(name string, de DirEntry) {
		if name == "." || name == ".." || seen[name] {
			return
		}
		if atLayerRoot && name == ReservedFileName {
			return // reserved at every layer root
		}
		seen[name] = true
		out = append(out, de)
	}

	// layers top-down; a layer below the opaque flag contributes nothing
	limit := len(m.Layers)
	if opaqueAt != -1 && opaqueAt+1 < limit {
		limit = opaqueAt + 1
	}
	for i := 0; i < limit; i++ {
		l := m.Layers[i]
		entries, err := l.readDir(r.Rel)
		if err != nil {
			if i == ownerLayer {
				return nil, errnoOf(err)
			}
			continue // a layer without this directory contributes nothing
		}
		for _, info := range entries {
			name := info.Name()
			if atLayerRoot && name == ReservedFileName {
				continue
			}
			if isWhiteoutInfo(info) { // a deleted name of an in-memory layer hides the name below, and is not listed
				seen[name] = true
				continue
			}
			if v.isWhiteout(m, r.Rel, name, i) {
				continue
			}
			st, _ := info.Sys().(*syscall.Stat_t)
			de := DirEntry{Name: name}
			if st != nil {
				de.Ino, de.Mode, de.UID, de.GID = st.Ino, uint32(st.Mode), st.Uid, st.Gid // st_mode: fs.FileMode numbers types differently
			}
			if info.Mode()&fs.ModeSymlink != 0 {
				de.Mode = unix.S_IFLNK | 0o777
				de.SymlinkTarget = symlinkTargetFor(l, r.Rel, name)
			}
			add(name, de)
		}
	}

	// mount-point name injection: a mount whose parent directory is p appears in the listing even when no layer carries the name (deduped when a layer does)
	for _, mm := range v.Mounts() {
		if mm.Target == "/" {
			continue
		}
		name := lastComponent(mm.Target)
		parent := strings.TrimSuffix(mm.Target[:len(mm.Target)-len(name)], "/")
		if parent == "" {
			parent = "/"
		}
		if parent != r.VPath || seen[name] || v.nameExistsInAnyLayer(m, r.Rel, name) {
			continue
		}
		add(name, DirEntry{Name: name, Ino: v.stableSyntheticIno(mm.ID, mm.Target, 0), Mode: unix.S_IFDIR | 0o755, UID: 0, GID: 0})
	}

	sortDirEntries(out)
	return out, nil
}

// nameExistsInAnyLayer reports whether name exists in any layer of m at directory rel (mount-point injection dedup).
func (v *VirtualFS) nameExistsInAnyLayer(m *Mount, rel, name string) bool {
	for _, l := range m.Layers {
		if info, err := l.lstat(joinRel(rel, name)); err == nil && !isWhiteoutInfo(info) {
			return true
		}
	}
	return false
}

// isWhiteout reports whether dirRel/name is whiteout-ed by a Residual at or above layer limit.
func (v *VirtualFS) isWhiteout(m *Mount, dirRel, name string, limit int) bool {
	target := joinRel(dirRel, name)
	for i := 0; i <= limit && i < len(m.Layers); i++ {
		res := m.ResidualFor(i)
		if res == nil {
			continue
		}
		if rec := res.Get(target); rec != nil && rec.Whiteout && !rec.Opaque {
			return true
		}
	}
	return false
}

// symlinkTargetFor fetches the symlink target for dirRel/name ("" on failure).
func symlinkTargetFor(l Layer, dirRel, name string) string {
	t, err := l.readlink(joinRel(dirRel, name))
	if err != nil {
		return ""
	}
	return t
}

func joinRel(dir, name string) string {
	if dir == "/" {
		return "/" + name
	}
	return dir + "/" + name
}

func lastComponent(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

func sortDirEntries(out []DirEntry) {
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Name < out[j-1].Name; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
}

// ---- wire serialization ----------------------------------------------------

// DirentWire is one directory entry in either getdents wire format (the linux_dirent64 and legacy linux_dirent layouts share field content; only d_type placement and the fixed header size differ).
type DirentWire struct {
	Ino    uint64
	Off    int64
	Reclen uint16
	Type   uint8
	Name   string
}

// reclen64 is the serialized size of a linux_dirent64 entry: align_to_8(19 + namlen + 1).
func reclen64(namlen int) int { return align8(19 + namlen + 1) }

// reclen is the serialized size of a legacy linux_dirent entry: align_to_8(18 + namlen + 2) -- identical to the 64-bit formula for every namlen.
func reclen(namlen int) int { return align8(18 + namlen + 2) }

// reclen32 is the serialized size of a legacy linux_dirent entry in a program whose long is 4 bytes (the kernel's compat_linux_dirent, which a 32-bit program has): align_to_4(10 + namlen + 2).
func reclen32(namlen int) int { return align4(10 + namlen + 2) }

// Dirent64Reclen is the serialized size of one linux_dirent64 record for a name of namlen bytes.
func Dirent64Reclen(namlen int) int { return reclen64(namlen) }

// DirentReclen is the serialized size of one legacy linux_dirent record for a name of namlen bytes.
func DirentReclen(namlen int) int { return reclen(namlen) }

func align8(n int) int { return (n + 7) &^ 7 }

func align4(n int) int { return (n + 3) &^ 3 }

// Dirent32Reclen is the serialized size of one legacy linux_dirent record for a name of namlen bytes, in a program whose long is 4 bytes.
func Dirent32Reclen(namlen int) int { return reclen32(namlen) }

// SerializeDirent64 appends one linux_dirent64 record: ino, off, reclen, d_type at byte 18, NUL-terminated name, zero padding.
func SerializeDirent64(buf []byte, e DirentWire) []byte {
	rl := reclen64(len(e.Name))
	rec := make([]byte, rl)
	le64(rec[0:8], e.Ino)
	le64(rec[8:16], uint64(e.Off))
	le16(rec[16:18], uint16(rl))
	rec[18] = e.Type
	copy(rec[19:19+len(e.Name)], e.Name)
	return append(buf, rec...)
}

// SerializeDirent appends one legacy linux_dirent record: d_type goes at the LAST byte of the padded record (the kernel writes __put_user(d_type, dirent + reclen - 1)), not immediately after the NUL.
func SerializeDirent(buf []byte, e DirentWire) []byte {
	rl := reclen(len(e.Name))
	rec := make([]byte, rl)
	le64(rec[0:8], e.Ino)
	le64(rec[8:16], uint64(e.Off))
	le16(rec[16:18], uint16(rl))
	copy(rec[18:18+len(e.Name)], e.Name)
	rec[rl-1] = e.Type
	return append(buf, rec...)
}

// SerializeDirent32 appends one legacy linux_dirent record as a program whose long is 4 bytes has it: d_ino and d_off of 4 bytes each, so that the caller has checked that they fit (the kernel's answer for one that does not is EOVERFLOW), d_reclen at byte 8, the name from byte 10, and d_type at the last byte of the record, as in SerializeDirent.
func SerializeDirent32(buf []byte, e DirentWire) []byte {
	rl := reclen32(len(e.Name))
	rec := make([]byte, rl)
	le32(rec[0:4], uint32(e.Ino))
	le32(rec[4:8], uint32(e.Off))
	le16(rec[8:10], uint16(rl))
	copy(rec[10:10+len(e.Name)], e.Name)
	rec[rl-1] = e.Type
	return append(buf, rec...)
}

func le64(b []byte, v uint64) {
	for i := 0; i < 8; i++ {
		b[i] = byte(v >> (8 * i))
	}
}

func le32(b []byte, v uint32) {
	for i := 0; i < 4; i++ {
		b[i] = byte(v >> (8 * i))
	}
}

func le16(b []byte, v uint16) {
	b[0] = byte(v)
	b[1] = byte(v >> 8)
}
