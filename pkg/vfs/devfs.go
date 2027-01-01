package vfs

import (
	"path"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// DevEntryKind is the kind of a guest-visible /dev/ entry.
type DevEntryKind int

const (
	DevDir      DevEntryKind = iota // mkdir /dev/foo
	DevSymlink                      // ln -s target /dev/foo
	DevRegular                      // regular file created in /dev (e.g. /dev/.containerenv)
	DevChar                         // mknod /dev/foo c M m
	DevBlock                        // mknod /dev/foo b M m
	DevWhiteout                     // rm /dev/foo -- hides the synthetic default below
)

// DevEntry is one /dev/ entry.  Default (synthetic) entries are static and live in devDefaults; guest modifications live in DevFS.entries and shadow defaults of the same name.
type DevEntry struct {
	Kind DevEntryKind

	// Mode/UID/GID: permission and ownership as reported by stat (Mode includes the S_IFMT bits)
	Mode uint32
	UID  uint32
	GID  uint32

	// Ino: inode number reported by stat (defaults allocate from the synthetic range at construction)
	Ino uint64

	// Symlink: target (DevSymlink only)
	Symlink string

	// Major/Minor (DevChar/DevBlock only)
	Major uint32
	Minor uint32

	// Data: content storage for DevRegular entries (in-memory; lost when the Simulation ends)
	Data []byte
}

// DevFS is the in-memory writable state of one devtmpfs superblock: guest modifications to /dev/.  Shared across mount-namespace clones (a shallow mount-table copy must NOT deep-copy this -- both namespaces must see the same /dev/, matching Linux devtmpfs semantics).
type DevFS struct {
	mu      sync.RWMutex
	entries map[string]DevEntry // key = path relative to /dev/, e.g. "mydev" or "snd/pcm0"
	slaves  func() []PtySlave   // the pseudo-terminal slaves that /dev/pts has; nil for none
}

// PtySlave is a slave of a pseudo-terminal of the host's that a guest may open as /dev/pts/N: one whose master a guest holds, or that a guest holds already.  UID and GID own it as the guest sees it.
type PtySlave struct {
	N        int
	UID, GID uint32
}

// ptyMajor is the major number of the slaves of a pseudo-terminal, which every devpts has.
const ptyMajor = 136

// ptsNumber is the number that a name below /dev spells as a slave in /dev/pts ("pts/3"), as the kernel spells one.
func ptsNumber(name string) (int, bool) {
	rest, ok := strings.CutPrefix(name, "pts/")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	return n, err == nil && n >= 0 && strconv.Itoa(n) == rest
}

// slave is the slave N, if /dev/pts has it.
func (d *DevFS) slave(n int) (DevEntry, bool) {
	d.mu.RLock()
	f := d.slaves
	d.mu.RUnlock()
	if f == nil {
		return DevEntry{}, false
	}
	for _, s := range f() {
		if s.N == n {
			return s.entry(), true
		}
	}
	return DevEntry{}, false
}

// entry is the slave as /dev/pts has it: a character device of the terminals' major number, which its owner and the group of the terminals read and write.
func (s PtySlave) entry() DevEntry {
	return DevEntry{Kind: DevChar, Mode: unix.S_IFCHR | 0o620, UID: s.UID, GID: s.GID, Major: ptyMajor, Minor: uint32(s.N)}
}

// SetPtySlaves says where /dev/pts gets the slaves that it has: a guest is shown the terminals that it may use, and not the host's.
func (v *VirtualFS) SetPtySlaves(slaves func() []PtySlave) {
	for _, m := range v.Mounts() {
		if m.DevFS != nil {
			m.DevFS.mu.Lock()
			m.DevFS.slaves = slaves
			m.DevFS.mu.Unlock()
		}
	}
}

// NewDevFS returns an empty devtmpfs state (the synthetic defaults remain visible below it).
func NewDevFS() *DevFS {
	return &DevFS{entries: make(map[string]DevEntry)}
}

// devDefaults is the static synthetic device table visible under /dev/ unless shadowed by a DevFS entry or a more-specific user mount.  HostPath is the real host file a passthrough open() is redirected to (the host's own /dev entry provides the correct read/write behavior for null/zero/full/urandom/random; kmsg and console go to /dev/null).
type devDefault struct {
	kind     DevEntryKind
	mode     uint32
	major    uint32
	minor    uint32
	symlink  string
	hostPath string
}

// the table matches a standard container /dev/ (see DESIGN.md §/dev (synthetic devfs))
var devDefaults = map[string]devDefault{
	"null":    {kind: DevChar, mode: unix.S_IFCHR | 0o666, major: 1, minor: 3, hostPath: "/dev/null"},
	"zero":    {kind: DevChar, mode: unix.S_IFCHR | 0o666, major: 1, minor: 5, hostPath: "/dev/zero"},
	"full":    {kind: DevChar, mode: unix.S_IFCHR | 0o666, major: 1, minor: 7, hostPath: "/dev/full"},
	"random":  {kind: DevChar, mode: unix.S_IFCHR | 0o666, major: 1, minor: 8, hostPath: "/dev/random"},
	"urandom": {kind: DevChar, mode: unix.S_IFCHR | 0o666, major: 1, minor: 9, hostPath: "/dev/urandom"},
	"kmsg":    {kind: DevChar, mode: unix.S_IFCHR | 0o666, major: 1, minor: 11, hostPath: "/dev/null"}, // the host's log is not the guest's: writes are discarded
	"tty":     {kind: DevChar, mode: unix.S_IFCHR | 0o666, major: 5, minor: 0, hostPath: "/dev/tty"},
	"console": {kind: DevChar, mode: unix.S_IFCHR | 0o600, major: 5, minor: 1, hostPath: "/dev/null"}, // there is no virtual terminal to be the console until phase 6
	"ptmx":    {kind: DevChar, mode: unix.S_IFCHR | 0o666, major: 5, minor: 2, hostPath: "/dev/ptmx"},
	"fd":      {kind: DevSymlink, mode: unix.S_IFLNK | 0o777, symlink: "/proc/self/fd"},
	"stdin":   {kind: DevSymlink, mode: unix.S_IFLNK | 0o777, symlink: "/proc/self/fd/0"},
	"stdout":  {kind: DevSymlink, mode: unix.S_IFLNK | 0o777, symlink: "/proc/self/fd/1"},
	"stderr":  {kind: DevSymlink, mode: unix.S_IFLNK | 0o777, symlink: "/proc/self/fd/2"},
	"pts":     {kind: DevDir, mode: unix.S_IFDIR | 0o755},
	"shm":     {kind: DevDir, mode: unix.S_IFDIR | 0o1777},
	"mqueue":  {kind: DevDir, mode: unix.S_IFDIR | 0o755},
	"net":     {kind: DevDir, mode: unix.S_IFDIR | 0o755},
	"mapper":  {kind: DevDir, mode: unix.S_IFDIR | 0o755},
}

// DeviceHostPath is the host file that a device node of the guest's with the numbers major and minor is opened as, if it is one of the devices the synthetic /dev has (null, zero, full, random, urandom, tty, ptmx, and the two that are null here): any other number is a device that nothing is behind.
func DeviceHostPath(major, minor uint32) (string, bool) {
	for _, d := range devDefaults {
		if d.kind == DevChar && d.major == major && d.minor == minor {
			return d.hostPath, true
		}
	}
	return "", false
}

// lookup resolves name (relative to /dev/) against guest state first, then the static defaults.  ok is false when neither has the name.
func (d *DevFS) lookup(name string) (DevEntry, bool) {
	d.mu.RLock()
	if e, ok := d.entries[name]; ok {
		d.mu.RUnlock()
		return e, true
	}
	d.mu.RUnlock()
	if n, ok := ptsNumber(name); ok {
		if e, ok := d.slave(n); ok {
			return e, true
		}
	}
	if def, ok := devDefaults[name]; ok {
		switch def.kind {
		case DevSymlink:
			return DevEntry{Kind: DevSymlink, Mode: def.mode, UID: 0, GID: 0, Symlink: def.symlink}, true
		case DevDir:
			return DevEntry{Kind: DevDir, Mode: def.mode, UID: 0, GID: 0}, true
		default:
			return DevEntry{Kind: def.kind, Mode: def.mode, UID: 0, GID: 0, Major: def.major, Minor: def.minor}, true
		}
	}
	return DevEntry{}, false
}

// defaultHostPath returns the real host path a passthrough open() should target for a default device entry (empty for non-device defaults).
func defaultHostPath(name string) string {
	if def, ok := devDefaults[name]; ok {
		return def.hostPath
	}
	return ""
}

// IsDefault reports whether name is a static default (used to decide devfsState whiteout semantics).
func (d *DevFS) IsDefault(name string) bool {
	d.mu.RLock()
	_, has := d.entries[name]
	d.mu.RUnlock()
	if has {
		return false
	}
	_, ok := devDefaults[name]
	return ok
}

// ---- guest mutation ops (all ephemeral; lost when the Simulation ends) ----

// Set creates or replaces the guest entry for name.
func (d *DevFS) Set(name string, e DevEntry) {
	d.mu.Lock()
	d.entries[name] = e
	d.mu.Unlock()
}

// Mkdir adds a DevDir entry.
func (d *DevFS) Mkdir(name string, mode uint32, uid, gid uint32) {
	d.Set(name, DevEntry{Kind: DevDir, Mode: mode, UID: uid, GID: gid})
}

// Symlink adds a DevSymlink entry.
func (d *DevFS) Symlink(name, target string, uid, gid uint32) {
	d.Set(name, DevEntry{Kind: DevSymlink, Mode: unix.S_IFLNK | 0o777, UID: uid, GID: gid, Symlink: target})
}

// Mknod records a guest mknod() under /dev/.  kind comes from the mode's file-type bits: S_IFCHR -> DevChar, S_IFBLK -> DevBlock (NOT always char -- udev creates block nodes).
func (d *DevFS) Mknod(name string, mode uint32, major, minor, uid, gid uint32) {
	kind := DevChar
	if mode&unix.S_IFMT == unix.S_IFBLK {
		kind = DevBlock
	}
	d.Set(name, DevEntry{Kind: kind, Mode: mode, UID: uid, GID: gid, Major: major, Minor: minor})
}

// Unlink adds a whiteout (hides the default or previous entry for future lookups; phase 4 removes the entry itself).
func (d *DevFS) Unlink(name string) {
	d.Set(name, DevEntry{Kind: DevWhiteout})
}

// Entries returns a snapshot of the guest-state entries (name -> entry).
func (d *DevFS) Entries() map[string]DevEntry {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make(map[string]DevEntry, len(d.entries))
	for k, v := range d.entries {
		out[k] = v
	}
	return out
}

// devListEntry is one name in a merged /dev/ listing (defaults + guest state, whiteouts applied).
type devListEntry struct {
	name  string
	entry DevEntry
}

// list merges guest-state entries with the static defaults: guest entries win on name collision; DevWhiteout entries hide the name entirely.  Result is name-sorted for deterministic getdents.  dir is the directory, "" for /dev itself, whose entries are listed: those that are directly in it, which only /dev has defaults of.
func (d *DevFS) list(dir string) []devListEntry {
	d.mu.RLock()
	defer d.mu.RUnlock()

	type acc struct {
		entry DevEntry
		ok    bool
	}
	merged := make(map[string]acc, len(devDefaults)+len(d.entries))
	for name, def := range devDefaults {
		if dir != "" {
			break // the defaults are all of /dev itself
		}
		switch def.kind {
		case DevSymlink:
			merged[name] = acc{DevEntry{Kind: DevSymlink, Mode: def.mode, UID: 0, GID: 0, Symlink: def.symlink}, true}
		case DevDir:
			merged[name] = acc{DevEntry{Kind: DevDir, Mode: def.mode, UID: 0, GID: 0}, true}
		default:
			merged[name] = acc{DevEntry{Kind: def.kind, Mode: def.mode, UID: 0, GID: 0, Major: def.major, Minor: def.minor}, true}
		}
	}
	if dir == "pts" && d.slaves != nil {
		for _, s := range d.slaves() {
			merged[strconv.Itoa(s.N)] = acc{s.entry(), true}
		}
	}
	for name, e := range d.entries {
		if parent, base := path.Split(name); strings.TrimSuffix(parent, "/") != dir {
			continue
		} else {
			name = base
		}
		if e.Kind == DevWhiteout {
			delete(merged, name)
			continue
		}
		merged[name] = acc{e, true}
	}

	out := make([]devListEntry, 0, len(merged))
	for name, a := range merged {
		if a.ok {
			out = append(out, devListEntry{name: name, entry: a.entry})
		}
	}
	sortDevList(out)
	return out
}

// devNameSort sorts a /dev listing by name (the "." and ".." entries are added by the caller, not here).
func sortDevList(list []devListEntry) {
	// insertion sort: /dev listings are small (dozens of entries)
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j].name < list[j-1].name; j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
}

// DevPath is the guest virtual path prefix of the default devtmpfs mount.
const DevPath = "/dev"

// splitDevPath splits a virtual path under /dev/ into ("", p=="/dev") or (relative name, true).  ok is false when p is not under /dev/.
func splitDevPath(p string) (name string, ok bool) {
	if p == "/dev" {
		return "", true
	}
	if !strings.HasPrefix(p, "/dev/") {
		return "", false
	}
	return p[len("/dev/"):], true
}

// ---- what the writes of a guest need of the table ----

// drop removes the guest entry for name, and no more (a default of the name is back).
func (d *DevFS) drop(name string) {
	d.mu.Lock()
	delete(d.entries, name)
	d.mu.Unlock()
}

// dropTree removes the guest entries for name and for the names below it.
func (d *DevFS) dropTree(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k := range d.entries {
		if k == name || strings.HasPrefix(k, name+"/") {
			delete(d.entries, k)
		}
	}
}

// hasBelow reports whether a name below the directory name is in the table, and not hidden: the defaults have none.
func (d *DevFS) hasBelow(name string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	for k, e := range d.entries {
		if strings.HasPrefix(k, name+"/") && e.Kind != DevWhiteout {
			return true
		}
	}
	return false
}

// hasEntry reports whether the table, and not a default, has the name.
func (d *DevFS) hasEntry(name string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	e, ok := d.entries[name]
	return ok && e.Kind != DevWhiteout
}

// rename moves the entry for from, and what is below it, to the name to, which is hidden as it was where a default has it.  A default of from is hidden.
func (d *DevFS) rename(from, to string) {
	e, _ := d.lookup(from)
	moved := map[string]DevEntry{to: e}
	d.mu.Lock()
	for k, v := range d.entries {
		if strings.HasPrefix(k, from+"/") {
			moved[to+strings.TrimPrefix(k, from)] = v
			delete(d.entries, k)
		}
	}
	delete(d.entries, to)
	delete(d.entries, from)
	for k, v := range moved {
		d.entries[k] = v
	}
	if _, isDefault := devDefaults[from]; isDefault {
		d.entries[from] = DevEntry{Kind: DevWhiteout}
	}
	d.mu.Unlock()
}
