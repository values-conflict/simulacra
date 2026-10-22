// Package inode implements the Residual: a sparse database of per-path inode metadata (UID/GID/mode/device type/xattrs) for host-backed VFS layers, plus whiteout and opaque-directory markers.  Persisted as .simulacra-residual.json (format version 1) in the layer's directory.  The package is named for inodes rather than the Residual because the in-memory inode table of phase 3 is to share its record schema.
package inode

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	// encoding/json/v2, ahead of the go.mod floor reaching the release that has it in the standard library (go 1.27), where this module is only an alias for it
	"github.com/go-json-experiment/json"
)

// ResidualFileName is the reserved filename for the Residual database at every overlay root.  The VFS hides it from guests (ENOENT on read, EACCES on create).
const ResidualFileName = ".simulacra-residual.json"

// ResidualVersion is the only Residual format version this simulacra understands.  Load refuses any other value (including the missing-version zero value) with a hard error.
const ResidualVersion = 1

// InodeDevType is the device-node kind recorded in a Residual entry.  Deliberately NOT S_IFBLK/S_IFCHR values: both exceed uint8 range and would silently truncate.
type InodeDevType uint8

const (
	DevTypeNone  InodeDevType = 0
	DevTypeBlock InodeDevType = 1 // corresponds to S_IFBLK
	DevTypeChar  InodeDevType = 2 // corresponds to S_IFCHR
)

// FilePermBits holds exactly the lower 12 permission bits of a Unix mode word: setuid (04000), setgid (02000), sticky (01000), and rwxrwxrwx (0777).  File-type bits (S_IFMT, >= 010000) are explicitly excluded; passing them to NewFilePermBits is an error.
//
// JSON representation: a 4-digit zero-padded octal string ("0644", "4755", "0000").
type FilePermBits uint16

// NewFilePermBits converts a raw mode word to FilePermBits, rejecting any file-type bits (raw > 07777).
func NewFilePermBits(raw uint32) (FilePermBits, error) {
	if raw > 0o7777 {
		return 0, fmt.Errorf("FilePermBits: raw mode 0%o contains file-type bits; only the lower 12 permission bits are valid", raw)
	}
	return FilePermBits(raw), nil
}

func (p FilePermBits) MarshalJSON() ([]byte, error) {
	return []byte(`"` + fmt.Sprintf("%04o", p) + `"`), nil
}

func (p *FilePermBits) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	v, err := strconv.ParseUint(s, 8, 16)
	if err != nil {
		return fmt.Errorf("FilePermBits: %w", err)
	}
	if v > 0o7777 {
		return fmt.Errorf("FilePermBits: value %s exceeds 07777 (extra bits indicate a writer bug)", s)
	}
	*p = FilePermBits(v)
	return nil
}

// ResidualRecord is one path's Residual entry.  All fields are optional: absent means no override of the real filesystem.  Xattrs maps xattr name to value; a nil value is a whiteout (the xattr was explicitly deleted and must be hidden even if the real file carries it).
type ResidualRecord struct {
	UID *uint32 `json:"uid,omitempty"`
	GID *uint32 `json:"gid,omitempty"`
	// Mode holds permission bits only: stat shows (real mode & S_IFMT) | Mode, except for device nodes.
	Mode *FilePermBits `json:"mode,omitempty"`
	// DevType and the numbers describe a device node, whose S_IFMT it supplies.  On the real filesystem the node is a regular file (the supervisor cannot create real device nodes as non-root).
	DevType  *InodeDevType `json:"devtype,omitempty"`
	DevMajor *uint32       `json:"devmajor,omitempty"`
	DevMinor *uint32       `json:"devminor,omitempty"`

	// Xattrs: name -> value; nil value = whiteout (overrides any real-file value)
	Xattrs map[string][]byte `json:"xattrs,omitempty"`

	// Whiteout: hide this path (ENOENT); Opaque: additionally hide all lower-layer contents of this directory
	Whiteout bool `json:"whiteout,omitzero"` // omitempty would keep false
	Opaque   bool `json:"opaque,omitzero"`
}

// Merge returns a copy of r with every explicitly-set field of src applied on top (whole-record copy-up semantics, phase 4 metadata writes).
func (r *ResidualRecord) Merge(src *ResidualRecord) *ResidualRecord {
	out := *r
	if src.UID != nil {
		v := *src.UID
		out.UID = &v
	}
	if src.GID != nil {
		v := *src.GID
		out.GID = &v
	}
	if src.Mode != nil {
		v := *src.Mode
		out.Mode = &v
	}
	if src.DevType != nil {
		v := *src.DevType
		out.DevType = &v
	}
	if src.DevMajor != nil {
		v := *src.DevMajor
		out.DevMajor = &v
	}
	if src.DevMinor != nil {
		v := *src.DevMinor
		out.DevMinor = &v
	}
	if src.Xattrs != nil {
		// always a fresh map: out is a shallow copy of r, and writing into r's map through it would mutate the base record
		out.Xattrs = make(map[string][]byte, len(r.Xattrs)+len(src.Xattrs))
		for k, v := range r.Xattrs {
			out.Xattrs[k] = v
		}
		for k, v := range src.Xattrs {
			out.Xattrs[k] = v
		}
	}
	if src.Whiteout {
		out.Whiteout = true
	}
	if src.Opaque {
		out.Opaque = true
	}
	return &out
}

// clone returns a copy of r that shares nothing a caller could change through it (nil for nil).
func (r *ResidualRecord) clone() *ResidualRecord {
	if r == nil {
		return nil
	}
	return &ResidualRecord{
		UID: copyOf(r.UID), GID: copyOf(r.GID), Mode: copyOf(r.Mode),
		DevType: copyOf(r.DevType), DevMajor: copyOf(r.DevMajor), DevMinor: copyOf(r.DevMinor),
		Xattrs:   maps.Clone(r.Xattrs),
		Whiteout: r.Whiteout, Opaque: r.Opaque,
	}
}

func copyOf[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// Residual is the database of virtual-path -> ResidualRecord for one VFS layer.  Writable controls persistence: writable Residuals persist every mutation atomically (temp+fsync+rename); read-only Residuals are reference-only and never written.  Reads are served from memory, which [Residual.Refresh] keeps in step with changes others make to the file; a change that cannot be adopted leaves the last good copy in service and fails writes until the file is fixed (see [Residual.Problem]).
type Residual struct {
	// Path is the on-disk location of .simulacra-residual.json (empty for a purely in-memory Residual, which never persists).
	Path string

	Writable bool

	mu      sync.Mutex
	entries map[string]*ResidualRecord

	// disk is the file's content as last read or written, when onDisk
	disk   []byte
	onDisk bool

	// sig is what a stat said of the file when it was last examined (taken before it was read, so a change during the read shows up next time), and settled that the examination came late enough after the file's last change that a later change cannot hide behind the same timestamps (see [racyWindow]).  Only a settled signature is trusted without reading the file.
	sig     fileSig
	settled bool

	// fileErr is why the file as found cannot be adopted (it was removed, is unreadable, or does not parse), for as long as it stays that way: the last good copy stays in service, and writes fail with it.  It is not sticky: a file that is usable again clears it.
	// Idea, not built: the operator cannot ask a running simulation to write its last good copy back over a bad file, because `simulacra run` has no control channel (the signals it might use are proxied to the guest), so the only repair today is to put a valid file there, which the next refresh adopts.  Daemon mode is the channel: a request there could write the last good copy with the file check skipped.  Without a channel, the supervisor could write that copy beside the file (hidden from the guest like [ResidualFileName]) when it first sees the problem, for the operator to move into place.
	fileErr error

	// writeErr is why the last write failed, until one succeeds: a full disk and a flaky network filesystem both recover, and a failed write leaves no trace in memory, so the next write simply tries again.
	writeErr error
}

// fileSig is what a stat tells of the Residual file: enough to notice, cheaply, that it was replaced or edited.  The zero value matches no file.
type fileSig struct {
	dev, ino     uint64
	size         int64
	mtime, ctime int64 // nanoseconds since the epoch
}

// racyWindow is how long after a file's last change a stat cannot be trusted to tell that it changed again: timestamps are as coarse as the filesystem makes them (a kernel tick, a second, FAT's two), so a second edit of the same size can leave the file looking untouched.  Within the window the file's content is compared instead, as git does for entries that are "racily clean".
const racyWindow = 2 * time.Second

// now is the clock, for tests.
var now = time.Now

// settledAt reports whether a file with signature sig, examined at t, was examined late enough for the signature to be trusted from then on.
func settledAt(t time.Time, sig fileSig) bool {
	return t.Sub(time.Unix(0, max(sig.mtime, sig.ctime))) >= racyWindow
}

// New returns an empty Residual for a file that does not exist yet (or for none, with an empty path); nothing is read from or written to disk.
func New(path string, writable bool) *Residual {
	return &Residual{
		Path:     path,
		Writable: writable,
		entries:  make(map[string]*ResidualRecord),
	}
}

// residualFile is the document: the version, and beside it every path's record.
type residualFile struct {
	Version int                        `json:"version"`
	Entries map[string]*ResidualRecord `json:",embed"`
}

// Load reads and parses the Residual at path.  A missing file yields an empty writable Residual (the normal first-run condition).  A version != 1 (including missing version = 0) is a hard error, as is anything that saving again would not preserve: text that is not valid Unicode, a repeated key, or a field this version does not have, spelled exactly (the json package refuses all of these rather than repairing or dropping them).
func Load(path string, writable bool) (*Residual, error) {
	fi, err := os.Stat(path) // before the read, so that a change during it shows up at the next refresh
	if errors.Is(err, os.ErrNotExist) {
		return New(path, writable), nil
	}
	if err != nil {
		return nil, fmt.Errorf("read Residual: %w", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read Residual: %w", err)
	}
	entries, err := parse(data)
	if err != nil {
		return nil, err
	}

	r := New(path, writable)
	r.entries, r.disk, r.onDisk = entries, data, true
	r.sig = sigOf(fi)
	r.settled = settledAt(now(), r.sig)
	return r, nil
}

// parse reads the contents of a Residual file, refusing anything that saving it again would not preserve.
func parse(data []byte) (map[string]*ResidualRecord, error) {
	// the version first, so that a newer file is reported as that rather than by whatever it added
	var head struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return nil, fmt.Errorf("parse Residual: %w", err)
	}
	if head.Version != ResidualVersion {
		return nil, fmt.Errorf(".simulacra-residual.json: unsupported version %d (this simulacra supports version 1 only; upgrade simulacra to read this Residual)", head.Version)
	}
	var file residualFile
	if err := json.Unmarshal(data, &file, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("parse Residual: %w", err)
	}
	for k, rec := range file.Entries {
		if !strings.HasPrefix(k, "/") {
			return nil, fmt.Errorf("parse Residual: key %q does not start with \"/\"; all file-metadata keys must be absolute paths", k)
		}
		if rec == nil {
			return nil, fmt.Errorf("parse Residual: entry %q is null, not an object", k)
		}
	}
	if file.Entries == nil {
		file.Entries = make(map[string]*ResidualRecord)
	}
	return file.Entries, nil
}

// Refresh adopts what others have done to the file since this Residual last looked: an edit, a replacement, a sibling simulation's writes, a file that has appeared.  The VFS calls it once per path resolution, so what the guest sees follows the file.
//
// The cost is one stat when nothing has changed.  The stat's answer (device, inode, size, and modification and change times) is trusted only once it has outlived [racyWindow]; before that the content is compared, so an edit that leaves the timestamps alone is not missed.  The change time is what catches `cp -p` over the file, which keeps the modification time and the size.
//
// A file that cannot be adopted (removed, unreadable, newer version, corrupt) leaves the last good copy in service and is reported by [Residual.Problem]; it is looked at again whenever it changes, and adopted as soon as it is usable.
//
// Idea, not built: inotify on the layer directory (not on the file, which every write replaces) for the names this file takes, IN_CREATE, IN_MOVED_TO, IN_CLOSE_WRITE, IN_DELETE, and IN_MOVED_FROM, would turn the stat into a read of a "dirty" flag, with the stat kept as the fallback where inotify is unavailable and after IN_Q_OVERFLOW.  It is worth building only if profiling shows the stat in path resolution; the watch would be on the supervisor's own file, not a path from the guest.
func (r *Residual) Refresh() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.refreshLocked()
}

func (r *Residual) refreshLocked() {
	if r.Path == "" {
		return
	}
	fi, err := os.Stat(r.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !r.onDisk {
			r.setFileErr(nil) // there never was a file, and there is none now: nothing is wrong, whatever was before
			return
		}
		r.settled = false // whatever comes back is looked at afresh
		r.setFileErr(fmt.Errorf("stat Residual: %w", err))
		return
	}
	sig := sigOf(fi)
	if r.settled && sig == r.sig {
		return
	}
	data, err := os.ReadFile(r.Path)
	if err != nil {
		r.settled = false
		r.setFileErr(fmt.Errorf("read Residual: %w", err))
		return
	}
	r.sig, r.settled = sig, settledAt(now(), sig)
	if r.onDisk && bytes.Equal(data, r.disk) {
		r.setFileErr(nil) // touched, or the same bytes put back
		return
	}
	entries, err := parse(data)
	if err != nil {
		r.setFileErr(err)
		return
	}
	r.entries, r.disk, r.onDisk = entries, data, true
	r.setFileErr(nil)
	slog.Info("Residual changed on disk; adopted", "path", r.Path)
}

// setFileErr records why the file cannot be adopted (nil: it can), saying so once per change of reason.
func (r *Residual) setFileErr(err error) {
	switch {
	case err != nil && (r.fileErr == nil || err.Error() != r.fileErr.Error()):
		slog.Warn("Residual on disk cannot be used; serving the last good copy, and metadata writes on this mount return EIO until the file is usable", "path", r.Path, "err", err)
	case err == nil && r.fileErr != nil:
		slog.Info("Residual on disk is usable again", "path", r.Path)
	}
	r.fileErr = err
}

// noteWrite records the outcome of a write, saying so when it changes.
func (r *Residual) noteWrite(err error) {
	switch {
	case err != nil && r.writeErr == nil:
		slog.Warn("Residual write failed; metadata writes on this mount return EIO until one succeeds", "path", r.Path, "err", err)
	case err == nil && r.writeErr != nil:
		slog.Info("Residual writes work again", "path", r.Path)
	}
	r.writeErr = err
}

// Problem is why metadata writes to this Residual fail now, if they do: the file as found cannot be adopted, or the last write failed.  Reads are unaffected.  Nil when healthy.
func (r *Residual) Problem() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return cmp.Or(r.fileErr, r.writeErr)
}

// writeError is err as the guest meets it: EIO, as from a failing disk.
func writeError(path string, err error) error {
	return fmt.Errorf("Residual write: %s: %w: %w", path, syscall.EIO, err)
}

// PathOf returns the Residual path for a layer root directory.
func PathOf(layerDir string) string { return filepath.Join(layerDir, ResidualFileName) }

// Get returns the record for virtual path p (nil if absent).  The returned record must not be mutated; use Set/Update for changes.
func (r *Residual) Get(p string) *ResidualRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.entries[p]
}

// Has reports whether p has an entry (even an all-nil one).
func (r *Residual) Has(p string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.entries[p]
	return ok
}

// Set stores rec for p and persists (writable Residuals only).  A nil rec deletes the entry.
func (r *Residual) Set(p string, rec *ResidualRecord) error {
	return r.Update(p, func(*ResidualRecord) *ResidualRecord { return rec })
}

// Update applies fn to a copy of the record for p (nil if none) and persists what it returns (nil to delete).  Every write is a read-modify-write of the file as it is now: what others have done to it is adopted first, under the directory lock, so their changes to other paths survive this one.
func (r *Residual) Update(p string, fn func(cur *ResidualRecord) *ResidualRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	release, err := r.beginWriteLocked()
	if err != nil {
		return err
	}
	defer release()
	return r.storeLocked(p, fn(r.entries[p].clone()))
}

// Remove deletes p's entry and persists.  Removing a non-existent key is a no-op (but still persists, for write-lock hygiene under concurrent siblings).
func (r *Residual) Remove(p string) error { return r.Set(p, nil) }

// beginWriteLocked prepares a write to a persistent Residual: it takes the lock on the layer directory (which serializes the simulations writing the file there) and adopts, under it, what others have done to the file.  A file that cannot be adopted fails the write with EIO, and the file is left as it is.  The returned function lets the lock go.
func (r *Residual) beginWriteLocked() (release func(), err error) {
	if !r.Writable || r.Path == "" {
		return func() {}, nil
	}
	release = lockDir(filepath.Dir(r.Path))
	if r.refreshLocked(); r.fileErr != nil {
		release()
		return nil, writeError(r.Path, r.fileErr)
	}
	return release, nil
}

// storeLocked makes rec (nil to delete) the record for p and persists.  A record that cannot be persisted is not kept: memory never claims what the file does not hold.
func (r *Residual) storeLocked(p string, rec *ResidualRecord) error {
	if r.Writable && r.Path != "" {
		if err := storable(p, rec); err != nil {
			return err // this record's fault alone: others can still be written
		}
	}
	previous, had := r.entries[p]
	if rec == nil {
		delete(r.entries, p)
	} else {
		r.entries[p] = rec
	}
	err := r.persistLocked()
	switch {
	case err == nil:
	case had:
		r.entries[p] = previous
	default:
		delete(r.entries, p)
	}
	return err
}

// storable reports why the format cannot hold rec for p, if it cannot: keys are absolute paths, and JSON text cannot carry names that are not UTF-8.
func storable(p string, rec *ResidualRecord) error {
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("Residual key %q is not an absolute path: %w", p, syscall.EINVAL)
	}
	if !utf8.ValidString(p) {
		return fmt.Errorf("Residual cannot record the path %q, which is not UTF-8: %w", p, syscall.EILSEQ)
	}
	if rec != nil {
		for name := range rec.Xattrs {
			if !utf8.ValidString(name) {
				return fmt.Errorf("Residual cannot record the attribute name %q, which is not UTF-8: %w", name, syscall.EILSEQ)
			}
		}
	}
	return nil
}

// MarkWhiteout sets the whiteout flag for p (plus opaque when set) and persists.
func (r *Residual) MarkWhiteout(p string, opaque bool) error {
	return r.Update(p, func(cur *ResidualRecord) *ResidualRecord {
		if cur == nil {
			cur = &ResidualRecord{}
		}
		cur.Whiteout = true
		if opaque {
			cur.Opaque = true
		}
		return cur
	})
}

// XattrSet records an xattr value for p; a nil value is a whiteout (explicit deletion, hiding any real-file value).
func (r *Residual) XattrSet(p, name string, value []byte) error {
	return r.Update(p, func(cur *ResidualRecord) *ResidualRecord {
		if cur == nil {
			cur = &ResidualRecord{}
		}
		if cur.Xattrs == nil {
			cur.Xattrs = make(map[string][]byte)
		}
		cur.Xattrs[name] = value
		return cur
	})
}

// XattrGet returns the Residual-authoritative xattr value for (p, name):
//   - (value, true): non-nil Residual value (authoritative; never falls through to the real FS)
//   - (nil, true):   whiteout (the xattr was explicitly deleted)
//   - (nil, false):  not in the Residual (caller falls through to the real FS)
func (r *Residual) XattrGet(p, name string) (value []byte, present bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec := r.entries[p]
	if rec == nil || rec.Xattrs == nil {
		return nil, false
	}
	v, ok := rec.Xattrs[name]
	return v, ok
}

// XattrNames returns the Residual xattr names for p (nil if none).
func (r *Residual) XattrNames(p string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec := r.entries[p]
	if rec == nil || rec.Xattrs == nil {
		return nil
	}
	names := make([]string, 0, len(rec.Xattrs))
	for n := range rec.Xattrs {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Save forces an explicit persist of the current in-memory state, over whatever the file holds now provided that is usable.
func (r *Residual) Save() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	release, err := r.beginWriteLocked()
	if err != nil {
		return err
	}
	defer release()
	return r.persistLocked()
}

// Entries returns a copy of the full entries map (for tests and diffing).
func (r *Residual) Entries() map[string]*ResidualRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]*ResidualRecord, len(r.entries))
	for k, v := range r.entries {
		out[k] = v
	}
	return out
}

// persistLocked atomically rewrites the Residual file (temp+fsync+rename).  The caller holds the directory lock and has just refreshed, so what is replaced is what this Residual last saw, with everything others did to it already adopted.  A failure is EIO, remembered until a write succeeds; the file is left as it was.
func (r *Residual) persistLocked() error {
	if !r.Writable || r.Path == "" {
		return nil
	}
	err := r.rewriteLocked()
	r.noteWrite(err)
	if err != nil {
		return writeError(r.Path, err)
	}
	return nil
}

func (r *Residual) rewriteLocked() error {
	data, err := r.marshalLocked()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(r.Path), ResidualFileName+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // gone already after a successful rename
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), r.Path)
	}
	if err != nil {
		return err
	}
	// what the file looks like now, which the next refresh compares against; if the stat fails the zero signature matches nothing, so the next refresh looks at the file
	fi, _ := os.Stat(r.Path)
	r.disk, r.onDisk = data, true
	r.sig, r.settled = sigOf(fi), true // trusted at once: the inode is new, and an in-place edit of it within the same timestamp tick, keeping its size, is not worth reading the whole file at every resolution of a write-heavy run
	return nil
}

// lockDir takes an exclusive flock on dir, which serializes the simulations writing the Residual in it, and returns the function that releases it.  The lock is on the directory because every write replaces the file.  Best effort: where flock is unsupported there is no protection from a concurrent writer.
func lockDir(dir string) (unlock func()) {
	f, err := os.Open(dir)
	if err != nil {
		return func() {} // the write that follows reports the trouble
	}
	for err := error(syscall.EINTR); err == syscall.EINTR; {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
	}
	return func() { f.Close() } //nolint:errcheck // closing releases the lock
}

// marshalLocked renders the Residual as JSON: "version" first, then all path keys in ascending byte order (deterministic, jq --sort-keys compatible).  A nil slice must be written as null: as an xattr value it is a whiteout, which "" would turn into an empty attribute.
func (r *Residual) marshalLocked() ([]byte, error) {
	return json.Marshal(residualFile{ResidualVersion, r.entries}, json.Deterministic(true), json.FormatNilSliceAsNull(true))
}
