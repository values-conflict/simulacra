// Package inode implements the Residual: a sparse database of per-path inode metadata (UID/GID/mode/device type/xattrs) for host-backed VFS layers, plus whiteout and opaque-directory markers.  Persisted as .simulacra-residual.json (format version 1) in the layer's directory.  The package is named for inodes rather than the Residual because the in-memory inode table of phase 3 is to share its record schema.
package inode

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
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

	// Atime and Mtime are the times the guest sees of the file, where the host's file cannot be given them (it is not the supervisor's user's: only its owner sets the times of a file).  A time the host's file has is not recorded.
	Atime *time.Time `json:"atime,omitempty"`
	Mtime *time.Time `json:"mtime,omitempty"`

	// Link, if it is not empty, says that this name is another name of the file at that path, in the same layer: the one record that says what the file is (its owner, mode, times and attributes) is that path's, so that every name agrees.  The path is the first name the file had in the layer, or the one that took its place when that was removed.
	Link string `json:"link,omitempty"`

	// Whiteout: hide this path (ENOENT); Opaque: additionally hide all lower-layer contents of this directory
	Whiteout bool `json:"whiteout,omitzero"` // omitempty would keep false
	Opaque   bool `json:"opaque,omitzero"`

	// XattrsRaw is how the file has the attributes whose names are not UTF-8, which JSON cannot hold as a name: the name in base64 (RFC 4648, URL alphabet, no padding), and the value.  It is for the file alone: in memory the names are in Xattrs, and this is empty.
	XattrsRaw map[string][]byte `json:"xattrs_raw,omitempty"`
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
	if src.Atime != nil {
		out.Atime = copyOf(src.Atime)
	}
	if src.Mtime != nil {
		out.Mtime = copyOf(src.Mtime)
	}
	if src.Link != "" {
		out.Link = src.Link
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
		Xattrs: maps.Clone(r.Xattrs), XattrsRaw: maps.Clone(r.XattrsRaw),
		Atime: copyOf(r.Atime), Mtime: copyOf(r.Mtime), Link: r.Link,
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
	entries *records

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

	// delay, if it is not zero, makes a burst of changes one write (see [Residual.SetDelay]): a change that comes within it of the last write is kept in memory, in pending until the file has it, and is written by timer, at the latest delay after the last write.  Every write replaces the whole file, so without it n changes cost n times the size of the file.
	delay     time.Duration
	pending   map[string]struct{}
	timer     *time.Timer
	lastWrite time.Time
	writes    int           // how many times the file was replaced, for the tests
	cost      time.Duration // how long the last write took, from which a layer that is large or a disk that is slow is given more time between them (see [Residual.wait])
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
		entries:  newRecords(nil),
	}
}

// residualFile is the document: the version, and beside it every path's record.  JSON cannot name what is not UTF-8, so the records of the paths that are not are under "raw", by the base64 of the path, and never beside the others; "raw" is not a path, which always begins with a slash.
type residualFile struct {
	Version int                        `json:"version"`
	Raw     map[string]*ResidualRecord `json:"raw,omitempty"`
	Entries map[string]*ResidualRecord `json:",embed"`
}

// rawName is how a name that is not UTF-8 is written in the file.
func rawName(name string) string { return base64.RawURLEncoding.EncodeToString([]byte(name)) }

// nameOf is the name that a raw one in the file stands for, which has to be one that is not UTF-8: a name that is has its own place, and two would be one path.
func nameOf(raw string) (string, error) {
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return "", fmt.Errorf("%q is not base64: %w", raw, err)
	}
	if utf8.Valid(b) {
		return "", fmt.Errorf("%q is %q, which is UTF-8 and so is not written raw", raw, b)
	}
	return string(b), nil
}

// forDisk is the record as the file has it: the names of its attributes that are not UTF-8 are raw ones.
func (r *ResidualRecord) forDisk() *ResidualRecord {
	out := r.Clone()
	for name, value := range out.Xattrs {
		if !utf8.ValidString(name) {
			if out.XattrsRaw == nil {
				out.XattrsRaw = make(map[string][]byte)
			}
			out.XattrsRaw[rawName(name)] = value
			delete(out.Xattrs, name)
		}
	}
	if len(out.Xattrs) == 0 {
		out.Xattrs = nil
	}
	return out
}

// fromDisk makes the names that the file has raw the ones they stand for.
func (r *ResidualRecord) fromDisk() error {
	for raw, value := range r.XattrsRaw {
		name, err := nameOf(raw)
		if err != nil {
			return fmt.Errorf("attribute name %w", err)
		}
		if r.Xattrs == nil {
			r.Xattrs = make(map[string][]byte)
		}
		r.Xattrs[name] = value
	}
	r.XattrsRaw = nil
	return nil
}

// Load reads and parses the Residual at path.  A missing file yields an empty writable Residual (the normal first-run condition).  A version != 1 (including missing version = 0) is a hard error, as is anything that saving again would not preserve: text that is not valid Unicode, a repeated key, or a field this version does not have, spelled exactly (the json package refuses all of these rather than repairing or dropping them).
func Load(path string, writable bool) (*Residual, error) {
	data, fi, err := readResidual(path) // the file's signature is taken before the read, so that a change during it shows up at the next refresh
	if errors.Is(err, os.ErrNotExist) {
		return New(path, writable), nil
	}
	if err != nil {
		return nil, fmt.Errorf("read Residual: %w", err)
	}
	entries, err := parse(data)
	if err != nil {
		return nil, err
	}

	r := New(path, writable)
	r.entries, r.disk, r.onDisk = newRecords(entries), data, true
	r.sig = sigOf(fi)
	r.settled = settledAt(now(), r.sig)
	return r, nil
}

// notRegular is the error for a Residual path that is not a regular file.  A symbolic link is refused (not followed, and not replaced): the file is read through one, but a save writes a new file and renames it over the path, which would leave the link a file and the target as it was; and a FIFO or a device is a read that waits.  The path of the file itself, which is spelled out where a Residual is asked for, is no trouble to give.
func notRegular(path string, mode os.FileMode) error {
	if mode&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symbolic link; a Residual is a file of its own, which each save replaces as a whole, so name the file that it leads to", path)
	}
	return fmt.Errorf("%s is not a regular file (it is %s)", path, mode.Type())
}

// readResidual reads the Residual file at path, and says what it was (taken before the read, from the file that is read).  The open refuses a symbolic link and does not wait for a FIFO, so what is read is the regular file that is at path, whatever is put there meanwhile.
func readResidual(path string) ([]byte, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) { // O_NOFOLLOW's answer for a link, a dangling one too
			return nil, nil, notRegular(path, os.ModeSymlink)
		}
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil { // coverage exception: the descriptor was opened a moment ago
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, notRegular(path, fi.Mode())
	}
	data, err := io.ReadAll(f)
	return data, fi, err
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
	for raw, rec := range file.Raw {
		name, err := nameOf(raw)
		if err == nil && !strings.HasPrefix(name, "/") {
			err = fmt.Errorf("%q is not an absolute path", name)
		}
		if err == nil && rec == nil {
			err = errors.New("is null, not an object")
		}
		if err != nil {
			return nil, fmt.Errorf("parse Residual: raw entry %w", err)
		}
		file.Entries[name] = rec
	}
	for k, rec := range file.Entries {
		if err := rec.fromDisk(); err != nil {
			return nil, fmt.Errorf("parse Residual: entry %q: %w", k, err)
		}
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
	fi, err := os.Lstat(r.Path) // the file itself: a link in its place is a problem, and is not followed
	if err == nil && !fi.Mode().IsRegular() {
		err = notRegular(r.Path, fi.Mode())
	}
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
	data, _, err := readResidual(r.Path)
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
	for p := range r.pending { // what has not been written is still the change of this Residual, over what others did
		if rec, ok := r.entries.lookup(p); ok {
			entries[p] = rec
		} else {
			delete(entries, p)
		}
	}
	r.entries, r.disk, r.onDisk = newRecords(entries), data, true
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
	return r.entries.get(p)
}

// Has reports whether p has an entry (even an all-nil one).
func (r *Residual) Has(p string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.entries.lookup(p)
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
	return r.storeLocked(p, fn(r.entries.get(p).clone()))
}

// Remove deletes p's entry and persists.  Removing a non-existent key is a no-op (but still persists, for write-lock hygiene under concurrent siblings).
func (r *Residual) Remove(p string) error { return r.Set(p, nil) }

// Txn is a change to several records that is persisted once, whole or not at all: what a rename does to a directory's records, and what making a name does to a whiteout and a record at once.  Its methods see what the change has done so far.
type Txn struct {
	r       *Residual
	pending map[string]*ResidualRecord // nil: deleted
}

// Get returns the record for p as the change stands (nil if none).  It must not be mutated; use [Txn.Edit] or [Txn.Set].
func (t *Txn) Get(p string) *ResidualRecord {
	if rec, ok := t.pending[p]; ok {
		return rec
	}
	return t.r.entries.get(p)
}

// Set makes rec the record for p; nil deletes it.
func (t *Txn) Set(p string, rec *ResidualRecord) { t.pending[p] = rec }

// Edit applies fn to a copy of the record for p (nil if none) and makes what it returns the record; nil deletes it.
func (t *Txn) Edit(p string, fn func(cur *ResidualRecord) *ResidualRecord) {
	t.pending[p] = fn(t.Get(p).clone())
}

// Under returns, in order, the paths that have a record as the change stands and are p or below it.  What it costs is what it finds, and not the records of the layer: the ones that the layer has are walked to from p, and the ones that the change has set are looked at, which are few.
func (t *Txn) Under(p string) []string {
	out := t.r.entries.under(p)
	if len(t.pending) == 0 {
		return out
	}
	prefix := p + "/"
	in := func(k string) bool { return k == p || p == "/" && k != "/" || strings.HasPrefix(k, prefix) }
	kept := out[:0]
	for _, k := range out {
		if rec, ok := t.pending[k]; !ok || rec != nil {
			kept = append(kept, k)
		}
	}
	added := false
	for k, rec := range t.pending {
		if _, had := t.r.entries.lookup(k); rec != nil && !had && in(k) {
			kept = append(kept, k)
			added = true
		}
	}
	if added {
		sort.Strings(kept)
	}
	return kept
}

// Links returns, in order, the paths whose record as the change stands is another name of a file (it has a Link), which a rename and a removal look through for the names that point to what they move or take away; there are few of them, where there may be many records.
func (t *Txn) Links() []string {
	var out []string
	for k := range t.r.entries.links {
		if rec, ok := t.pending[k]; !ok || rec != nil && rec.Link != "" {
			out = append(out, k)
		}
	}
	for k, rec := range t.pending {
		if _, had := t.r.entries.links[k]; rec != nil && rec.Link != "" && !had {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Transact runs fn, and persists everything it set as one write.  An error from fn, or from the write, leaves the records as they were.  fn holds the Residual: it works through t, and calls nothing else of r.
func (r *Residual) Transact(fn func(t *Txn) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	release, err := r.beginWriteLocked()
	if err != nil {
		return err
	}
	defer release()
	t := &Txn{r: r, pending: make(map[string]*ResidualRecord)}
	if err := fn(t); err != nil {
		return err
	}
	if r.Writable && r.Path != "" {
		for p, rec := range t.pending {
			if err := storable(p, rec); err != nil {
				return err
			}
		}
	}
	type previous struct {
		rec *ResidualRecord
		had bool
	}
	saved := make(map[string]previous, len(t.pending))
	for p, rec := range t.pending {
		old, had := r.entries.lookup(p)
		saved[p] = previous{old, had}
		if rec == nil {
			r.entries.del(p)
		} else {
			r.entries.put(p, rec)
		}
	}
	if err := r.persistLocked(slices.Collect(maps.Keys(t.pending))...); err != nil {
		for p, s := range saved {
			if s.had {
				r.entries.put(p, s.rec)
			} else {
				r.entries.del(p)
			}
		}
		return err
	}
	return nil
}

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
	previous, had := r.entries.lookup(p)
	if rec == nil {
		r.entries.del(p)
	} else {
		r.entries.put(p, rec)
	}
	err := r.persistLocked(p)
	switch {
	case err == nil:
	case had:
		r.entries.put(p, previous)
	default:
		r.entries.del(p)
	}
	return err
}

// storable reports why the format cannot hold rec for p, if it cannot: keys are absolute paths.  (A name that is not UTF-8 is held raw.)
func storable(p string, rec *ResidualRecord) error {
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("Residual key %q is not an absolute path: %w", p, syscall.EINVAL)
	}
	if rec != nil && len(rec.XattrsRaw) != 0 {
		return fmt.Errorf("Residual record of %q has raw attribute names, which only the file has: %w", p, syscall.EINVAL)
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
	rec := r.entries.get(p)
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
	rec := r.entries.get(p)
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
	return r.writeNowLocked()
}

// SetDelay makes a burst of changes one write: a change that comes less than d after the last write is kept in memory and written within d of it, with the others that come by then, and the first change after a quiet time is written at once, so that a file that cannot be written is the first change's error and not a later one's.  What the file holds can be as much as d behind the changes (more, if a write takes long: see [Residual.wait]), and a crash in that time loses them; [Residual.Close] and [Residual.Save] write them now.  A zero d (the default) writes every change before it returns.
func (r *Residual) SetDelay(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.delay = d
}

// Close writes what is waiting to be written, and stops waiting: the changes after it are written as they are made.
func (r *Residual) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.delay = 0
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	return r.flushLocked()
}

// flushLocked writes the changes that are waiting to be, over what the file holds now.
func (r *Residual) flushLocked() error {
	if len(r.pending) == 0 || !r.Writable || r.Path == "" {
		return nil
	}
	release, err := r.beginWriteLocked()
	if err != nil {
		return err
	}
	defer release()
	return r.writeNowLocked()
}

// flush is what the timer calls.
func (r *Residual) flush() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.timer = nil
	if err := r.flushLocked(); err != nil {
		r.armLocked() // whatever was wrong may not be, next time; the guest hears of it from the next change (Problem says it)
	}
}

// costShare is how many times as long as a write takes the file is left alone after it, so that writing it is at most a tenth of the time, whatever the file's size and the disk's speed are.
const costShare = 10

// wait is how long after a write a change is kept in memory before the next: the delay that was asked for, or costShare times the last write if that is longer.  A write replaces the whole file, so what it costs grows with the layer, and a delay that is right for a hundred records is a flush that never ends for a million.
func (r *Residual) wait() time.Duration { return max(r.delay, costShare*r.cost) }

// armLocked has the changes that are waiting written within the delay.
func (r *Residual) armLocked() {
	if r.timer == nil && r.delay > 0 {
		r.timer = time.AfterFunc(r.wait(), r.flush)
	}
}

// Entries returns a copy of the full entries map (for tests and diffing).
func (r *Residual) Entries() map[string]*ResidualRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]*ResidualRecord, len(r.entries.byPath))
	for k, v := range r.entries.byPath {
		out[k] = v
	}
	return out
}

// persistLocked atomically rewrites the Residual file (temp+fsync+rename).  The caller holds the directory lock and has just refreshed, so what is replaced is what this Residual last saw, with everything others did to it already adopted.  A failure is EIO, remembered until a write succeeds; the file is left as it was.
func (r *Residual) persistLocked(paths ...string) error {
	if !r.Writable || r.Path == "" {
		return nil
	}
	if r.delay > 0 && time.Since(r.lastWrite) < r.wait() { // in a burst: the next write has this one, and others
		if r.pending == nil {
			r.pending = make(map[string]struct{})
		}
		for _, p := range paths {
			r.pending[p] = struct{}{}
		}
		r.armLocked()
		return nil
	}
	return r.writeNowLocked()
}

// writeNowLocked replaces the file with what is in memory, which has everything that was waiting.
func (r *Residual) writeNowLocked() error {
	if !r.Writable || r.Path == "" {
		return nil
	}
	start := time.Now()
	err := r.rewriteLocked()
	r.noteWrite(err)
	if err != nil {
		return writeError(r.Path, err)
	}
	r.lastWrite, r.writes, r.cost = time.Now(), r.writes+1, time.Since(start)
	clear(r.pending)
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
	fi, _ := os.Lstat(r.Path)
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
	paths := r.entries.paths()
	var buf bytes.Buffer
	buf.Grow(64 * (len(paths) + 1))
	buf.WriteString(`{"version":` + strconv.Itoa(ResidualVersion))
	if len(r.entries.raw) > 0 { // the names that are not UTF-8: few, and encoded each time
		raw := make(map[string]*ResidualRecord, len(r.entries.raw))
		for p := range r.entries.raw {
			raw[rawName(p)] = r.entries.byPath[p].forDisk()
		}
		b, err := json.Marshal(raw, json.Deterministic(true), json.FormatNilSliceAsNull(true))
		if err != nil {
			return nil, err
		}
		buf.WriteString(`,"raw":`)
		buf.Write(b)
	}
	for _, p := range paths { // the text of each is kept from the last write, and made again only for what changed
		text, err := r.entries.text(p)
		if err != nil {
			return nil, err
		}
		buf.WriteByte(',')
		buf.Write(text)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// Clone returns a copy of r that shares nothing a caller could change through it (nil for nil).
func (r *ResidualRecord) Clone() *ResidualRecord { return r.clone() }

// Empty reports whether the record says nothing: no field, no attribute, no whiteout, and no opaque mark.  Such a record is the same as none, and is not kept.
func (r *ResidualRecord) Empty() bool {
	return r == nil || r.UID == nil && r.GID == nil && r.Mode == nil && r.DevType == nil && r.DevMajor == nil && r.DevMinor == nil && len(r.Xattrs) == 0 && len(r.XattrsRaw) == 0 && r.Atime == nil && r.Mtime == nil && r.Link == "" && !r.Whiteout && !r.Opaque
}
