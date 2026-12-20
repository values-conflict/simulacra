//go:build linux

// The writable layer that is a directory of the host.  Its files are real: a guest's kernel opens and writes them, so the supervisor makes, moves and removes them with the same calls, and keeps what the host's files cannot say in the layer's Residual: who owns an entry (the supervisor's user owns every file it makes), the mode bits the host should not carry (setuid, setgid, sticky, and an owner's access it must keep), device nodes, extended attributes, and the names that a layer above hides.  A record is kept only for what differs from the file ("a stale Residual entry is worse than none"), and what a layer below recorded of an entry is carried into the layer's own record when the entry is changed, since the first record found from the top is the whole of it.

package vfs

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/values-conflict/simulacra/pkg/vfs/inode"
	"golang.org/x/sys/unix"
)

// dirStore is the Store of layer w of m, a directory of the host.
type dirStore struct {
	v *VirtualFS
	m *Mount
	w int
	l Layer
}

var _ Store = (*dirStore)(nil)

// meta is what the guest is to see of an entry: its type and permission bits, and owner.
type meta struct {
	mode     uint32
	uid, gid uint32
}

// realPerm is the permission bits the host's file has for an entry that the guest sees with mode.  The guest's own kernel is the supervisor's user, so its access to the file has to stay the owner's, whatever the guest has set; and the bits that are not access (setuid, setgid, sticky) are not the host's to carry.  What the guest sees besides is the record's.
func realPerm(mode uint32) os.FileMode {
	perm := mode & 0o777
	if mode&unix.S_IFMT == unix.S_IFDIR {
		return os.FileMode(perm | 0o700)
	}
	return os.FileMode(perm | 0o600)
}

// stat is what the host says of the layer's own entry at rel.
func (s *dirStore) stat(rel string) (*syscall.Stat_t, error) {
	info, err := s.l.Backend.Lstat(rel)
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok { // coverage exception: a host directory's files always have one
		return nil, syscall.EIO
	}
	return st, nil
}

// recordFor is the record that makes the host's file st look to the guest as m says, which is only what differs from it, and what carry has of attributes, times, the name it is a link of, and the mark that hides what is below.  nil where the file says all there is to say.
func recordFor(st *syscall.Stat_t, m meta, carry *inode.ResidualRecord, major, minor uint32) *inode.ResidualRecord {
	rec := &inode.ResidualRecord{}
	if carry != nil {
		rec.Xattrs = maps.Clone(carry.Xattrs)
		rec.Atime, rec.Mtime, rec.Link = carry.Atime, carry.Mtime, carry.Link
		rec.Opaque = carry.Opaque
	}
	if m.uid != st.Uid {
		uid := m.uid
		rec.UID = &uid
	}
	if m.gid != st.Gid {
		gid := m.gid
		rec.GID = &gid
	}
	kind := m.mode & unix.S_IFMT
	if kind != unix.S_IFLNK && m.mode&0o7777 != uint32(st.Mode)&0o7777 {
		perm := inode.FilePermBits(m.mode & 0o7777)
		rec.Mode = &perm
	}
	if kind == unix.S_IFCHR || kind == unix.S_IFBLK {
		devType := inode.DevTypeChar
		if kind == unix.S_IFBLK {
			devType = inode.DevTypeBlock
		}
		rec.DevType, rec.DevMajor, rec.DevMinor = &devType, &major, &minor
	}
	if rec.Empty() {
		return nil
	}
	return rec
}

// carried is the record to start from for rel, which a change is to give a whole record of its own: the layer's own, or, if it has none, what the layers below recorded (without the marks that hide what is below, which are theirs).
func carried(t *inode.Txn, rel string, hit *layerHit) *inode.ResidualRecord {
	if rec := t.Get(rel); rec != nil {
		return rec.Clone()
	}
	if hit != nil && hit.Rec != nil {
		rec := hit.Rec.Clone()
		rec.Whiteout, rec.Opaque, rec.Link = false, false, "" // the marks, and the name of a file, are the layer's that has them
		return rec
	}
	return &inode.ResidualRecord{}
}

// recordPath is the path whose record says what the entry at rel is: its own, or where it is another name of a file of this layer, the first name the file had.
func (s *dirStore) recordPath(rel string, hit *layerHit) string {
	if hit != nil && hit.RecPath != "" && hit.RecLay == s.w {
		return hit.RecPath
	}
	return rel
}

// record runs fn as one write of the layer's Residual.  A layer with none (residual=off) has nowhere to keep what the host's file cannot say: EPERM.
func (s *dirStore) record(fn func(t *inode.Txn)) error {
	if s.l.Residual == nil {
		return syscall.EPERM
	}
	return s.l.Residual.Transact(func(t *inode.Txn) error {
		fn(t)
		return nil
	})
}

// keepMade records what the guest is to see of an entry that was just made, in place of whatever the layer recorded of the name before (a whiteout, among others).  A layer with no Residual keeps the host's owner and mode of it; what only a record can say is EPERM there.
func (s *dirStore) keepMade(rel string, rec *inode.ResidualRecord) error {
	if s.l.Residual == nil {
		if rec != nil && (rec.DevType != nil || len(rec.Xattrs) > 0 || rec.Opaque) {
			return syscall.EPERM
		}
		return nil
	}
	return s.record(func(t *inode.Txn) {
		for _, p := range t.Under(rel) {
			if p != rel {
				t.Set(p, nil) // what was recorded of a name below one that was removed
			}
		}
		t.Set(rel, rec)
	})
}

// discard takes back an entry that was just made and could not be kept.
func (s *dirStore) discard(rel string) {
	s.l.Backend.Unlink(rel) //nolint:errcheck // it was made a moment ago; the failure being returned says more
}

func (s *dirStore) Kind(rel string) (uint32, error) {
	if whitedOut(s.l, rel) {
		return 0, syscall.ENOENT
	}
	st, err := s.stat(rel)
	if err != nil {
		return 0, err
	}
	return st.Mode, nil
}

// mayChange reports whether the supervisor may change the host's file st: it is its user's, or the supervisor has the capability to change what is not.
func (s *dirStore) mayChange(st *syscall.Stat_t) bool {
	return st.Uid == uint32(os.Geteuid()) || s.v.has(unix.CAP_FOWNER)
}

// giveTo has the host's file at rel owned as the guest is to see it, where the supervisor has the capability (CAP_CHOWN) to: the host's file then says it, and nothing is recorded of it.  What the host refuses is the record's, as it is where the supervisor has none; st is what the host says of the file after.
func (s *dirStore) giveTo(rel string, st *syscall.Stat_t, uid, gid uint32) *syscall.Stat_t {
	if (st.Uid == uid && st.Gid == gid) || !s.v.has(unix.CAP_CHOWN) {
		return st
	}
	if err := s.l.Backend.Lchown(rel, int(uid), int(gid)); err != nil {
		return st
	}
	if after, err := s.stat(rel); err == nil {
		return after
	}
	return st // coverage exception: it was there a moment ago
}

// make makes an entry with the host call create, and keeps what the guest is to see of it.
func (s *dirStore) make(rel string, mode, uid, gid uint32, rdev uint64, create func() error) error {
	return s.l.Backend.Mutate(func() error {
		if err := create(); err != nil {
			return err
		}
		st, err := s.stat(rel)
		if err != nil { // coverage exception: it was made a moment ago
			return err
		}
		st = s.giveTo(rel, st, uid, gid)
		if err := s.keepMade(rel, recordFor(st, meta{mode, uid, gid}, nil, unix.Major(rdev), unix.Minor(rdev))); err != nil {
			s.discard(rel)
			return err
		}
		return nil
	})
}

// madePerm is the permission bits to make an entry with that the guest is to see with mode.  A layer with a Residual makes it with the owner's access (realPerm) and records what the guest is to see; one with none has only the host's file to say it, and makes the entry with the bits that the guest asked for, as the kernel does.  A regular file is the exception that its first open has to be able to use, which AfterOpen of its WriteTarget puts right.
func (s *dirStore) madePerm(mode uint32) os.FileMode {
	if s.l.Residual == nil && mode&unix.S_IFMT != unix.S_IFREG {
		return os.FileMode(mode & 0o777)
	}
	return realPerm(mode)
}

// idBits is the bits of a file of type mode that make a program run as its owner (or group), which are what only a record could say of one in a layer that has no Residual: the setuid bit, and the setgid bit of anything but a directory (a directory's is the user who owns it to give).
func idBits(mode uint32) uint32 {
	if mode&unix.S_IFMT == unix.S_IFDIR {
		return 0o4000
	}
	return 0o6000
}

// hostFileMode is the mode that the host's own file is to have for one that the guest is to see with mode, in a layer that has no Residual to say the rest of it: the nine bits, and the sticky bit, and the setgid bit of a directory, which the user who owns a directory may give it.  The setuid bit, and the setgid bit of a file, are what only a record could say (a file that another user runs as its owner): Chmod refuses them, and the host's file has one only where it had it already (have, the [idBits] of the file as it is, which a mode that keeps them leaves).
func hostFileMode(mode, have uint32) os.FileMode {
	m := os.FileMode(mode & 0o777)
	if mode&0o1000 != 0 {
		m |= os.ModeSticky
	}
	if mode&0o2000 != 0 && (mode&unix.S_IFMT == unix.S_IFDIR || have&0o2000 != 0) {
		m |= os.ModeSetgid
	}
	if mode&0o4000 != 0 && have&0o4000 != 0 {
		m |= os.ModeSetuid
	}
	return m
}

func (s *dirStore) Mkdir(rel string, perm, uid, gid uint32) error {
	mode := unix.S_IFDIR | perm&0o7777
	return s.make(rel, mode, uid, gid, 0, func() error {
		if err := s.l.Backend.Mkdir(rel, s.madePerm(mode)); err != nil {
			return err
		}
		if s.l.Residual == nil && mode&0o3000 != 0 { // os.Root makes a directory with the nine bits, and no more
			return s.l.Backend.Chmod(rel, hostFileMode(mode, 0))
		}
		return nil
	})
}

func (s *dirStore) Symlink(target, rel string, uid, gid uint32) error {
	return s.make(rel, unix.S_IFLNK|0o777, uid, gid, 0, func() error { return s.l.Backend.Symlink(target, rel) })
}

func (s *dirStore) Mknod(rel string, mode uint32, rdev uint64, uid, gid uint32) error {
	var create func() error
	switch mode & unix.S_IFMT {
	case 0, unix.S_IFREG:
		mode = unix.S_IFREG | mode&0o7777
		create = func() error { return s.l.Backend.MknodAsRegular(rel, realPerm(mode)) }
	case unix.S_IFIFO:
		create = func() error { return s.l.Backend.Mkfifo(rel, s.madePerm(mode)) }
	case unix.S_IFSOCK:
		create = func() error { return s.l.Backend.MknodSocket(rel, s.madePerm(mode)) }
	case unix.S_IFCHR, unix.S_IFBLK:
		// the host's file is a regular one, which the supervisor can make; the record says what it stands for
		create = func() error { return s.l.Backend.MknodAsRegular(rel, realPerm(mode)) }
	default:
		return syscall.EINVAL
	}
	return s.make(rel, mode, uid, gid, rdev, create)
}

// Link makes newRel another name of the file at oldRel, a real hard link, so that its inode, its link count and its data are the host's own.  What the layer records of the file (its owner, mode, times and attributes) is kept once, under the first name the file had, and the new name has only a record that says so, so that every name agrees and a change by any is a change of all.
func (s *dirStore) Link(oldRel, newRel string) error {
	return s.l.Backend.Mutate(func() error {
		if err := s.l.Backend.Link(oldRel, newRel); err != nil {
			return err
		}
		if s.l.Residual == nil {
			return nil // nothing is recorded of the file, which the host says all of
		}
		hit, err := s.v.lookupComponent(s.m, oldRel)
		if err == nil {
			first := s.recordPath(oldRel, hit)
			err = s.record(func(t *inode.Txn) {
				for _, p := range t.Under(newRel) { // what the name had, a whiteout among it
					t.Set(p, nil)
				}
				t.Set(newRel, &inode.ResidualRecord{Link: first})
			})
		}
		if err != nil {
			s.discard(newRel)
		}
		return err
	})
}

// isDir reports whether what the guest sees at rel is a directory, in this layer or below it.
func (s *dirStore) isDir(rel string) bool {
	hit, err := s.v.lookupComponent(s.m, rel)
	return err == nil && hit.Info.IsDir()
}

// linked reports whether the host's file at rel has another name, which what is recorded of it is shared with.
func (s *dirStore) linked(rel string) bool {
	st, err := s.stat(rel)
	return err == nil && st.Mode&unix.S_IFMT != unix.S_IFDIR && st.Nlink > 1
}

// takeOver gives another name of the file at victim the record of the file, before the name victim goes, if the record is shared: the first of the names that point to it is the first name then, with the record, and the others point to that one.  A name that is only a pointer has nothing to give.
func takeOver(t *inode.Txn, victim string) {
	rec := t.Get(victim)
	if rec != nil && rec.Link != "" {
		return
	}
	var names []string
	for _, p := range t.Under("/") {
		if other := t.Get(p); other != nil && other.Link == victim {
			names = append(names, p)
		}
	}
	if len(names) == 0 {
		return
	}
	first := names[0]
	t.Set(first, rec.Clone()) // nothing, if the file had no record: the host says what it is
	for _, p := range names[1:] {
		t.Edit(p, func(cur *inode.ResidualRecord) *inode.ResidualRecord {
			cur.Link = first
			return cur
		})
	}
}

func (s *dirStore) Unlink(rel string) error {
	return s.l.Backend.Mutate(func() error {
		shared := s.linked(rel)
		if err := s.l.Backend.Unlink(rel); err != nil {
			return err
		}
		return s.forget(rel, shared, false)
	})
}

func (s *dirStore) Rmdir(rel string) error {
	return s.l.Backend.Mutate(func() error {
		if err := s.l.Backend.Rmdir(rel); err != nil {
			return err
		}
		return s.forget(rel, false, true)
	})
}

// recordsOf is the paths that have a record and are rel, or, if it is a directory, below it.  Only a directory has to look through them all, which is the most of the work of removing a tree of files.
func recordsOf(t *inode.Txn, rel string, dir bool) []string {
	if dir {
		return t.Under(rel)
	}
	if t.Get(rel) != nil {
		return []string{rel}
	}
	return nil
}

// forget drops what the layer recorded of rel, and, if it was a directory, of what was below it, after the name has gone from the host's: shared says that the file has other names, which are given the record first.
func (s *dirStore) forget(rel string, shared, dir bool) error {
	if s.l.Residual == nil {
		return nil
	}
	return s.record(func(t *inode.Txn) {
		if shared {
			takeOver(t, rel)
		}
		for _, p := range recordsOf(t, rel, dir) {
			t.Set(p, nil)
		}
	})
}

func (s *dirStore) Whiteout(rel string, _, _ uint32) error {
	if s.l.Residual == nil {
		return syscall.EPERM // a name that a layer below has can only be hidden by a record
	}
	return s.l.Backend.Mutate(func() error {
		shared := s.linked(rel)
		dir := s.isDir(rel)
		if err := s.l.Backend.Unlink(rel); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return s.record(func(t *inode.Txn) {
			if shared {
				takeOver(t, rel)
			}
			for _, p := range recordsOf(t, rel, dir) {
				t.Set(p, nil)
			}
			t.Set(rel, &inode.ResidualRecord{Whiteout: true})
		})
	})
}

func (s *dirStore) SetOpaque(rel string, opaque bool) error {
	if s.l.Residual == nil {
		if opaque {
			return syscall.EPERM
		}
		return nil
	}
	return s.l.Residual.Update(rel, func(cur *inode.ResidualRecord) *inode.ResidualRecord {
		if cur == nil {
			cur = &inode.ResidualRecord{}
		}
		cur.Opaque = opaque
		if cur.Empty() {
			return nil
		}
		return cur
	})
}

func (s *dirStore) Rename(oldRel, newRel string, flags uint32) error {
	exchange := flags&unix.RENAME_EXCHANGE != 0
	switch {
	case flags&^(unix.RENAME_NOREPLACE|unix.RENAME_EXCHANGE) != 0, exchange && flags&unix.RENAME_NOREPLACE != 0:
		return syscall.EINVAL
	case oldRel == newRel && flags == 0:
		return nil // the same name: nothing is moved, and nothing that is recorded of it is lost
	}
	return s.l.Backend.Mutate(func() error {
		oldSt, err := s.stat(oldRel)
		if err != nil {
			return err
		}
		// a file moved onto another name of itself stays as it is, both names (rename(2) says so)
		if newSt, err := s.stat(newRel); err == nil && flags == 0 && newSt.Dev == oldSt.Dev && newSt.Ino == oldSt.Ino && oldSt.Mode&unix.S_IFMT != unix.S_IFDIR {
			return nil
		}
		fromDir := oldSt.Mode&unix.S_IFMT == unix.S_IFDIR
		moving := fromDir || oldSt.Nlink > 1 // names may point to what moves
		replacedShared := s.linked(newRel) && !exchange
		toDir := s.isDir(newRel) // of what a name hides, or has, there may be records below
		// the kernel's own rename, with its errnos (a directory over an empty one, a file over a directory), and its exchange
		if err := s.l.Backend.RenameFlags(oldRel, newRel, flags); err != nil {
			return err
		}
		if s.l.Residual == nil {
			return nil
		}
		return s.record(func(t *inode.Txn) {
			if exchange {
				swapRecords(t, oldRel, newRel, fromDir, toDir)
				return
			}
			if replacedShared {
				takeOver(t, newRel)
			}
			for _, p := range recordsOf(t, newRel, toDir) { // what the name had is gone with what it named
				t.Set(p, nil)
			}
			moved := make(map[string]*inode.ResidualRecord)
			for _, p := range recordsOf(t, oldRel, fromDir) {
				moved[newRel+strings.TrimPrefix(p, oldRel)] = t.Get(p)
				t.Set(p, nil)
			}
			for p, rec := range moved {
				t.Set(p, rec)
			}
			if !moving {
				return
			}
			// the names that pointed to what moved point to where it is
			for _, p := range t.Under("/") {
				if rec := t.Get(p); rec != nil && (rec.Link == oldRel || strings.HasPrefix(rec.Link, oldRel+"/")) {
					t.Edit(p, func(cur *inode.ResidualRecord) *inode.ResidualRecord {
						cur.Link = newRel + strings.TrimPrefix(cur.Link, oldRel)
						return cur
					})
				}
			}
		})
	})
}

// swapRecords exchanges what is recorded of the entries at a and b, with everything recorded under either that is a directory, and the names that pointed to what is at one to point to what is at the other.
func swapRecords(t *inode.Txn, a, b string, aDir, bDir bool) {
	moved := make(map[string]*inode.ResidualRecord)
	for _, side := range []struct {
		from, to string
		dir      bool
	}{{a, b, aDir}, {b, a, bDir}} {
		for _, p := range recordsOf(t, side.from, side.dir) {
			moved[side.to+strings.TrimPrefix(p, side.from)] = t.Get(p)
		}
	}
	for _, side := range []struct {
		from string
		dir  bool
	}{{a, aDir}, {b, bDir}} {
		for _, p := range recordsOf(t, side.from, side.dir) {
			t.Set(p, nil)
		}
	}
	for p, rec := range moved {
		t.Set(p, rec)
	}
	for _, p := range t.Under("/") {
		if rec := t.Get(p); rec != nil && rec.Link != "" {
			t.Edit(p, func(cur *inode.ResidualRecord) *inode.ResidualRecord {
				switch {
				case cur.Link == a || strings.HasPrefix(cur.Link, a+"/"):
					cur.Link = b + strings.TrimPrefix(cur.Link, a)
				case cur.Link == b || strings.HasPrefix(cur.Link, b+"/"):
					cur.Link = a + strings.TrimPrefix(cur.Link, b)
				}
				return cur
			})
		}
	}
}

// change changes what the guest sees of the entry at rel: set says how, and real, if there is one, what the host's file is to have done to it.  An entry of a layer below has no file here, so the record of this layer says it all.
func (s *dirStore) change(rel string, set func(m *meta), real func(m meta) error) error {
	return s.l.Backend.Mutate(func() error {
		hit, err := s.v.lookupComponent(s.m, rel)
		if err != nil {
			return err
		}
		m := meta{mode: hit.Mode, uid: hit.UID, gid: hit.GID}
		set(&m)
		if hit.Layer != s.w {
			return s.record(func(t *inode.Txn) {
				rec := carried(t, rel, hit)
				uid, gid := m.uid, m.gid
				rec.UID, rec.GID = &uid, &gid
				if m.mode&unix.S_IFMT != unix.S_IFLNK {
					perm := inode.FilePermBits(m.mode & 0o7777)
					rec.Mode = &perm
				}
				t.Set(rel, rec)
			})
		}
		before, err := s.stat(rel)
		if err != nil { // coverage exception: the entry was found a moment ago
			return err
		}
		// a file that is not the supervisor's user's is not the host's to give a mode (the kernel would refuse): what the guest sees of it is the record's
		ours := s.mayChange(before)
		if real != nil && ours {
			if err := real(m); err != nil {
				return err
			}
		}
		if ours {
			if st, err := s.stat(rel); err == nil {
				s.giveTo(rel, st, m.uid, m.gid) // what the host will not take is the record's
			}
		}
		st, err := s.stat(rel)
		if err != nil { // coverage exception: it was there a moment ago
			return err
		}
		key := s.recordPath(rel, hit)
		err = s.record(func(t *inode.Txn) {
			t.Set(key, recordFor(st, m, carried(t, key, hit), hit.devMajor, hit.devMinor))
		})
		if err != nil && real != nil && ours {
			s.l.Backend.Chmod(rel, os.FileMode(before.Mode&0o777)) //nolint:errcheck // putting back what the write that failed was to say
		}
		return err
	})
}

// onHost makes a change to the host's file at rel in a layer that has no Residual (residual=off, and the host's own files that a bare run changes).  The host's file is all there is of the entry, so the change is made to it as asked and the host's answer is the guest's, as the kernel gives it to any task: a user may give its own file a mode, and give it away only where it has the capability to.  An entry of a layer below has no file here to change, and nothing to record the change in.
func (s *dirStore) onHost(rel string, do func(mode uint32) error) error {
	return s.l.Backend.Mutate(func() error {
		hit, err := s.v.lookupComponent(s.m, rel)
		if err != nil {
			return err
		}
		if hit.Layer != s.w {
			return syscall.EPERM
		}
		return do(hit.Mode)
	})
}

func (s *dirStore) Chmod(rel string, perm uint32) error {
	if s.l.Residual == nil {
		return s.onHost(rel, func(cur uint32) error {
			// a bit that only a record could say (hostFileMode) is never given to the host's file; one that the file has already is its own, and a chmod that leaves it (`chmod g+w` of a setuid file) gives nothing that its owner could not
			have := cur & idBits(cur)
			if perm&idBits(cur)&^have != 0 {
				return syscall.EPERM
			}
			return s.l.Backend.Chmod(rel, hostFileMode(cur&unix.S_IFMT|perm&0o7777, have))
		})
	}
	return s.change(rel, func(m *meta) { m.mode = m.mode&^0o7777 | perm&0o7777 },
		func(m meta) error { return s.l.Backend.Chmod(rel, realPerm(m.mode)) })
}

// hostID is id as the host's calls take one, where -1 leaves the owner or group as it is.
func hostID(id uint32) int {
	if id == ^uint32(0) {
		return -1
	}
	return int(id)
}

func (s *dirStore) Chown(rel string, uid, gid uint32) error {
	if s.l.Residual == nil {
		return s.onHost(rel, func(uint32) error { return s.l.Backend.Lchown(rel, hostID(uid), hostID(gid)) })
	}
	return s.change(rel, func(m *meta) {
		if uid != ^uint32(0) {
			m.uid = uid
		}
		if gid != ^uint32(0) {
			m.gid = gid
		}
	}, nil)
}

// Utimens sets the times of the host's file where it is the supervisor's user's, whose it is to set; of any other it is the record that has them (a bind mount of a directory that is root's, say, which a guest that is virtual root may touch).
func (s *dirStore) Utimens(rel string, atime, mtime *time.Time) error {
	return s.l.Backend.Mutate(func() error {
		st, err := s.stat(rel)
		if err != nil {
			return err
		}
		if s.mayChange(st) {
			return s.l.Backend.Utimens(rel, atime, mtime)
		}
		hit, err := s.v.lookupComponent(s.m, rel)
		if err != nil { // coverage exception: it was there a moment ago (stat, above), and only a task that removes it in between shows otherwise
			return err
		}
		key := s.recordPath(rel, hit)
		return s.record(func(t *inode.Txn) {
			rec := carried(t, key, hit)
			if atime != nil {
				rec.Atime = copyOfTime(atime)
			}
			if mtime != nil {
				rec.Mtime = copyOfTime(mtime)
			}
			t.Set(key, rec)
		})
	})
}

// copyOfTime is t, to the nanosecond, in UTC (which is how a record has it).
func copyOfTime(t *time.Time) *time.Time {
	u := t.UTC()
	return &u
}

func (s *dirStore) Truncate(rel string, size int64) error {
	return s.l.Backend.Truncate(rel, size)
}

// xattrState says whether the guest sees the attribute name on the entry at rel, and whether the host file has it, whatever the records say of it: a record is what the guest sees, with a nil value for a name it hides, and the file is asked for the rest.
func (s *dirStore) xattrState(rel, name string, hit *layerHit) (visible, inFile bool) {
	if host := s.m.Layers[hit.Layer].hostPath(rel, hit.Info); host != "" && host != MemHostPath {
		// ISOLATION: query of an extended attribute of the host file a layer holds.
		// Checked against: the supervisor file access rule -- the path is what the VFS resolved.
		// Safe because: the call only asks whether the attribute is there, and does not follow a final symbolic link.
		_, err := unix.Lgetxattr(host, name, nil)
		inFile = err == nil
	}
	if hit.Rec != nil {
		if v, ok := hit.Rec.Xattrs[name]; ok {
			return v != nil, inFile
		}
	}
	return inFile, inFile
}

func (s *dirStore) Setxattr(rel, name string, value []byte, flags int) error {
	if s.l.Residual == nil {
		return syscall.EPERM
	}
	return s.l.Backend.Mutate(func() error {
		hit, err := s.v.lookupComponent(s.m, rel)
		if err != nil {
			return err
		}
		visible, _ := s.xattrState(rel, name, hit)
		switch {
		case flags&unix.XATTR_CREATE != 0 && visible:
			return syscall.EEXIST
		case flags&unix.XATTR_REPLACE != 0 && !visible:
			return syscall.ENODATA
		}
		if value == nil {
			value = []byte{} // nil is a name that is hidden, not one that is empty
		}
		key := s.recordPath(rel, hit)
		return s.record(func(t *inode.Txn) {
			rec := carried(t, key, hit)
			if rec.Xattrs == nil {
				rec.Xattrs = make(map[string][]byte)
			}
			rec.Xattrs[name] = value
			t.Set(key, rec)
		})
	})
}

func (s *dirStore) Removexattr(rel, name string) error {
	if s.l.Residual == nil {
		return syscall.EPERM
	}
	return s.l.Backend.Mutate(func() error {
		hit, err := s.v.lookupComponent(s.m, rel)
		if err != nil {
			return err
		}
		visible, inFile := s.xattrState(rel, name, hit)
		if !visible {
			return syscall.ENODATA
		}
		key := s.recordPath(rel, hit)
		return s.record(func(t *inode.Txn) {
			rec := carried(t, key, hit)
			if inFile {
				if rec.Xattrs == nil {
					rec.Xattrs = make(map[string][]byte)
				}
				rec.Xattrs[name] = nil // the host's file has it still: hidden
			} else {
				delete(rec.Xattrs, name)
			}
			if rec.Empty() {
				t.Set(key, nil)
				return
			}
			t.Set(key, rec)
		})
	})
}

func (s *dirStore) CopyFile(rel string, r *Resolved) error {
	return s.l.Backend.Mutate(func() error {
		// another task that was writing the same file made its copy first: that is the file, and has what was written to it since (a second copy would replace it with the host's)
		if st, err := s.stat(rel); err == nil && st.Mode&unix.S_IFMT == unix.S_IFREG {
			return nil
		}
		err := s.l.Backend.CopyFrom(r.HostPath, rel)
		if err != nil && r.Info.Size() == 0 && (errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)) {
			// a file that is empty has nothing to read, which is all that its mode can keep from the supervisor (a lock file that root made is one)
			err = s.l.Backend.MknodAsRegular(rel, 0o600)
		}
		if err != nil {
			return err
		}
		st, err := s.stat(rel)
		if err != nil { // coverage exception: it was made a moment ago
			return err
		}
		if st.Mode&0o600 != 0o600 { // the file was read-only or unreadable; the guest's kernel has to be able to write what it is given
			if err := s.l.Backend.Chmod(rel, os.FileMode(st.Mode&0o777|0o600)); err != nil { // coverage exception: the file was made a moment ago
				s.discard(rel)
				return err
			}
			st.Mode |= 0o600
		}
		st = s.giveTo(rel, st, r.UID, r.GID)
		if err := s.keepMade(rel, recordFor(st, meta{r.Mode, r.UID, r.GID}, nil, 0, 0)); err != nil {
			s.discard(rel)
			return err
		}
		return nil
	})
}

func (s *dirStore) Adopt(rel string, rec *inode.ResidualRecord) error {
	if rec == nil || len(rec.Xattrs) == 0 {
		return nil
	}
	return s.record(func(t *inode.Txn) {
		cur := carried(t, rel, nil)
		if cur.Xattrs == nil {
			cur.Xattrs = make(map[string][]byte)
		}
		maps.Copy(cur.Xattrs, rec.Xattrs)
		t.Set(rel, cur)
	})
}

// Claim takes the node that the kernel made at rel (a socket that a guest bound, say) as the guest's: it is given the owner's access, and its owner and mode as the guest sees it are recorded.
func (s *dirStore) Claim(rel string, mode, uid, gid uint32) error {
	return s.l.Backend.Mutate(func() error {
		st, err := s.stat(rel)
		if err != nil {
			return err
		}
		if st.Mode&0o600 != 0o600 && s.mayChange(st) {
			if err := s.l.Backend.Chmod(rel, os.FileMode(st.Mode&0o777|0o600)); err != nil { // coverage exception: the host refuses a chmod of a file that it let the supervisor's user stat as its own, which only a host that fails, or a file that goes in between, shows
				return err
			}
			st.Mode |= 0o600
		}
		st = s.giveTo(rel, st, uid, gid)
		return s.keepMade(rel, recordFor(st, meta{mode, uid, gid}, nil, 0, 0))
	})
}
