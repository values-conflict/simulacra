package vfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/vfs/inode"
	"github.com/values-conflict/simulacra/pkg/vfs/mem"
	"github.com/values-conflict/simulacra/pkg/vfs/upper"
	"golang.org/x/sys/unix"
)

// maxSymlinkHops is the Linux MAXSYMLINKS limit: a path with more than 40 symlink hops is ELOOP.
const maxSymlinkHops = 40

// ReservedFileName is hidden at every overlay layer root: reads return ENOENT, creates return EACCES (the Residual database is supervisor-private).
const ReservedFileName = inode.ResidualFileName

// Creds is the virtual credential set a VFS operation checks permissions against (the caller translates from the guest process's SharedCreds).
type Creds struct {
	RUID uint32
	EUID uint32
	RGID uint32
	EGID uint32
	// Groups: supplementary GIDs (permission checks consult RUID/EUID/RGID/EGID + Groups, per the mode-bit rules)
	Groups []uint32
	// Caps is the effective capability set, bit n for capability n as the kernel numbers them: what a check of the rules below that the kernel gives to a capability asks ([Creds.Capable]).
	Caps uint64
}

// Capable reports whether the credentials have capability c (CAP_CHOWN and the like of golang.org/x/sys/unix) in their effective set.
func (c *Creds) Capable(capability int) bool {
	return capability >= 0 && capability < 64 && c.Caps&(1<<uint(capability)) != 0
}

// Resolved is the outcome of path resolution: which layer (or synthetic mount) owns the final path component, the real host location for a passthrough open, and the Residual-overlaid metadata.
type Resolved struct {
	// Mount is the winning mount entry.
	Mount *Mount
	// VPath is the fully-resolved virtual path (absolute).
	VPath string
	// Synthetic marks a supervisor-served entry (devtmpfs).  When set, Layer is -1 and Entry carries the entry; HostPath is the real backing for a passthrough open.
	Synthetic bool
	Entry     DevEntry
	HostPath  string

	Layer   int               // index into Mount.Layers (top=0); -1 for synthetic
	Backend *upper.DirBackend // the owning layer's host directory; nil when it is an in-memory tree
	Mem     *mem.Backend      // the owning layer's in-memory tree, whose entry this is at Rel; nil when it is a host directory
	Rel     string            // backend-relative path ("/" = the layer root)
	Info    fs.FileInfo

	// Metadata (Residual-overlaid; authoritative for the guest):
	Mode uint32 // full st_mode including S_IFMT
	UID  uint32
	GID  uint32
	// IsSymlink: the final component is a symlink (lstat view); SymlinkTarget is its target string
	IsSymlink     bool
	SymlinkTarget string

	// rdev: device number for device nodes (Residual DevType records) or the real st_rdev
	rdevMajor uint32
	rdevMinor uint32

	// Record is the Residual entry that applies to the file (nil if none).
	Record *inode.ResidualRecord

	// Magic marks a path through a /proc magic link (an open descriptor, the executable, and the like): only the kernel can follow it, so HostPath leaves that to the kernel and the metadata is that of whatever it leads to.
	Magic bool

	// Proc is the task whose directory of /proc the path is in, or is (nil for /proc itself, and for any other path); ProcFile is the file of it that the supervisor writes the contents of, if it is one; ProcList says it is a directory that lists tasks (/proc, and the "task" directory of one), which the host's listing is wrong for.
	Proc     *ProcTask
	ProcFile *ProcFile
	ProcList bool
	// NSKind and NSIno say that the path is a link of ns/ of a task whose namespace the guest has a number for: the kind ("uts", "pid"), and the number that its inode is to say.
	NSKind string
	NSIno  uint64
}

// RdevMajor returns the device major (Residual DevType or real st_rdev).
func (r *Resolved) RdevMajor() uint32 {
	if r.Synthetic {
		return r.Entry.Major
	}
	return r.rdevMajor
}

// RdevMinor returns the device minor (Residual DevType or real st_rdev).
func (r *Resolved) RdevMinor() uint32 {
	if r.Synthetic {
		return r.Entry.Minor
	}
	return r.rdevMinor
}

// ResolveOpts controls one resolution.
type ResolveOpts struct {
	// DirBase: when non-empty, the virtual path of a directory-fd base (openat dirfd); a relative name is joined onto it.
	DirBase string
	// Follow: follow final-component symlinks (open/stat) vs not (lstat/unlink/...); intermediate symlinks are always followed.
	Follow bool
	// Creds: permission context for directory-traversal EACCES checks (nil = no checks; the supervisor's own setup code).
	Creds *Creds
	// Self: the task on whose behalf the path is resolved, for /proc/self and /proc/thread-self (nil = the supervisor itself).
	Self *Self
	// Limits: the restrictions of openat2(2) (nil = none).
	Limits *Limits
}

// Self identifies the calling task to the host's /proc.
type Self struct {
	// TGID and TID are the kernel's IDs for the task.
	TGID, TID int
	// VTGID and VTID are the IDs the task has in its PID namespace, which /proc/self and /proc/thread-self lead to (zero to say the kernel's).
	VTGID, VTID int
	// Procs is the view of the task's PID namespace that its /proc is of, in which a number is a virtual ID (nil to leave the directories to the host, whose numbers are the task's own).
	Procs ProcView
	// Exe, Cwd, and Root are the virtual paths the task's own /proc links of those names lead to, where the host's links would be wrong in the guest's view ("" to leave one to the host).
	Exe, Cwd, Root string
}

// selfTarget is what /proc/self and /proc/thread-self lead to, as the task's PID namespace numbers it.
func (s *Self) selfTarget(thread bool) string {
	tgid, tid := s.TGID, s.TID
	if s.VTGID != 0 {
		tgid, tid = s.VTGID, s.VTID
	}
	if thread {
		return fmt.Sprintf("%d/task/%d", tgid, tid)
	}
	return strconv.Itoa(tgid)
}

// link returns where the host path's link leads in the guest's view, if it is one of the task's own that the supervisor answers for ("" otherwise).
func (s *Self) link(host string) string {
	if s == nil {
		return ""
	}
	for name, target := range map[string]string{"exe": s.Exe, "cwd": s.Cwd, "root": s.Root} {
		if target == "" {
			continue
		}
		switch host {
		case fmt.Sprintf("/proc/%d/%s", s.TGID, name), fmt.Sprintf("/proc/%d/%s", s.TID, name), fmt.Sprintf("/proc/%d/task/%d/%s", s.TGID, s.TID, name):
			return target
		}
	}
	return ""
}

// Resolve resolves name (absolute, or relative to opts.DirBase) through the resolution order: synthetic mounts (devtmpfs), mount table (longest prefix, newest wins), then the mount's layer stack (upper -> lowers), with Residual whiteout suppression, symlink following (40 hops, ELOOP), and per-component directory checks (ENOTDIR, EACCES).  Every Residual is refreshed first, so what the guest sees follows the files (one stat each while nothing has changed); every guest-visible answer comes through here, so this is the one place that does it.
func (v *VirtualFS) Resolve(name string, opts ResolveOpts) (*Resolved, error) {
	v.refreshResiduals()
	return v.resolve(name, opts)
}

// refreshResiduals lets every layer's Residual adopt the changes made to its file since it last looked.
func (v *VirtualFS) refreshResiduals() {
	v.mu.RLock()
	defer v.mu.RUnlock()
	for _, m := range v.mounts {
		for i := range m.Layers {
			if res := m.Layers[i].Residual; res != nil {
				res.Refresh()
			}
		}
	}
}

// resolve is Resolve without the refresh, for the resolutions a resolution makes within itself.
func (v *VirtualFS) resolve(name string, opts ResolveOpts) (*Resolved, error) {
	if name == "" {
		name = "/"
	}
	p := name
	if !strings.HasPrefix(p, "/") {
		if opts.DirBase == "" {
			return nil, syscall.EINVAL
		}
		p = joinPaths(opts.DirBase, name)
	}
	// a trailing slash, or a final ".", asks for a directory, following a final symlink to get one
	wantDir := p != "/" && (strings.HasSuffix(p, "/") || strings.HasSuffix(p, "/."))
	opts.Follow = opts.Follow || wantDir

	hops := maxSymlinkHops
	for {
		var err error
		if p, err = v.normalize(p, opts); err != nil {
			return nil, err
		}
		if err := v.crosses(opts.Limits, p); err != nil {
			return nil, err
		}
		r, rem, err := v.resolveOnce(p, opts)
		if err != nil {
			return nil, err
		}
		if !r.IsSymlink {
			if wantDir && r.Mode&unix.S_IFMT != unix.S_IFDIR {
				return nil, syscall.ENOTDIR
			}
			return r, nil
		}
		// the final component is a symlink and we are not following (lstat, unlink, ...): return it as-is
		if rem == "" && !opts.Follow {
			return r, nil
		}
		// follow: intermediate symlinks always, final when Follow
		hops--
		if hops < 0 {
			return nil, syscall.ELOOP
		}
		if p, err = opts.Limits.link(joinSymlinkTarget(r, r.SymlinkTarget)+rem, r.SymlinkTarget, rem); err != nil {
			return nil, err
		}
	}
}

// normalize removes the empty and dot components of the absolute path p, and applies each ".." as the kernel does: to the directory before it as resolved, symlinks and all, not to its name.  ".." at the root stays there.
func (v *VirtualFS) normalize(p string, opts ResolveOpts) (string, error) {
	out := "/"
	for _, part := range strings.Split(p, "/") {
		switch part {
		case "", ".":
		case "..":
			stay, err := opts.Limits.up(out)
			if err != nil {
				return "", err
			}
			if stay || out == "/" {
				continue
			}
			if err := v.crosses(opts.Limits, out); err != nil { // what ".." leaves has been walked
				return "", err
			}
			r, err := v.resolve(out, ResolveOpts{Follow: true, Creds: opts.Creds, Self: opts.Self, Limits: opts.Limits})
			if err != nil {
				return "", err
			}
			if r.Mode&unix.S_IFMT != unix.S_IFDIR {
				return "", syscall.ENOTDIR
			}
			out = path.Dir(r.VPath)
		default:
			out = path.Join(out, part)
		}
	}
	return out, nil
}

// resolveOnce walks p component by component and returns the first symlink encountered (at any depth) with rem = the path suffix AFTER it ("" when the symlink is the final component, or the path is symlink-free, in which case the final component is returned with IsSymlink=false).
func (v *VirtualFS) resolveOnce(p string, opts ResolveOpts) (*Resolved, string, error) {
	if len(p) > 4096 {
		return nil, "", syscall.ENAMETOOLONG
	}

	// /proc is a mount of its own (FSTypeProc: the host's, with the numbers of the reader's PID namespace in the place of the host's, see resolveLayers); /sys and /sys/fs/cgroup are reserved synthetic prefixes (phase 7), which pass through the mount table to the real kernel until then.

	m := v.MountForPath(p)
	if m == nil {
		return nil, "", syscall.ENOENT
	}
	rel := pathWithin(m.Target, p)

	if m.FSType == FSTypeDevtmpfs && m.DevFS != nil {
		return v.resolveDev(m, p)
	}
	return v.resolveLayers(m, rel, p, opts)
}

// resolveDev resolves a path under a devtmpfs mount (default /dev); symlink components at any depth are returned with their suffix for the Resolve loop to follow (the kernel follows them during the walk).
func (v *VirtualFS) resolveDev(m *Mount, p string) (*Resolved, string, error) {
	if p == m.Target {
		return &Resolved{
			Mount: m, VPath: p, Synthetic: true,
			Entry:    DevEntry{Kind: DevDir, Mode: unix.S_IFDIR | 0o755, UID: 0, GID: 0, Ino: 1},
			HostPath: m.Target,
			Mode:     unix.S_IFDIR | 0o755, UID: 0, GID: 0, Layer: -1,
		}, "", nil
	}
	name, ok := splitDevPath(p)
	if !ok {
		return nil, "", syscall.ENOENT
	}

	// walk the components in order: an intermediate symlink is returned to be followed; other intermediate entries must be directories
	parts := strings.Split(name, "/")
	var e DevEntry
	for i := range parts {
		var ok bool
		e, ok = m.DevFS.lookup(strings.Join(parts[:i+1], "/")) // each name is looked up where it is, not anywhere
		if !ok || e.Kind == DevWhiteout {
			return nil, "", syscall.ENOENT
		}
		if e.Kind == DevSymlink {
			rem := ""
			if i < len(parts)-1 {
				rem = "/" + strings.Join(parts[i+1:], "/")
			}
			symPath := m.Target + "/" + strings.Join(parts[:i+1], "/")
			return &Resolved{
				Mount: m, VPath: symPath, Synthetic: true, Layer: -1,
				Mode: unix.S_IFLNK | 0o777, UID: e.UID, GID: e.GID,
				IsSymlink:     true,
				SymlinkTarget: e.Symlink,
				HostPath:      m.Target,
			}, rem, nil
		}
		if i < len(parts)-1 && e.Kind != DevDir {
			return nil, "", syscall.ENOTDIR
		}
	}

	e.Ino = v.stableSyntheticIno(m.ID, name, e.Ino)
	r := &Resolved{
		Mount: m, VPath: p, Synthetic: true, Entry: e,
		Layer: -1,
		Mode:  e.Mode, UID: e.UID, GID: e.GID,
	}
	// passthrough open target: defaults map to the host's own device (the host kernel provides the correct null/zero/full/urandom behavior); guest-created entries have no real file yet (phase 3+ serves them)
	if e.Kind != DevDir { // links were returned by the walk above
		if hp := defaultHostPath(name); hp != "" {
			r.HostPath = hp
		} else if _, ok := ptsNumber(name); ok && e.Major == ptyMajor { // a slave of a terminal that the guest may use: the host's
			r.HostPath = "/dev/pts/" + strconv.Itoa(int(e.Minor))
			// ISOLATION: stat of a slave of the host's devpts that a guest holds or may open.
			// Checked against: the supervisor file access rule -- the number is one of a terminal that a guest holds (see PtySlave), and the path is built from it.
			// Safe because: only metadata is read, and it is the metadata of a terminal that the guest has already.
			if info, err := os.Lstat(r.HostPath); err == nil { // the device and inode that a descriptor of the terminal says, which a guest compares (ttyname does)
				r.Info = info
			}
		} else if e.Kind == DevChar { // a node the guest made is the host's device of those numbers, if the host has one to give
			r.HostPath, _ = DeviceHostPath(e.Major, e.Minor)
		}
	} else {
		r.HostPath = m.Target
	}
	return r, "", nil
}

// resolveLayers walks m's layer stack for rel (mount-relative, "/" rooted), checking each path component in turn.  A symlink at any depth is returned with its suffix so the Resolve loop can follow it (the kernel follows intermediate symlinks during the walk); other intermediate components must be directories and traversable.
func (v *VirtualFS) resolveLayers(m *Mount, rel, p string, opts ResolveOpts) (*Resolved, string, error) {
	parts := splitRel(rel)
	names := parts // the names of the files in the layers: where the guest's numbers in /proc are its PID namespace's, they are the host's
	var task *ProcTask
	guestProc := m.FSType == FSTypeProc && m.ProcBelow == "" && opts.Self != nil // the guest's /proc itself, and not one of the directories below it that have a mount of their own
	if guestProc && len(parts) > 0 && procMasked[parts[0]] {
		return nil, "", syscall.ENOENT
	}
	if guestProc && opts.Self.Procs != nil {
		var err error
		if names, task, err = procWalk(parts, opts.Self.Procs); err != nil {
			return nil, "", err
		}
	}
	if len(parts) == 0 {
		// the mount target itself: owned by the topmost layer's root directory
		hit, err := v.lookupComponent(m, "/")
		if err != nil {
			return nil, "", err
		}
		r, err := v.finalize(hit, m, "/", p, opts)
		if err == nil {
			procEntry(m, r, names, task, opts)
		}
		return r, "", err
	}

	for i := 0; ; i++ { // the final component returns
		curRel := "/" + strings.Join(names[:i+1], "/")
		hit, err := v.lookupComponent(m, curRel)
		if err != nil {
			return nil, "", err
		}
		isFinal := i == len(parts)-1
		if hit.Info.Mode()&fs.ModeSymlink != 0 {
			rem := ""
			if !isFinal {
				rem = "/" + strings.Join(parts[i+1:], "/")
			}
			host := ""
			if dir := m.Layers[hit.Layer].hostDir(); dir != "" {
				host = joinHostPath(dir, curRel)
			}
			own := opts.Self.link(host)
			fdText, nsKind, nsIno := "", "", uint64(0)
			if guestProc && task != nil && opts.Self.Procs != nil { // the links of a task that is no one's own to the reader
				if own == "" {
					own = procLink(opts.Self.Procs, names[:i+1], task)
				}
				fdText = procFDLink(opts.Self.Procs, names[:i+1], task)
				nsKind, nsIno = procNSLink(opts.Self.Procs, names[:i+1], task)
			}
			followed := !isFinal || opts.Follow
			if followed && (own != "" || procMagicLink.MatchString(host)) {
				if err := opts.Limits.magic(); err != nil {
					return nil, "", err
				}
			}
			if own == "" && followed && procMagicLink.MatchString(host) {
				r, err := followByKernel(m, p, host+rem)
				if err == nil && nsIno != 0 { // what the kernel leads to is the host's namespace, of which the guest is told the number of its own
					r.Proc, r.NSKind, r.NSIno = task, nsKind, nsIno
				}
				return r, "", err
			}
			// finalize under the symlink's OWN virtual path (joinSymlinkTarget bases relative targets on it)
			r, err := v.finalize(hit, m, curRel, mountVPath(m, "/"+strings.Join(parts[:i+1], "/")), opts)
			if err != nil {
				return nil, "", err
			}
			if guestProc && task != nil && opts.Self.Procs != nil {
				r.UID, r.GID = task.UID, task.GID // as for the rest of what is of a task: the host's owner of its links is the supervisor's user
			}
			if opts.Self != nil { // read by the supervisor, these would name the supervisor
				switch host {
				case "/proc/self":
					r.SymlinkTarget = opts.Self.selfTarget(false)
				case "/proc/thread-self":
					r.SymlinkTarget = opts.Self.selfTarget(true)
				}
			}
			if nsIno != 0 {
				r.SymlinkTarget = fmt.Sprintf("%s:[%d]", nsKind, nsIno)
			}
			if fdText != "" { // read and not followed: what the kernel leads to is the supervisor's to open, and a guest is told the name it opened it by
				r.SymlinkTarget = fdText
			}
			if own != "" {
				r.SymlinkTarget = own
			}
			return r, rem, nil
		}
		if isFinal {
			r, err := v.finalize(hit, m, curRel, p, opts)
			if err == nil {
				procEntry(m, r, names, task, opts)
			}
			return r, "", err
		}
		if !hit.Info.IsDir() {
			return nil, "", syscall.ENOTDIR
		}
		if opts.Creds != nil && !hasAccessPermFor(hit.Mode, hit.UID, hit.GID, opts.Creds, 0o111) {
			return nil, "", syscall.EACCES
		}
	}
}

// procEntry tells what of /proc's is the entry r, which is of the names in the host's /proc, for the reader: what it is owned by, that it is a listing that the host's is wrong for, or a file that the supervisor writes.
func procEntry(m *Mount, r *Resolved, names []string, task *ProcTask, opts ResolveOpts) {
	if m.FSType != FSTypeProc || opts.Self == nil {
		return
	}
	r.ProcFile = procFileOf(append(splitRel(m.ProcBelow), names...), task) // the names of the system's files are by their path below /proc, where the mount is
	if m.ProcBelow != "" {
		return
	}
	r.ProcList = len(names) == 0 // what it lists is not all the host's, if only for what it hides
	if opts.Self.Procs == nil {
		return // the host's numbers are the guest's
	}
	if task != nil {
		r.Proc = task
		r.UID, r.GID = task.UID, task.GID // the kernel's owner of what is of a task is the task's effective identity
		r.ProcList = r.ProcList || len(names) == 2 && names[1] == "task"
	}
}

// procMagicLink matches the host /proc symlinks whose text is a description rather than a path to follow.
var procMagicLink = regexp.MustCompile(`^/proc/\d+(/task/\d+)?/(fd/\d+|exe|cwd|root|ns/[^/]+|map_files/[^/]+)$`)

// followByKernel describes what the host path leads to, magic link and all, for the virtual path p.
func followByKernel(m *Mount, p, host string) (*Resolved, error) {
	// ISOLATION: stat of a host /proc path that traverses a magic link.
	// Checked against: the supervisor file access rule -- reached only through a mount that exposes the host's /proc, which is passed through until it is synthesized (phase 6).
	// Safe because: only metadata is read.
	info, err := os.Stat(host)
	if err != nil {
		return nil, errnoOf(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	return &Resolved{
		Mount: m, VPath: p, HostPath: host, Magic: true, Info: info,
		Mode: uint32(st.Mode), UID: st.Uid, GID: st.Gid,
		rdevMajor: uint32(unix.Major(uint64(st.Rdev))), rdevMinor: uint32(unix.Minor(uint64(st.Rdev))),
	}, nil
}

// mountVPath joins a mount's target and the mount-relative path of something below it into the full virtual path.
func mountVPath(m *Mount, rel string) string {
	if m.Target == "/" {
		return rel
	}
	return m.Target + rel
}

// layerHit is one component's layer-stack lookup result.
type layerHit struct {
	Layer    int
	Info     fs.FileInfo
	Mode     uint32
	UID      uint32
	GID      uint32
	devMajor uint32
	devMinor uint32
	Rec      *inode.ResidualRecord // the whole-record-residual winner (nil if none)
	RecLay   int
	RecPath  string // the path the winning record is of: the name itself, or the first name of the file where this is another one (see [inode.ResidualRecord.Link])
}

// visibleLayers returns how many of m's layers, from the top, can supply rel: an opaque directory above it hides every layer below the one that marks it.
func (m *Mount) visibleLayers(rel string) int {
	for i, l := range m.Layers {
		for dir := rel; dir != "/"; {
			dir = path.Dir(dir)
			if l.isOpaque(dir) {
				return i + 1
			}
		}
	}
	return len(m.Layers)
}

// lookupComponent finds the owning layer for rel (top-down: first real entry wins) and applies whiteout + Residual metadata rules.  Returns ENOENT for whiteouts.
func (v *VirtualFS) lookupComponent(m *Mount, rel string) (*layerHit, error) {
	for i, l := range m.Layers[:m.visibleLayers(rel)] {
		if l.Residual != nil {
			if rec := l.Residual.Get(rel); rec != nil && rec.Whiteout && !rec.Opaque {
				return nil, syscall.ENOENT // plain whiteout: hidden without consulting lower layers
				// opaque whiteout: the directory itself stays visible (served from whichever layer has it); only its lower-layer CONTENTS are suppressed (see readDirLayers)
			}
		}
		info, err := l.lstat(rel)
		if err == nil {
			if isWhiteoutInfo(info) {
				return nil, syscall.ENOENT // a deleted name of an in-memory layer: nothing below shows through
			}
			hit := &layerHit{Layer: i, Info: info}
			st, ok := info.Sys().(*syscall.Stat_t)
			if ok {
				hit.Mode, hit.UID, hit.GID = uint32(st.Mode), st.Uid, st.Gid
				hit.devMajor, hit.devMinor = uint32(unix.Major(uint64(st.Rdev))), uint32(unix.Minor(uint64(st.Rdev)))
			}
			// the Residual overlay is looked up across the whole stack (top-down, first record wins, whole-record replacement): metadata the supervisor recorded in an upper layer applies to lower-layer-owned files -- this is how a fakeroot chown/chmod is reflected without a data COW
			for j, lj := range m.Layers[:i+1] { // a layer below the owner has nothing to say of a file that is not its own
				if lj.Residual != nil {
					if rec := lj.Residual.Get(rel); rec != nil {
						hit.Rec, hit.RecLay, hit.RecPath = rec, j, rel
						if rec.Link != "" { // another name of a file: the record of its first name is the file's
							hit.Rec, hit.RecPath = lj.Residual.Get(rec.Link), rec.Link
						}
						break
					}
				}
			}
			// intermediate components need the overlay applied NOW (the traversal x-check below runs on hit.Mode/UID/GID); finalize re-applies it for the final component (idempotent)
			applyResidualRecord(hit)
			return hit, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, errnoOf(err)
		}
	}
	return nil, syscall.ENOENT
}

// applyResidualRecord overlays rec's sparse fields onto hit's mode/uid/gid (the shared overlay rule used by both intermediate traversal checks and finalize).
func applyResidualRecord(hit *layerHit) {
	rec := hit.Rec
	if rec == nil {
		return
	}
	if rec.UID != nil {
		hit.UID = *rec.UID
	}
	if rec.GID != nil {
		hit.GID = *rec.GID
	}
	if rec.Mode != nil {
		hit.Mode = (hit.Mode & unix.S_IFMT) | uint32(*rec.Mode&0o7777)
	}
	if rec.DevType != nil && *rec.DevType != inode.DevTypeNone {
		// the real file is S_IFREG (the supervisor cannot create real device nodes); S_IFMT comes from DevType
		ifmt := uint32(unix.S_IFCHR)
		if *rec.DevType == inode.DevTypeBlock {
			ifmt = unix.S_IFBLK
		}
		hit.Mode = ifmt | (hit.Mode & 0o7777)
		if rec.DevMajor != nil {
			hit.devMajor = *rec.DevMajor
		}
		if rec.DevMinor != nil {
			hit.devMinor = *rec.DevMinor
		}
	}
}

// finalize assembles the final Resolved from the last component's hit: Residual metadata overlay, symlink target fetch, reserved-name hiding, host path.
func (v *VirtualFS) finalize(hit *layerHit, m *Mount, rel, p string, opts ResolveOpts) (*Resolved, error) {
	// the reserved Residual filename is hidden at every layer root
	if rel == "/"+ReservedFileName {
		return nil, syscall.ENOENT
	}

	layer := m.Layers[hit.Layer]
	r := &Resolved{
		Mount: m, VPath: p,
		Layer:   hit.Layer,
		Backend: layer.Backend,
		Mem:     layer.Mem,
		Rel:     rel,
		Info:    hit.Info,
		Mode:    hit.Mode, UID: hit.UID, GID: hit.GID,
		Record: hit.Rec,
	}
	// the Residual overlay is already applied to hit (lookupComponent calls applyResidualRecord); rdev is the real device number unless a DevType record replaced it
	r.rdevMajor, r.rdevMinor = hit.devMajor, hit.devMinor

	if hit.Info.Mode()&fs.ModeSymlink != 0 {
		r.IsSymlink = true
		tgt, err := layer.readlink(rel)
		if err != nil { // a link in the directory of a zombie that the host lists and cannot read (its `exe`, `cwd` and `root`), and an entry replaced since its lstat
			return nil, errnoOf(err)
		}
		r.SymlinkTarget = tgt
	}

	r.HostPath = layer.hostPath(rel, hit.Info)
	return r, nil
}

// joinHostPath joins a layer's host directory and a mount-relative path into a clean host path (no duplicate slash at the seam when the layer directory carries a trailing slash).
func joinHostPath(dir, rel string) string {
	return path.Clean(dir + rel)
}

// splitRel splits a mount-relative path into components ("/a/b" -> [a b]; "/" -> []).
func splitRel(rel string) []string {
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" {
		return nil
	}
	return strings.Split(rel, "/")
}

// joinSymlinkTarget joins a symlink target to its parent (absolute targets restart from the virtual root -- a symlink to /evil under --root /foo resolves to /foo/evil, never outside the boundary; ".." at the root stays at the root, matching the kernel).
func joinSymlinkTarget(r *Resolved, target string) string {
	if strings.HasPrefix(target, "/") {
		return target
	}
	parent := path.Dir(r.VPath)
	if parent == "." { // defensive: r.VPath is always absolute in practice
		parent = "/"
	}
	return strings.TrimSuffix(parent, "/") + "/" + target // normalized by the next resolution step
}

// ErrnoOf maps a Go os/fs error to the guest-visible syscall errno (supervisor-facing; always returns a real kernel error code, never a wrapped error).
func ErrnoOf(err error) syscall.Errno {
	return errnoOf(err).(syscall.Errno)
}

// errnoOf maps a Go os/fs error to a syscall errno.
func errnoOf(err error) error {
	var en syscall.Errno
	if errors.As(err, &en) {
		return en
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return syscall.ENOENT
	case errors.Is(err, fs.ErrPermission):
		return syscall.EACCES
	case errors.Is(err, fs.ErrExist):
		return syscall.EEXIST
	case errors.Is(err, fs.ErrInvalid):
		return syscall.EINVAL
	default:
		return syscall.EIO
	}
}
