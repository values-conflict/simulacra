package simulation

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/values-conflict/simulacra/internal/scratch"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// TmpfsBackend is what a tmpfs mount of the supervisor's is kept in (DESIGN.md, "the tmpfs backends"): a tmpfs that the kernel mounts for it (`mount`), a directory on a tmpfs of the host's (`directory`), or the in-memory tree (`builtin`), which is always there.  A guest sees no difference between them except where DESIGN.md says so.
type TmpfsBackend int

const (
	// TmpfsBackendAuto is the first of the three, in the order below, that the host allows and that can hold what the mount asks for.
	TmpfsBackendAuto TmpfsBackend = iota
	// TmpfsBackendMount is a real mount of a tmpfs, which needs CAP_SYS_ADMIN.
	TmpfsBackendMount
	// TmpfsBackendDirectory is a directory on a host tmpfs, which cannot hold a limit (`size=`, `nr_inodes=`).
	TmpfsBackendDirectory
	// TmpfsBackendBuiltin is the in-memory tree.
	TmpfsBackendBuiltin
)

func (t TmpfsBackend) String() string {
	switch t {
	case TmpfsBackendMount:
		return "mount"
	case TmpfsBackendDirectory:
		return "directory"
	case TmpfsBackendBuiltin:
		return "builtin"
	}
	return "auto"
}

// ParseTmpfsBackend reads a backend by its name: auto, mount, directory or builtin.
func ParseTmpfsBackend(s string) (TmpfsBackend, error) {
	switch strings.ToLower(s) {
	case "", "auto":
		return TmpfsBackendAuto, nil
	case "mount":
		return TmpfsBackendMount, nil
	case "directory":
		return TmpfsBackendDirectory, nil
	case "builtin":
		return TmpfsBackendBuiltin, nil
	}
	return TmpfsBackendAuto, fmt.Errorf("no such tmpfs backend %q; they are auto, mount, directory and builtin", s)
}

// TmpfsBackendEnv names the environment variable that picks the backend of every tmpfs that a [Config] leaves to [TmpfsBackendAuto]: a way to run the same guest on each backend, and to turn the two that need the host off.  It is for diagnosis, and it is not part of what a program may depend on.
const TmpfsBackendEnv = "SIMULACRA_TMPFS_BACKEND"

// TmpfsDirsEnv names the environment variable, a list of directories separated by colons, that a [Config] with no [Config.TmpfsDirs] has in their place.  It is for diagnosis as well.
const TmpfsDirsEnv = "SIMULACRA_TMPFS_DIRS"

// backendHost is what the backends ask of the host, which a test of the choice between them replaces.
type backendHost struct {
	statfs    func(path string, st *unix.Statfs_t) error
	mount     func(source, target, fstype string, flags uintptr, data string) error
	unmount   func(target string, flags int) error
	mkdirTemp func(dir, pattern string) (string, error)
	// tmpdirs are the directories that a backing is looked for in, the first that is a tmpfs winning: $TMPDIR, then /tmp.
	tmpdirs func() []string
}

func osBackendHost() backendHost {
	return backendHost{
		statfs:    unix.Statfs,
		mount:     unix.Mount,
		unmount:   unix.Unmount,
		mkdirTemp: os.MkdirTemp,
		tmpdirs: func() []string {
			if t := os.Getenv("TMPDIR"); t != "" && t != "/tmp" {
				return []string{t, "/tmp"}
			}
			return []string{"/tmp"}
		},
	}
}

// probeFlags are the flags of the mount that the mount backend makes: what a guest does with the files is the supervisor's to allow or not, but a setuid bit or a device node of the host's own is never wanted.
const probeFlags = unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC

// tmpfsBacking chooses the backend of each tmpfs mount that BuildVFS makes, makes what the two backends that are the host's need, and undoes it when the VirtualFS is closed.  The probes of the host are made the first time a mount needs them, and each result is kept.
type tmpfsBacking struct {
	host   backendHost
	forced TmpfsBackend
	caps   RuntimeCaps
	v      *vfs.VirtualFS

	mountKnown bool
	mountOK    bool
	mountWhy   string
	mountRoot  string // simulacra-ID, in the first of the tmpdirs that took it: where each real mount is made

	dirs []string // where a backing is looked for

	dirKnown  bool
	dirOK     bool
	dirWhy    string
	dirRoot   string // simulacra-ID, in the first of dirs that is a tmpfs that programs run from, or if none is, in the first tmpfs: where each backing directory is made
	dirNoExec bool   // dirRoot is on a tmpfs that programs do not run from

	next int
}

func newTmpfsBacking(cfg Config, caps RuntimeCaps, v *vfs.VirtualFS, host backendHost) (*tmpfsBacking, error) {
	forced := cfg.TmpfsBackend
	if forced == TmpfsBackendAuto {
		var err error
		if forced, err = ParseTmpfsBackend(os.Getenv(TmpfsBackendEnv)); err != nil {
			return nil, fmt.Errorf("%s: %w", TmpfsBackendEnv, err)
		}
	}
	dirs := cfg.TmpfsDirs
	if len(dirs) == 0 {
		if env := os.Getenv(TmpfsDirsEnv); env != "" {
			dirs = strings.Split(env, ":")
		} else {
			dirs = host.tmpdirs()
		}
	}
	return &tmpfsBacking{host: host, forced: forced, caps: caps, v: v, dirs: dirs}, nil
}

// root makes the directory simulacra-ID in d, and has it taken away, with what is in it, when the VirtualFS is closed.  It holds the lock that tells a later supervisor that this one is alive, and takes away first what a supervisor that was killed left in d ([scratch.Sweep]).
func (b *tmpfsBacking) root(d string) (string, error) {
	scratch.Sweep(d)
	dir, err := b.host.mkdirTemp(d, scratch.Prefix)
	if err != nil {
		return "", err
	}
	release, err := scratch.Hold(dir)
	if err != nil {
		scratch.RemoveTree(dir) //nolint:errcheck // what could not be locked is not kept
		return "", err
	}
	b.v.OnClose(func() error {
		defer release()
		return scratch.RemoveTree(dir)
	})
	return dir, nil
}

// tmpfsDir finds the first of dirs that is a tmpfs, and says whether programs run from it; one that they run from wins over an earlier one that they do not.  why says what was wrong with the others.
func (b *tmpfsBacking) tmpfsDir() (dir string, noexec bool, why string) {
	var bad []string
	for _, d := range b.dirs {
		var st unix.Statfs_t
		if err := b.host.statfs(d, &st); err != nil {
			bad = append(bad, fmt.Sprintf("%s: %v", d, err))
			continue
		}
		if int64(st.Type) != unix.TMPFS_MAGIC {
			bad = append(bad, d+" is not a tmpfs")
			continue
		}
		if st.Flags&unix.ST_NOEXEC != 0 {
			if dir == "" {
				dir, noexec = d, true
			}
			continue
		}
		return d, false, ""
	}
	return dir, noexec, strings.Join(bad, "; ")
}

// canMount says whether the mount backend is there: the supervisor has CAP_SYS_ADMIN (which is the cheap test, so that nothing is made where it cannot work), and a mount of a tmpfs, tried once, works (which is the test that counts, since a user namespace or a profile of the host's can refuse a mount to a process that has the capability).
func (b *tmpfsBacking) canMount() (bool, string) {
	if b.mountKnown {
		return b.mountOK, b.mountWhy
	}
	b.mountKnown = true
	if !b.caps.HasSysAdmin {
		b.mountWhy = "the supervisor does not have CAP_SYS_ADMIN"
		return false, b.mountWhy
	}
	var root string
	err := errors.New("none is named")
	for _, d := range b.dirs {
		if root, err = b.root(d); err == nil {
			break
		}
	}
	if root == "" {
		b.mountWhy = "no directory to mount it on: " + err.Error()
		return false, b.mountWhy
	}
	probe, err := b.host.mkdirTemp(root, "probe-")
	if err != nil {
		b.mountWhy = err.Error()
		return false, b.mountWhy
	}
	// ISOLATION: mount of a tmpfs, to find out whether the host allows it (the mount backend).
	// Checked against: the isolation invariant -- the mount table of the supervisor's mount namespace is shared with the processes outside the supervised tree, and a mount is a change of it, so it is made only on a directory that the supervisor made for it alone (simulacra-ID, mode 0700, in a temporary directory), over nothing that was there, and is detached when the VirtualFS is closed, as the cgroup subtree the invariant allows is its own.
	// Safe because: the probe's directory is new and empty, the tmpfs is of 1 KiB and is unmounted at once, and the only thing that can see it in between is a listing of the mount table.
	if err := b.host.mount("tmpfs", probe, "tmpfs", probeFlags, "size=1k"); err != nil {
		b.mountWhy = "the mount of a tmpfs is refused: " + err.Error()
		return false, b.mountWhy
	}
	if err := b.host.unmount(probe, unix.MNT_DETACH); err != nil {
		b.mountWhy = "the probe could not be unmounted: " + err.Error()
		return false, b.mountWhy
	}
	b.mountRoot, b.mountOK, b.mountWhy = root, true, "a tmpfs can be mounted"
	return true, b.mountWhy
}

// canDirectory says whether the directory backend is there: one of the tmpdirs is a tmpfs, and a directory can be made in it.
func (b *tmpfsBacking) canDirectory() (bool, string) {
	if b.dirKnown {
		return b.dirOK, b.dirWhy
	}
	b.dirKnown = true
	d, noexec, why := b.tmpfsDir()
	if d == "" {
		b.dirWhy = "no tmpfs of the host's to keep it in (" + why + ")"
		return false, b.dirWhy
	}
	root, err := b.root(d)
	if err != nil {
		b.dirWhy = "no tmpfs of the host's to keep it in (" + err.Error() + ")"
		return false, b.dirWhy
	}
	b.dirRoot, b.dirNoExec, b.dirOK = root, noexec, true
	b.dirWhy = d + " is a tmpfs"
	if noexec {
		b.dirWhy += " that programs do not run from"
	}
	return true, b.dirWhy
}

// choose picks the backend of one mount, and says why.  A backend that was asked for and cannot be is an error, and so is an option that only the mount backend can hold where it is not there.
func (b *tmpfsBacking) choose(ms *MountSpec) (TmpfsBackend, string, error) {
	needsMount := ms.Mpol != "" || ms.Huge != ""
	holdsLimits := ms.Size == 0 && ms.Inodes == 0 // a directory cannot say that a tmpfs is full
	mpolErr := func(why string) error {
		key := "mpol"
		if ms.Mpol == "" {
			key = "huge"
		}
		return fmt.Errorf("%s= on type=tmpfs requires a real tmpfs mount (CAP_SYS_ADMIN); not available in the current environment (%s)", key, why)
	}
	switch b.forced {
	case TmpfsBackendBuiltin:
		if needsMount {
			return 0, "", mpolErr("the in-memory tree was asked for")
		}
		return TmpfsBackendBuiltin, "it was asked for", nil
	case TmpfsBackendMount:
		ok, why := b.canMount()
		if !ok {
			return 0, "", fmt.Errorf("a real mount of the tmpfs was asked for and is not available: %s", why)
		}
		return TmpfsBackendMount, "it was asked for, and " + why, nil
	case TmpfsBackendDirectory:
		if needsMount {
			return 0, "", mpolErr("a directory was asked for")
		}
		if !holdsLimits { // the backend is the highest that is tried, so that a run with a limit on one mount (the default /dev/shm has one) is not an error: the tree holds it
			return TmpfsBackendBuiltin, "a directory cannot hold size= or nr_inodes=", nil
		}
		ok, why := b.canDirectory()
		if !ok {
			return 0, "", fmt.Errorf("a directory on a tmpfs was asked for and is not available: %s", why)
		}
		return TmpfsBackendDirectory, "it was asked for, and " + why, nil
	}
	ok, mountWhy := b.canMount()
	if ok {
		return TmpfsBackendMount, mountWhy, nil
	}
	if needsMount {
		return 0, "", mpolErr(mountWhy)
	}
	if !holdsLimits {
		return TmpfsBackendBuiltin, "a limit is held only by a real tmpfs or the tree, and " + mountWhy, nil
	}
	ok, dirWhy := b.canDirectory()
	if !ok || b.dirNoExec && !ms.NoExec { // a program that the guest makes in the tree has to run, as it does in the tree itself
		return TmpfsBackendBuiltin, dirWhy + ", and " + mountWhy, nil
	}
	return TmpfsBackendDirectory, dirWhy + ", and " + mountWhy, nil
}

// mountData is the data of the mount of a mount tmpfs: the limits and the policies that the kernel is to hold.  The owner and mode of the root are not in it, since the uid= and gid= of a mount are the guest's, which is not the host's to number: the Residual says them ([vfs.VirtualFS.InitTmpfsRoot]).
func mountData(ms *MountSpec) string {
	var opts []string
	if ms.Size > 0 {
		opts = append(opts, "size="+strconv.FormatInt(ms.Size, 10))
	}
	if ms.Inodes > 0 {
		opts = append(opts, "nr_inodes="+strconv.FormatInt(ms.Inodes, 10))
	}
	if ms.Mpol != "" {
		opts = append(opts, "mpol="+ms.Mpol)
	}
	if ms.Huge != "" {
		opts = append(opts, "huge="+ms.Huge)
	}
	return strings.Join(opts, ",")
}

// layer makes the layer of one tmpfs mount, in the backend that choose says.  A layer of the tree is [buildTmpfsLayer]'s; the other two are a directory of the host with its Residual, as a bind mount's is, whose root has the mode and owner that a tmpfs has.
func (b *tmpfsBacking) layer(ms *MountSpec) (vfs.Layer, error) {
	backend, why, err := b.choose(ms)
	if err != nil {
		return vfs.Layer{}, err
	}
	slog.Debug("tmpfs backing", "dst", ms.Destination, "backend", backend.String(), "why", why)
	if backend == TmpfsBackendBuiltin {
		return buildTmpfsLayer(ms)
	}
	ro := ms.ReadOnly != nil && *ms.ReadOnly
	b.next++
	var dir string
	if backend == TmpfsBackendMount {
		dir = filepath.Join(b.mountRoot, "mnt-"+strconv.Itoa(b.next))
	} else {
		dir = filepath.Join(b.dirRoot, "mnt-"+strconv.Itoa(b.next))
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return vfs.Layer{}, fmt.Errorf("make the directory of the tmpfs: %w", err)
	}
	if backend == TmpfsBackendMount {
		// ISOLATION: mount of a tmpfs that is the backing of a guest's tmpfs (the mount backend).
		// Checked against: the isolation invariant -- the mount table of the supervisor's mount namespace is shared with the processes outside the supervised tree, and a mount is a change of it, so it is made only on a directory that the supervisor made for it alone (simulacra-ID, mode 0700, in a temporary directory), over nothing that was there, and is detached when the VirtualFS is closed, as the cgroup subtree the invariant allows is its own.
		// Safe because: the directory is the supervisor's own and empty, the mount is nosuid and nodev (a setuid file or a device node of the guest's is a record, never the host's), and the guest reaches it only by the paths of its own tree.
		if err := b.host.mount("tmpfs", dir, "tmpfs", probeFlags&^unix.MS_NOEXEC, mountData(ms)); err != nil {
			return vfs.Layer{}, fmt.Errorf("mount the tmpfs: %w", err)
		}
		// first made is last taken away: the mount goes (detached, so that a file that is still open does not keep it) before the directory it is on, which the removal of the root then finds empty
		b.v.OnClose(func() error {
			// ISOLATION: unmount of the tmpfs that this supervisor mounted (the mount backend).
			// Checked against: the isolation invariant -- the mount table is shared, and only the mounts that the supervisor made are taken out of it.
			// Safe because: dir is the path that the supervisor mounted a tmpfs on, a moment of its own history that nothing a guest does changes, and MNT_DETACH leaves a mount that a file still holds to go when the last is closed.
			return b.host.unmount(dir, unix.MNT_DETACH)
		})
	}
	// the Residual is kept in memory and is never written: a file in the directory would be in a guest's watch of its root, and would take from the quota of a mount tmpfs, and a file beside it is on the disk where the temporary directory is
	layer, err := buildBindLayerWith(&MountSpec{Type: "bind", Source: dir, Destination: ms.Destination}, ro, false, "")
	if err != nil {
		return vfs.Layer{}, err
	}
	// the root is made as a tmpfs's is: 01777 and root's, unless the mount says, which is done through a mount that is not in the table, since the layer of a read-only tmpfs is not one that a guest may change
	mode, uid, gid := uint32(0o1777), uint32(0), uint32(0)
	if ms.Mode != nil {
		mode = *ms.Mode & 0o7777
	}
	if ms.UID != nil {
		uid = *ms.UID
	}
	if ms.GID != nil {
		gid = *ms.GID
	}
	writable := layer
	writable.Writable = true
	if err := b.v.InitTmpfsRoot(&vfs.Mount{FSType: vfs.FSTypeTmpfs, Target: ms.Destination, Layers: []vfs.Layer{writable}}, 0, mode, uid, gid); err != nil { // coverage exception: the directory is new and its owner's, and keeps its owner's access whatever mode a guest gives it
		layer.Backend.Close() //nolint:errcheck // what could not be made is not kept
		return vfs.Layer{}, fmt.Errorf("give the tmpfs its root: %w", err)
	}
	return layer, nil
}
