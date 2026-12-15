package main

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"z.gfire.dev/gvx/pkg/gvx"
)

// errUnsupported marks a simulacra feature that the gvx backend cannot express; every use is a startup error (exit 125) rather than a silent approximation.
var errUnsupported = errors.New("not supported by the gvx backend")

// layerSpec is the simulacra-shaped description of the guest filesystem, parsed from flags but not yet bound to gvx.  It is the seam that keeps flag parsing and gvx translation separately testable.
type layerSpec struct {
	// root is the base layer host directory for dst=/ ("" means the implicit src=/ passthrough)
	root string
	// rootRO is set by `--root PATH:ro`
	rootRO bool
	// overlays are the dst=/ overlay layers in declaration order (first is lowest)
	overlays []overlayLayer
	// inMemory is the position-independent topmost ephemeral layer at dst=/
	inMemory bool
	// readOnly is the --read-only default access mode
	readOnly bool
	// mounts are the non-root --mount entries (bind and tmpfs)
	mounts []mountEntry
	// forwards are the bind mounts whose source is a host unix socket: gvx hostfs cannot bind sockets, so they become guest-to-host UnixForwards (see sockets.go); filled by gvxMounts
	forwards []gvx.UnixForward
}

type overlayLayer struct {
	path     string
	readOnly bool
}

// mountEntry is one parsed `--mount` at a dst other than "/".
type mountEntry struct {
	kind     string // "bind" or "tmpfs"
	src      string
	dst      string
	readOnly bool
	rw       bool // explicit rw overrides --read-only
	size     int64
}

// validPath implements the "explicit path syntax required" rule: `.`, `..`, or a `/`, `./`, `../` prefix.
func validPath(p string) error {
	if p == "." || p == ".." || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../") {
		return nil
	}
	return fmt.Errorf("ambiguous path %q: use ./%s for relative to workdir or /%s for absolute", p, p, p)
}

// splitAccess strips a trailing `:ro` / `:rw` from a --root / --overlay value.
func splitAccess(v string) (p string, ro, rw bool) {
	switch {
	case strings.HasSuffix(v, ":ro"):
		return strings.TrimSuffix(v, ":ro"), true, false
	case strings.HasSuffix(v, ":rw"):
		return strings.TrimSuffix(v, ":rw"), false, true
	}
	return v, false, false
}

// addRoot records `--root PATH[:ro|:rw]`; duplicate non-overlay dst=/ mounts are a startup error per the "exactly one base per dst" rule.
func (l *layerSpec) addRoot(v string) error {
	p, ro, _ := splitAccess(v)
	if err := validPath(p); err != nil {
		return err
	}
	if l.root != "" {
		return errors.New("duplicate base mount at /: only one non-overlay mount is allowed per destination; add ,overlay to stack an additional layer")
	}
	l.root, l.rootRO = p, ro
	return nil
}

// addOverlay records `--overlay PATH[:ro|:rw]` in declaration order.
func (l *layerSpec) addOverlay(v string) error {
	p, ro, _ := splitAccess(v)
	if err := validPath(p); err != nil {
		return err
	}
	l.overlays = append(l.overlays, overlayLayer{path: p, readOnly: ro})
	return nil
}

// addMount parses one canonical `--mount` value (CSV micro-format, RFC 4180 quoting) and routes dst=/ entries into the root stack, so `--root X` and `--mount type=bind,src=X,dst=/` are the same thing.
func (l *layerSpec) addMount(v string) error {
	r := csv.NewReader(strings.NewReader(v))
	r.LazyQuotes = false
	toks, err := r.Read()
	if err != nil {
		return fmt.Errorf("invalid --mount %q: %w", v, err)
	}

	var (
		m       mountEntry
		overlay bool
		ro, rw  bool
		haveSrc bool
	)
	for _, tok := range toks {
		key, val, hasVal := strings.Cut(tok, "=")
		switch key {
		case "type":
			m.kind = val
		case "src", "source":
			m.src, haveSrc = val, true
		case "dst", "target":
			m.dst = val
		case "ro":
			ro = true
		case "rw":
			rw = true
		case "overlay":
			overlay = true
		case "size":
			n, err := parseSize(val)
			if err != nil {
				return fmt.Errorf("invalid --mount size=%q: %w", val, err)
			}
			m.size = n
		case "residual", "nodev", "noexec", "nosuid", "mode", "uid", "gid", "nr_inodes", "noatime", "relatime", "strictatime", "mpol", "huge":
			return fmt.Errorf("--mount option %q: %w", key, errUnsupported)
		default:
			if !hasVal && key == "" {
				return fmt.Errorf("invalid --mount %q: empty option", v)
			}
			return fmt.Errorf("invalid --mount %q: unknown option %q", v, key)
		}
	}
	if ro && rw {
		return fmt.Errorf("invalid --mount %q: ro and rw are mutually exclusive", v)
	}
	m.readOnly, m.rw = ro, rw

	switch m.kind {
	case "bind":
		if !haveSrc {
			return errors.New("src= is required for type=bind; a bind mount must specify a source path (e.g., --mount type=bind,src=/host/path,dst=/guest/path)")
		}
		if err := validPath(m.src); err != nil {
			return err
		}
	case "tmpfs":
		if haveSrc {
			return errors.New("src= is not valid for type=tmpfs; tmpfs mounts have no source path")
		}
	case "":
		return fmt.Errorf("invalid --mount %q: type= is required", v)
	default:
		return fmt.Errorf("unknown mount type %q; valid types are bind and tmpfs (plugin mounts: %w)", m.kind, errUnsupported)
	}
	if m.dst == "" {
		return fmt.Errorf("invalid --mount %q: dst= is required", v)
	}
	if err := validPath(m.dst); err != nil {
		return err
	}

	if path.Clean(m.dst) == "/" {
		switch {
		case m.kind == "tmpfs" && overlay:
			l.inMemory = true
		case m.kind == "bind" && overlay:
			return l.addOverlay(m.src + suffixFor(ro, rw))
		case m.kind == "bind":
			return l.addRoot(m.src + suffixFor(ro, rw))
		default:
			return fmt.Errorf("--mount type=%s at dst=/ without overlay: %w", m.kind, errUnsupported)
		}
		return nil
	}

	if overlay {
		// simulacra writes land in src; gvx's overlay treats the host dir as an immutable lower, so the semantics are inverted
		return fmt.Errorf("--mount ...,overlay below /: %w (gvx overlays keep the host directory read-only and write elsewhere)", errUnsupported)
	}
	m.dst = path.Clean(m.dst)
	l.mounts = append(l.mounts, m)
	return nil
}

func suffixFor(ro, rw bool) string {
	switch {
	case ro:
		return ":ro"
	case rw:
		return ":rw"
	}
	return ""
}

// parseSize understands the base-2 suffixes the spec lists (k/K/KiB, m/M/MiB, g/G/GiB, TiB) and plain bytes.
func parseSize(s string) (int64, error) {
	mult := int64(1)
	for _, sfx := range []struct {
		s string
		m int64
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"TiB", 1 << 40}, {"k", 1 << 10}, {"K", 1 << 10}, {"m", 1 << 20}, {"M", 1 << 20}, {"g", 1 << 30}, {"G", 1 << 30}} {
		if strings.HasSuffix(s, sfx.s) {
			s, mult = strings.TrimSuffix(s, sfx.s), sfx.m
			break
		}
	}
	var n int64
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil || n < 0 || fmt.Sprint(n) != s {
		return 0, fmt.Errorf("unrecognized size %q; valid suffixes are k/K/m/M/g/G or KiB/MiB/GiB/TiB", s)
	}
	return n * mult, nil
}

// skipTopLevel are directories gvx synthesizes itself; mounting host copies over them would hand the guest the real /proc, /sys, or /dev -- an isolation bug.
var skipTopLevel = map[string]bool{"proc": true, "sys": true, "dev": true}

// rootMountOpts are the gvx options that make a host directory look like simulacra's passthrough root: host modes and owners, and absolute host symlinks left intact.
func rootMountOpts(m *gvx.Mount) {
	m.SymlinkMode = gvx.SymlinkHost
	m.PermMode = gvx.HostPermHost
}

// resolveInBase lexically resolves a top-level symlink inside base, the way a chroot would (absolute targets are re-rooted at base); returns the host path of the target directory, or "" when it is not a directory within base.  Lexical on purpose -- EvalSymlinks would follow absolute links out of base.
func resolveInBase(base, name string) string {
	cur := path.Join("/", name)
	for hops := 0; hops < 8; hops++ {
		host := filepath.Join(base, filepath.FromSlash(cur))
		fi, err := os.Lstat(host)
		if err != nil {
			return ""
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			if fi.IsDir() {
				return host
			}
			return ""
		}
		tgt, err := os.Readlink(host)
		if err != nil {
			return ""
		}
		if path.IsAbs(tgt) {
			cur = path.Clean(tgt)
		} else {
			cur = path.Join(path.Dir(cur), tgt)
		}
	}
	return ""
}

// rootMounts expands the dst=/ layer stack into per-top-level gvx mounts, because gvx has no "host dir as guest /" (its root is an empty tmpfs or an image overlay) and Mount.GuestPath may not be "/".
func (l *layerSpec) rootMounts(ctx slogCtx) ([]gvx.Mount, error) {
	base := l.root
	if base == "" {
		base = "/"
	}
	base = filepath.Clean(base)
	if _, err := os.Stat(base); err != nil {
		return nil, fmt.Errorf("root %q: %w", base, err)
	}

	if len(l.overlays) > 1 || (len(l.overlays) > 0 && l.inMemory) {
		return nil, fmt.Errorf("more than one layer above the base at /: %w (gvx overlays take one lower and one upper)", errUnsupported)
	}

	// gvx refuses a read-only overlay that has an upper volume, and a persistent upper is the whole point of --overlay, so there is nothing left to express
	if len(l.overlays) == 1 && (l.overlays[0].readOnly || l.readOnly) {
		return nil, fmt.Errorf("a read-only --overlay (or --read-only together with --overlay): %w (gvx cannot mount a read-only overlay that has a persistent upper)", errUnsupported)
	}

	ents, err := os.ReadDir(base)
	if err != nil {
		return nil, fmt.Errorf("read root %q: %w", base, err)
	}

	// gvx refuses an upper image that lies inside any read-only lower, and with the implicit / root every host path does; the upper's own path is carved out of the lowers instead (see mountsAround)
	var exclude string
	if len(l.overlays) == 1 {
		if exclude, err = filepath.Abs(l.overlays[0].path); err != nil {
			return nil, fmt.Errorf("overlay path: %w", err)
		}
	}

	var out []gvx.Mount
	for _, e := range ents {
		name := e.Name()
		if skipTopLevel[name] {
			continue
		}
		src := filepath.Join(base, name)
		if e.Type()&fs.ModeSymlink != 0 {
			src = resolveInBase(base, name)
			if src == "" {
				ctx.debug("skipping top-level symlink with no in-root directory target", "name", name)
				continue
			}
		} else if !e.IsDir() {
			ctx.debug("skipping top-level non-directory", "name", name)
			continue
		}
		// a dir the host user cannot read would fail the whole sandbox at New; skip it like an empty dir
		if d, err := os.Open(src); err != nil {
			ctx.debug("skipping unreadable top-level directory", "name", name, "err", err)
			continue
		} else {
			d.Close()
		}

		ms, err := l.mountsAround(ctx, src, "/"+name, exclude)
		if err != nil {
			return nil, err
		}
		out = append(out, ms...)
	}
	return out, nil
}

// mountsAround returns the mount for src, or, when the persistent upper path (exclude) lies inside src, one mount per child directory with the branch leading to the upper left out.  Side effect: loose files beside the carved-out path stop being visible, since gvx overlays and binds-of-directories only take directories; logged at debug.
func (l *layerSpec) mountsAround(ctx slogCtx, src, dst, exclude string) ([]gvx.Mount, error) {
	if exclude == "" || !within(src, exclude) {
		m, err := l.rootMountFor(src, dst)
		if err != nil {
			return nil, err
		}
		return []gvx.Mount{m}, nil
	}
	if filepath.Clean(src) == exclude {
		// the upper dir itself: invisible to the guest, which also keeps it from tampering with its own upper
		return nil, nil
	}
	ents, err := os.ReadDir(src)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", src, err)
	}
	var out []gvx.Mount
	for _, e := range ents {
		child := filepath.Join(src, e.Name())
		if !e.IsDir() {
			ctx.debug("hidden: file beside the overlay upper", "path", child)
			continue
		}
		if d, err := os.Open(child); err != nil {
			ctx.debug("skipping unreadable directory", "path", child, "err", err)
			continue
		} else {
			d.Close()
		}
		ms, err := l.mountsAround(ctx, child, path.Join(dst, e.Name()), exclude)
		if err != nil {
			return nil, err
		}
		out = append(out, ms...)
	}
	return out, nil
}

// within reports whether target is dir itself or lies beneath it (lexically; both absolute and clean).
func within(dir, target string) bool {
	rel, err := filepath.Rel(filepath.Clean(dir), target)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}

// rootMountFor picks the gvx mount kind for one top-level directory from the layer stack: passthrough bind, ephemeral overlay (--in-memory), or persistent overlay (--overlay).
func (l *layerSpec) rootMountFor(src, dst string) (gvx.Mount, error) {
	var m gvx.Mount
	switch {
	case l.inMemory:
		// writes COW into a tmpfs upper and vanish at exit; the host dir is only ever a read-only lower
		m = gvx.Mount{Kind: gvx.MountOverlay, Driver: gvx.DriverHostfs, HostPath: src, GuestPath: dst, ReadOnly: l.rootRO || l.readOnly}
	case len(l.overlays) == 1:
		ov := l.overlays[0]
		m = gvx.Mount{Kind: gvx.MountOverlay, Driver: gvx.DriverHostfs, HostPath: src, GuestPath: dst}
		// gvx persists an overlay upper as an ext4lite image, one per mount, so the directory given to --overlay holds those images (NOT a plain directory tree as in simulacra; see README, a live directory-backed upper is not reachable from outside gvx)
		m.UpperImagePath = filepath.Join(ov.path, url.PathEscape(strings.TrimPrefix(dst, "/"))+".ext4")
	default:
		// no overlay at all: simulacra's implicit passthrough, writes reach the host (subject to host permissions)
		m = gvx.Mount{Kind: gvx.MountBind, HostPath: src, GuestPath: dst, ReadOnly: l.rootRO || l.readOnly}
	}
	rootMountOpts(&m)
	return m, nil
}

// gvxMounts is the whole translation: root stack first, then explicit mounts (longest-prefix wins in gvx too, so order is only for readability).
func (l *layerSpec) gvxMounts(ctx slogCtx) ([]gvx.Mount, error) {
	out, err := l.rootMounts(ctx)
	if err != nil {
		return nil, err
	}
	// topmost overlay auto-creation: a persistent upper dir that does not exist yet is the normal first-run state
	if len(l.overlays) == 1 {
		if err := os.MkdirAll(l.overlays[0].path, 0o700); err != nil {
			return nil, fmt.Errorf("create overlay directory: %w", err)
		}
	}

	l.forwards = nil
	for _, e := range l.mounts {
		if e.kind == "bind" {
			if fi, err := os.Stat(e.src); err == nil && fi.Mode()&fs.ModeSocket != 0 {
				if (l.readOnly || e.readOnly) && !e.rw {
					ctx.debug("a socket forward has no read-only mode; ignoring the ro request", "dst", e.dst)
				}
				l.forwards = append(l.forwards, gvx.UnixForward{GuestPath: e.dst, HostSocket: e.src})
				continue
			}
		}
		// an explicit mount replaces a root-derived one at the same dst (no ,overlay -> "replaces the subtree" per the spec); gvx would reject the duplicate
		if n := len(out); n > 0 {
			out = slices.DeleteFunc(out, func(m gvx.Mount) bool { return m.GuestPath == e.dst })
			if len(out) != n {
				ctx.debug("explicit mount replaces a root-derived mount at the same dst", "dst", e.dst)
			}
		}
		if err := checkMountpoint(out, e.dst); err != nil {
			return nil, err
		}
		ro := (l.readOnly || e.readOnly) && !e.rw
		switch e.kind {
		case "tmpfs":
			out = append(out, gvx.Mount{Kind: gvx.MountTmpfs, GuestPath: e.dst, TmpfsSizeBytes: e.size, ReadOnly: ro})
		case "bind":
			m := gvx.Mount{Kind: gvx.MountBind, HostPath: e.src, GuestPath: e.dst, ReadOnly: ro}
			rootMountOpts(&m)
			out = append(out, m)
		}
	}
	// forwards are checked against the final mount set, so a --tmpfs listed after the socket mount still counts
	for _, uf := range l.forwards {
		if err := checkForwardTarget(out, uf.GuestPath); err != nil {
			return nil, err
		}
	}
	slices.SortStableFunc(out, func(a, b gvx.Mount) int { return strings.Compare(a.GuestPath, b.GuestPath) })
	return out, nil
}

// checkMountpoint guards the one place gvx's mountpoint handling diverges from the spec's "missing dst is synthesized virtually": inside a passthrough (MountBind) host directory gvx creates the mountpoint on the real host, which fails with EACCES on root-owned dirs and silently litters writable ones.  An overlay upper (--in-memory / --overlay) gives gvx somewhere virtual to put it, so only MountBind parents are checked.
func checkMountpoint(existing []gvx.Mount, dst string) error {
	for _, m := range existing {
		if m.Kind != gvx.MountBind || m.GuestPath == dst || !strings.HasPrefix(dst, m.GuestPath+"/") {
			continue
		}
		host := filepath.Join(m.HostPath, filepath.FromSlash(strings.TrimPrefix(dst, m.GuestPath)))
		if fi, err := os.Stat(host); err != nil || !fi.IsDir() {
			return fmt.Errorf("--mount dst=%s: mountpoint %s does not exist on the host and the root is a passthrough (gvx would create it there); create it, or use --in-memory/--overlay so it can be virtual", dst, host)
		}
	}
	return nil
}

// slogCtx is the tiny logging seam the translator needs, so tests can run it without a global slog default.
type slogCtx struct{ log *slog.Logger }

func (c slogCtx) debug(msg string, args ...any) {
	if c.log != nil {
		c.log.Debug(msg, args...)
	}
}

// checkForwardTarget guards where a forwarded socket's guest node is created: gvx binds it in the guest VFS, and under a passthrough (MountBind) host directory that node would have to be a socket inode on hostfs, which hostfs cannot create.  An overlay upper (--in-memory / --overlay) is virtual, so only MountBind parents are checked.
func checkForwardTarget(mounts []gvx.Mount, dst string) error {
	var owner *gvx.Mount
	for i := range mounts {
		m := &mounts[i]
		if (dst == m.GuestPath || strings.HasPrefix(dst, m.GuestPath+"/")) && (owner == nil || len(m.GuestPath) > len(owner.GuestPath)) {
			owner = m
		}
	}
	if owner != nil && owner.Kind == gvx.MountBind {
		return fmt.Errorf("--mount dst=%s: a forwarded host socket needs a virtual place to live, but %s is a passthrough host directory (gvx hostfs cannot create socket nodes); use --in-memory/--overlay, or a dst under a --tmpfs", dst, owner.GuestPath)
	}
	return nil
}
