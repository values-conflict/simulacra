package vfs

import (
	"path"
	"strings"
	"syscall"
)

// Limits confines a resolution as the RESOLVE_ flags of openat2(2) do.  A nil *Limits confines nothing.
type Limits struct {
	// Root is the resolved virtual path of the directory the lookup starts from: the subtree for Beneath and InRoot, and where NoXDev's mount is taken from.
	Root string

	Beneath      bool // nothing may lead out of Root's subtree: ".." from Root and absolute links are EXDEV
	InRoot       bool // Root is the root directory: ".." from it stays, and absolute links start there
	NoSymlinks   bool // following any link is ELOOP
	NoMagicLinks bool // following a /proc magic link is ELOOP
	NoXDev       bool // leaving the starting mount is EXDEV

	// Chroot says that InRoot is the root directory of the task (chroot(2)) and not the limit of one call: what a task does with a /proc magic link is its own, whatever its root.
	Chroot bool
}

// up applies ".." at the directory dir, reporting whether dir is as far up as these limits go.
func (l *Limits) up(dir string) (stay bool, err error) {
	switch {
	case l == nil || dir != l.Root:
		return false, nil
	case l.Beneath:
		return false, syscall.EXDEV
	}
	return l.InRoot, nil
}

// link returns where following the link target, with rem left to walk, leads: p is where it would without limits.
func (l *Limits) link(p, target, rem string) (string, error) {
	switch {
	case l == nil:
		return p, nil
	case l.NoSymlinks:
		return "", syscall.ELOOP
	case !path.IsAbs(target):
		return p, nil
	case l.Beneath:
		return "", syscall.EXDEV
	case l.InRoot:
		return strings.TrimSuffix(l.Root, "/") + target + rem, nil
	}
	return p, nil
}

// magic is why a /proc magic link may not be followed.
func (l *Limits) magic() error {
	switch {
	case l == nil:
		return nil
	case l.Beneath || l.InRoot && !l.Chroot:
		return syscall.EXDEV
	case l.NoMagicLinks || l.NoSymlinks:
		return syscall.ELOOP
	case l.NoXDev:
		return syscall.EXDEV
	}
	return nil
}

// crosses is why the resolved path p may not be walked, if reaching it from l.Root leaves the starting mount.
func (v *VirtualFS) crosses(l *Limits, p string) error {
	if l == nil || !l.NoXDev {
		return nil
	}
	start := v.MountForPath(l.Root)
	for q := p; ; q = path.Dir(q) {
		if v.MountForPath(q) != start {
			return syscall.EXDEV
		}
		if above := path.Dir(q); above == q || above == l.Root || strings.HasPrefix(l.Root+"/", strings.TrimSuffix(above, "/")+"/") {
			return nil
		}
	}
}

// Reserved reports whether vpath names the supervisor's own file at the top of a layer, which a guest may neither see nor create.
func (v *VirtualFS) Reserved(vpath string, opts ResolveOpts) bool {
	dir, name := path.Split(vpath)
	if name != ReservedFileName {
		return false
	}
	r, err := v.resolve(dir, ResolveOpts{Follow: true, Creds: opts.Creds, Self: opts.Self})
	return err == nil && !r.Synthetic && !r.Magic && r.Rel == "/"
}
