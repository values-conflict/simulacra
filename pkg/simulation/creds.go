package simulation

import (
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

// The identity of a process, and how setuid(2) and its relatives change it.  The kernel's own credentials are never touched (the supervisor's user is the only one the host knows): what changes is the virtual identity, by the rules of kernel/sys.c.  The privileged case of each rule is that of CAP_SETUID and CAP_SETGID, which the process's effective set says, and a change of the user IDs changes the sets as the kernel's does (capabilities.go).

// KeepID, as an argument to setreuid(2), setresuid(2) and their group counterparts, leaves an ID as it is.
const KeepID = ^uint32(0)

// ngroupsMax is the kernel's NGROUPS_MAX.
const ngroupsMax = 65536

// Credentials is a consistent copy of the identity of a process.
type Credentials struct {
	RUID, EUID, SUID, FsUID uint32
	RGID, EGID, SGID, FsGID uint32
	Groups                  []uint32 // supplementary groups, in the order getgroups(2) lists them
	Caps                    Capabilities
	Securebits              uint32
	NoNewPrivs              bool
}

// Snapshot returns the identity as it is now.
func (c *SharedCreds) Snapshot() Credentials {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Credentials{
		RUID: c.VirtualRUID, EUID: c.VirtualEUID, SUID: c.VirtualSUID, FsUID: c.VirtualFsUID,
		RGID: c.VirtualRGID, EGID: c.VirtualEGID, SGID: c.VirtualSGID, FsGID: c.VirtualFsGID,
		Groups: slices.Clone(c.VirtualGroups),
		Caps:   c.VirtualCaps,

		Securebits: c.VirtualSecurebits,
		NoNewPrivs: c.VirtualNoNewPrivs,
	}
}

// Capable reports whether the identity has capability c in its effective set, which is what a check of the kernel's for a capability asks.
func (c Credentials) Capable(capability int) bool { return c.Caps.Effective.Has(capability) }

// Setuid is setuid(2): a privileged process sets all three IDs, and any other only the effective one, to its real or saved ID.
func (c *SharedCreds) Setuid(uid uint32) syscall.Errno {
	if uid == KeepID {
		return syscall.EINVAL
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	oldReal, oldEffective, oldSaved := c.VirtualRUID, c.VirtualEUID, c.VirtualSUID
	switch {
	case c.VirtualCaps.Effective.Has(unix.CAP_SETUID):
		c.VirtualRUID, c.VirtualSUID = uid, uid
	case uid != c.VirtualRUID && uid != c.VirtualSUID:
		return syscall.EPERM
	}
	c.VirtualEUID, c.VirtualFsUID = uid, uid
	c.afterSetxuid(oldReal, oldEffective, oldSaved)
	return 0
}

// Setgid is setgid(2), by the same rule.
func (c *SharedCreds) Setgid(gid uint32) syscall.Errno {
	if gid == KeepID {
		return syscall.EINVAL
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.VirtualCaps.Effective.Has(unix.CAP_SETGID):
		c.VirtualRGID, c.VirtualSGID = gid, gid
	case gid != c.VirtualRGID && gid != c.VirtualSGID:
		return syscall.EPERM
	}
	c.VirtualEGID, c.VirtualFsGID = gid, gid
	return 0
}

// setre is setreuid(2) and setregid(2): the real ID may be set to the real or effective one, and the effective ID to any of the three; and the saved ID follows the effective one when the real ID is set, or the effective one is set to other than the real.
func setre(r, e uint32, real, effective, saved *uint32, fs *uint32, privileged bool) syscall.Errno {
	newReal, newEffective, newSaved := *real, *effective, *saved
	if r != KeepID {
		newReal = r
		if r != *real && r != *effective && !privileged {
			return syscall.EPERM
		}
	}
	if e != KeepID {
		newEffective = e
		if e != *real && e != *effective && e != *saved && !privileged {
			return syscall.EPERM
		}
	}
	if r != KeepID || e != KeepID && e != *real {
		newSaved = newEffective
	}
	*real, *effective, *saved, *fs = newReal, newEffective, newSaved, newEffective
	return 0
}

// Setreuid is setreuid(2).
func (c *SharedCreds) Setreuid(r, e uint32) syscall.Errno {
	c.mu.Lock()
	defer c.mu.Unlock()
	oldReal, oldEffective, oldSaved := c.VirtualRUID, c.VirtualEUID, c.VirtualSUID
	errno := setre(r, e, &c.VirtualRUID, &c.VirtualEUID, &c.VirtualSUID, &c.VirtualFsUID, c.VirtualCaps.Effective.Has(unix.CAP_SETUID))
	if errno == 0 {
		c.afterSetxuid(oldReal, oldEffective, oldSaved)
	}
	return errno
}

// Setregid is setregid(2).
func (c *SharedCreds) Setregid(r, e uint32) syscall.Errno {
	c.mu.Lock()
	defer c.mu.Unlock()
	return setre(r, e, &c.VirtualRGID, &c.VirtualEGID, &c.VirtualSGID, &c.VirtualFsGID, c.VirtualCaps.Effective.Has(unix.CAP_SETGID))
}

// setres is setresuid(2) and setresgid(2): each ID that is given is set, and the unprivileged may only name one they have.
func setres(r, e, s uint32, real, effective, saved, fs *uint32, privileged bool) syscall.Errno {
	if !privileged {
		for _, id := range []uint32{r, e, s} {
			if id != KeepID && id != *real && id != *effective && id != *saved {
				return syscall.EPERM
			}
		}
	}
	if r != KeepID {
		*real = r
	}
	if e != KeepID {
		*effective = e
	}
	if s != KeepID {
		*saved = s
	}
	*fs = *effective
	return 0
}

// Setresuid is setresuid(2).
func (c *SharedCreds) Setresuid(r, e, s uint32) syscall.Errno {
	c.mu.Lock()
	defer c.mu.Unlock()
	oldReal, oldEffective, oldSaved := c.VirtualRUID, c.VirtualEUID, c.VirtualSUID
	errno := setres(r, e, s, &c.VirtualRUID, &c.VirtualEUID, &c.VirtualSUID, &c.VirtualFsUID, c.VirtualCaps.Effective.Has(unix.CAP_SETUID))
	if errno == 0 {
		c.afterSetxuid(oldReal, oldEffective, oldSaved)
	}
	return errno
}

// Setresgid is setresgid(2).
func (c *SharedCreds) Setresgid(r, e, s uint32) syscall.Errno {
	c.mu.Lock()
	defer c.mu.Unlock()
	return setres(r, e, s, &c.VirtualRGID, &c.VirtualEGID, &c.VirtualSGID, &c.VirtualFsGID, c.VirtualCaps.Effective.Has(unix.CAP_SETGID))
}

// Setfsuid is setfsuid(2): it sets the ID that files are checked by if it is one the process has, or it is privileged, and says what the ID was in either case.
func (c *SharedCreds) Setfsuid(uid uint32) (was uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	was = c.VirtualFsUID
	if uid != KeepID && (c.VirtualCaps.Effective.Has(unix.CAP_SETUID) || uid == c.VirtualRUID || uid == c.VirtualEUID || uid == c.VirtualSUID || uid == c.VirtualFsUID) {
		c.VirtualFsUID = uid
		c.afterSetfsuid(was)
	}
	return was
}

// Setfsgid is setfsgid(2).
func (c *SharedCreds) Setfsgid(gid uint32) (was uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	was = c.VirtualFsGID
	if gid != KeepID && (c.VirtualCaps.Effective.Has(unix.CAP_SETGID) || gid == c.VirtualRGID || gid == c.VirtualEGID || gid == c.VirtualSGID || gid == c.VirtualFsGID) {
		c.VirtualFsGID = gid
	}
	return was
}

// Setgroups is setgroups(2): privileged only, and the list is kept sorted, as the kernel keeps it.
func (c *SharedCreds) Setgroups(list []uint32) syscall.Errno {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case !c.VirtualCaps.Effective.Has(unix.CAP_SETGID):
		return syscall.EPERM
	case len(list) > ngroupsMax:
		return syscall.EINVAL
	}
	c.VirtualGroups = slices.Sorted(slices.Values(list))
	return 0
}

// MaySetGroups reports whether the process may call setgroups(2) at all, which takes CAP_SETGID.
func (c *SharedCreds) MaySetGroups() bool { return c.Snapshot().Capable(unix.CAP_SETGID) }

// Groups returns a copy of the supplementary group list (the caller may mutate it).
func (c *SharedCreds) Groups() []uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.VirtualGroups)
}

// Exec is what execve(2) does to the identity of a process that runs a program whose file is owned by uid and gid, and has the set-user-ID bit if setuid, the set-group-ID bit if setgid: the saved and file-system IDs become the effective ones, which the bits of the file first set to the file's, and the capability sets become what the kernel makes of them for a program that has no file capabilities.  It reports whether the effective IDs are other than they were, which the new image is not dumpable for.
func (c *SharedCreds) Exec(uid, gid uint32, setuid, setgid bool) (changed bool) {
	return c.exec(uid, gid, setuid, setgid, false)
}

// ExecAtStart is [SharedCreds.Exec] for the first program of a simulation, whose capability sets are what the flags made them: a program that the set-ID bits of its file change the identity of has the sets that an exec makes of that, and any other is the start of the process, which is not an exec of one that had them before.
func (c *SharedCreds) ExecAtStart(uid, gid uint32, setuid, setgid bool) (changed bool) {
	return c.exec(uid, gid, setuid, setgid, true)
}

func (c *SharedCreds) exec(uid, gid uint32, setuid, setgid, atStart bool) (changed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.VirtualNoNewPrivs { // a program that may not be given more than it has takes nothing from the bits of the file
		setuid, setgid = false, false
	}
	if setuid {
		changed = c.VirtualEUID != uid
		c.VirtualEUID = uid
	}
	if setgid {
		changed = changed || c.VirtualEGID != gid
		c.VirtualEGID = gid
	}
	c.VirtualSUID, c.VirtualFsUID = c.VirtualEUID, c.VirtualEUID
	c.VirtualSGID, c.VirtualFsGID = c.VirtualEGID, c.VirtualEGID
	if !atStart || changed {
		c.afterExec()
	}
	return changed
}
