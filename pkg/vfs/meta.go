package vfs

import "golang.org/x/sys/unix"

// hasAccessPermFor is the one point where discretionary access is decided (DESIGN.md, "The permission decision point").  It applies the POSIX owner/group/other bit selection: owner bits when EUID == fileUID; group bits when EGID == fileGID or fileGID is in the supplementary groups; else other bits.  What the bits refuse is given by the capabilities as the kernel gives it: CAP_DAC_OVERRIDE for a directory, and for a file to read and write, and to execute where some execute bit is set; CAP_DAC_READ_SEARCH to search a directory, or to read and nothing more.  want is an OR of r/w/x bit masks (0o444/0o222/0o111).
func hasAccessPermFor(mode, fileUID, fileGID uint32, c *Creds, want uint32) bool {
	if hasModeBits(mode, fileUID, fileGID, c, want) {
		return true
	}
	if mode&unix.S_IFMT == unix.S_IFDIR {
		// a directory's bits are overridden for everything, and for searching and reading with the weaker capability
		return want&0o222 == 0 && c.Capable(unix.CAP_DAC_READ_SEARCH) || c.Capable(unix.CAP_DAC_OVERRIDE)
	}
	// reading and writing are always overridden, and executing where the file is executable by anyone at all
	if (want&0o111 == 0 || mode&0o111 != 0) && c.Capable(unix.CAP_DAC_OVERRIDE) {
		return true
	}
	return want&0o777 == want&0o444 && want != 0 && c.Capable(unix.CAP_DAC_READ_SEARCH) // a read and nothing else
}

// hasModeBits is the selection of the owner, group or other bits, and whether they grant all that is wanted.
func hasModeBits(mode, fileUID, fileGID uint32, c *Creds, want uint32) bool {
	// want is the wanted bit replicated across all three octal positions (R_OK -> 0o444, W_OK -> 0o222, X_OK -> 0o111, all -> 0o777); sel is the one triplet (owner/group/other) that applies, so sel&want picks the bit out of it.
	var sel uint32
	switch {
	case c.EUID == fileUID:
		sel = mode & 0o700
	case c.EGID == fileGID || groupMember(c.Groups, fileGID):
		sel = mode & 0o070
	default:
		sel = mode & 0o007
	}
	return sel&want != 0
}

// groupMember reports whether gid is in groups.
func groupMember(groups []uint32, gid uint32) bool {
	for _, g := range groups {
		if g == gid {
			return true
		}
	}
	return false
}

// HasAccessPerm applies the POSIX access check to the resolved entry's Residual-overlaid metadata: the owner, group or other bits, and what the credentials' capabilities override of them.  want is an OR of 0o444 (R), 0o222 (W), 0o111 (X).
func (r *Resolved) HasAccessPerm(c *Creds, want uint32) bool {
	return hasAccessPermFor(r.Mode, r.UID, r.GID, c, want)
}

// NobodyMayExecute reports whether the entry has no execute bit at all, which not even virtual root gets around: the kernel refuses execve and access(X_OK) for a file nobody may execute, however the caller is privileged.  A directory is searched, not executed, so it is never subject.  Beside [Resolved.HasAccessPerm] this is the other half of "may this caller execute it", and the only other place the rule is written.
func (r *Resolved) NobodyMayExecute() bool {
	return r.Mode&unix.S_IFMT != unix.S_IFDIR && r.Mode&0o111 == 0
}

// DirentType maps a mode to its linux_dirent d_type.
func DirentType(mode uint32) uint8 {
	switch mode & unix.S_IFMT {
	case unix.S_IFREG:
		return unix.DT_REG
	case unix.S_IFDIR:
		return unix.DT_DIR
	case unix.S_IFLNK:
		return unix.DT_LNK
	case unix.S_IFCHR:
		return unix.DT_CHR
	case unix.S_IFBLK:
		return unix.DT_BLK
	case unix.S_IFIFO:
		return unix.DT_FIFO
	case unix.S_IFSOCK:
		return unix.DT_SOCK
	default:
		return unix.DT_UNKNOWN
	}
}
