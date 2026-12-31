//go:build linux

package vfs

// InitTmpfsRoot gives the root directory of layer w of the mount m, a directory of the host that a tmpfs is kept in (DESIGN.md, "the tmpfs backends"), the mode and owner that a tmpfs has: the options' (`mode=`, `uid=`, `gid=`), or 01777 and root's.  The directory is the host's own, made for the mount, so it is the supervisor's user's to change, and the owner that the guest is to see (which is not the host's) is the Residual's.
func (v *VirtualFS) InitTmpfsRoot(m *Mount, w int, mode, uid, gid uint32) error {
	s := v.storeOf(m, w)
	if err := s.Chmod("/", mode); err != nil { // coverage exception: the directory is new and its owner's, and keeps its owner's access whatever mode a guest gives it
		return err
	}
	return s.Chown("/", uid, gid)
}
