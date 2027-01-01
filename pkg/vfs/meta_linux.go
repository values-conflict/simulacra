//go:build linux

// Guest-visible metadata in the layouts of the Linux kernel ABI.

package vfs

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// StatT builds the guest-visible `struct stat` for a resolved path: real host stat for layer files (ino, dev, size, times, nlink) with Residual metadata overlaid (uid/gid/mode/device number); fully synthesized for devtmpfs entries.
func (r *Resolved) StatT() (*syscall.Stat_t, error) {
	if r.Synthetic {
		ino := r.Entry.Ino
		if ino == 0 {
			// stable synthetic ino is allocated on first stat and cached on the entry by the caller (DevFS.InoFor); zero is not a valid synthetic ino
			ino = 1
		}
		st := &syscall.Stat_t{
			Dev:     0,
			Ino:     ino,
			Mode:    r.Mode,
			Nlink:   1,
			Uid:     r.UID,
			Gid:     r.GID,
			Rdev:    unix.Mkdev(r.RdevMajor(), r.RdevMinor()),
			Size:    0,
			Blksize: 4096,
			Blocks:  0,
		}
		if r.Info != nil { // a terminal of the host's: its device, inode and times are those that a descriptor of it says
			if host, ok := r.Info.Sys().(*syscall.Stat_t); ok {
				st.Dev, st.Ino, st.Atim, st.Mtim, st.Ctim, st.Blksize = host.Dev, host.Ino, host.Atim, host.Mtim, host.Ctim, host.Blksize
			}
		}
		return st, nil
	}
	st, ok := r.Info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, syscall.EIO
	}
	out := *st
	if r.NSIno != 0 { // a namespace file: the number of the namespace that the guest has for it
		out.Ino = r.NSIno
	}
	out.Mode = r.Mode
	out.Uid = r.UID
	out.Gid = r.GID
	out.Rdev = unix.Mkdev(r.RdevMajor(), r.RdevMinor())
	if rec := r.Record; rec != nil { // the times of a file that is not the supervisor's user's to set
		if rec.Atime != nil {
			out.Atim = syscall.NsecToTimespec(rec.Atime.UnixNano())
		}
		if rec.Mtime != nil {
			out.Mtim = syscall.NsecToTimespec(rec.Mtime.UnixNano())
		}
	}
	return &out, nil
}

// Statx builds the guest-visible struct statx for a resolved path (same Residual overlay as StatT).  The mask claims only STATX_BASIC_STATS: btime is never claimed (most filesystems lack birth time) and Attributes is zero.
func (r *Resolved) Statx() (*unix.Statx_t, error) {
	st, err := r.StatT()
	if err != nil {
		return nil, err
	}
	ts := func(t syscall.Timespec) unix.StatxTimestamp {
		return unix.StatxTimestamp{Sec: int64(t.Sec), Nsec: uint32(t.Nsec)}
	}
	return &unix.Statx_t{
		Mask:       unix.STATX_BASIC_STATS,
		Blksize:    uint32(st.Blksize),
		Nlink:      uint32(st.Nlink),
		Uid:        st.Uid,
		Gid:        st.Gid,
		Mode:       uint16(st.Mode),
		Ino:        st.Ino,
		Size:       uint64(st.Size),
		Blocks:     uint64(st.Blocks),
		Atime:      ts(st.Atim),
		Ctime:      ts(st.Ctim),
		Mtime:      ts(st.Mtim),
		Rdev_major: unix.Major(st.Rdev),
		Rdev_minor: unix.Minor(st.Rdev),
		Dev_major:  unix.Major(st.Dev),
		Dev_minor:  unix.Minor(st.Dev),
	}, nil
}
