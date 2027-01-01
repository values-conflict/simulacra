//go:build linux

// What a read-only tree lets a guest change: only what is not a file of the tree.  The descriptor table cannot say which descriptors lead to such files, since they also arrive by ways the supervisor does not follow, reopening through /proc and SCM_RIGHTS among them.  So the kernel is asked what a descriptor or a /proc magic link leads to, through a descriptor of the supervisor's that pins the answer, and the guest's syscall is made to act on that very file, leaving nothing for another thread to swap underneath it.

package ptrace

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// fileID identifies a file of the host.
type fileID struct{ dev, ino uint64 }

// recordHandedFiles notes the files the initial process was started with open for writing: what the guest was given to write, it may go on writing and change.
func (s *supervisor) recordHandedFiles(hostPID int) {
	// ISOLATION: listing of the initial guest process's descriptors through the host's /proc.
	// Checked against: the supervisor file access rule -- the path is built from the PID of the process just started.
	// Safe because: only the descriptors' modes and metadata are read.
	dir := fmt.Sprintf("/proc/%d/fd", hostPID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return // nothing counts as handed over
	}
	for _, e := range entries {
		link, err := os.Lstat(dir + "/" + e.Name()) // the link's own mode shows how the descriptor was opened
		if err != nil || link.Mode()&0o200 == 0 {
			continue
		}
		var st unix.Stat_t
		if unix.Stat(dir+"/"+e.Name(), &st) == nil {
			s.handed.Store(fileID{uint64(st.Dev), st.Ino}, true)
		}
	}
}

// changeable reports whether the guest may change the file the pinned descriptor holds: a pipe, socket, device, or anonymous file; a memfd; or a file it was handed for writing.
func (s *supervisor) changeable(pinned int) bool {
	var st unix.Stat_t
	if unix.Fstat(pinned, &st) != nil {
		return false
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		if name, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", pinned)); err == nil {
			if st.Nlink == 0 && strings.HasPrefix(name, "/memfd:") {
				return true
			}
			if _, _, _, ok := s.sim.VFS.DirLayerOf(name); ok { // a file of a directory layer, which has lost its name or has another: the layer is the guest's to change
				return true
			}
		}
	case unix.S_IFDIR, unix.S_IFLNK:
	default:
		return true
	}
	_, handed := s.handed.Load(fileID{uint64(st.Dev), st.Ino})
	return handed
}

// pinChangeable pins the file the host path leads to, if it is one the guest may change (EROFS if not), and returns the path by which the syscall in flight is to reach that very file.  The pin lasts until the syscall's exit stop.
func (s *supervisor) pinChangeable(thread *simulation.TracedThread, host string) (string, syscall.Errno) {
	// ISOLATION: O_PATH open of what a guest descriptor or /proc magic link leads to.
	// Checked against: the supervisor file access rule -- host is what the VFS resolved, or names a descriptor of a supervised task.
	// Safe because: O_PATH gives no access to the file, which is only examined until it is known to be one the guest may change.
	fd, err := unix.Open(host, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", vfs.ErrnoOf(err)
	}
	if !s.changeable(fd) {
		unix.Close(fd) //nolint:errcheck // O_PATH
		return "", syscall.EROFS
	}
	keepScratch(thread, func() { unix.Close(fd) }) //nolint:errcheck // O_PATH
	return fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), fd), 0
}

// pinDescriptor is [supervisor.pinChangeable] for the task's descriptor fd.
func (s *supervisor) pinDescriptor(ctx *simulation.SyscallCtx, fd uintptr) (string, syscall.Errno) {
	path, errno := s.pinChangeable(ctx.Thread, fmt.Sprintf("/proc/%d/fd/%d", ctx.HostPID, int32(fd)))
	if errno == syscall.ENOENT {
		errno = syscall.EBADF
	}
	return path, errno
}

// writableOnReadOnly reports why r may not be opened for writing, if it may not: only pipes, devices, and the like leave the filesystem alone.  Where r was reached through a /proc magic link, host is the path to open in its place.
func (s *supervisor) writableOnReadOnly(thread *simulation.TracedThread, r *vfs.Resolved) (host string, errno syscall.Errno) {
	// a layer that guests change (an in-memory tree, or a directory of the host), or one of a directory below it, whose regular files are copied up before they are written (what is not one is not written to the filesystem at all)
	if !r.Magic && !r.Synthetic && r.Mount != nil {
		if w := r.Mount.WritableIndex(); w >= 0 && (r.Layer == w || r.Mem == nil) {
			return r.HostPath, 0
		}
	}
	if r.Magic {
		return s.pinChangeable(thread, r.HostPath)
	}
	switch r.Mode & unix.S_IFMT {
	case unix.S_IFCHR, unix.S_IFBLK, unix.S_IFIFO, unix.S_IFSOCK:
		// a Residual record can present a regular file as a device: writing would write the file
		if r.Synthetic || r.Info.Mode()&(fs.ModeDevice|fs.ModeNamedPipe|fs.ModeSocket) != 0 {
			return r.HostPath, 0
		}
	}
	return "", syscall.EROFS
}

// ---- changes made through a descriptor ----------------------------------------

// byPath gives, for each syscall that changes the file behind a descriptor and has a form by path with the same other arguments, that form.  The pinned path takes the descriptor's place, so every other argument stays where it is.  (fchmod and fchown are not here: the by-path forms they would map to are x86's alone, so they become the *at forms, which every architecture has, and which take the path second.)
var byPath = map[uintptr]uintptr{
	unix.SYS_FSETXATTR:    unix.SYS_SETXATTR,
	unix.SYS_FREMOVEXATTR: unix.SYS_REMOVEXATTR,
}

// changeDescriptor serves a syscall that would change the file open as fd: it fails EROFS on a file of the tree, and is otherwise made to act on the pinned file.
func (s *supervisor) changeDescriptor(ctx *simulation.SyscallCtx, regs *ptraceRegs, fd uintptr) {
	if e, ok := ctx.Process.GetFD(simulation.VirtualFD(int32(fd))); ok && e.PathOnly && ctx.Nr != unix.SYS_UTIMENSAT && ctx.Nr != unix.SYS_FCHOWNAT && ctx.Nr != sysFchmodat2 { // utimensat and the *at calls take a path, or an empty one for this descriptor
		s.intercept(ctx.Thread, regs, negErrno(syscall.EBADF))
		return
	}
	if s.mutateLayerByDescriptor(ctx, regs, fd) { // a file of an in-memory layer is changed in the tree, not in the descriptor the guest holds
		return
	}
	path, errno := s.pinDescriptor(ctx, fd)
	if errno != 0 {
		s.intercept(ctx.Thread, regs, negErrno(errno))
		return
	}
	switch ctx.Nr {
	case unix.SYS_FTRUNCATE:
		return // the kernel holds it to descriptors open for writing
	case unix.SYS_FSETXATTR, unix.SYS_FREMOVEXATTR:
		if s.redirectPath(ctx, regs, 0, path) {
			setNumber(ctx.Thread, regs, uint64(byPath[ctx.Nr]))
		}
	case unix.SYS_FCHMOD, unix.SYS_FCHOWN:
		// fchmod(fd, mode) is fchmodat(AT_FDCWD, path, mode), and fchown(fd, uid, gid) is fchownat(AT_FDCWD, path, uid, gid, 0): the arguments after the descriptor move up one place for the path, which is absolute, and its magic link is to be followed
		if !s.redirectPath(ctx, regs, 1, path) {
			return
		}
		setArg(ctx.Thread, regs, 0, uint64(atFDCWD))
		if ctx.Nr == unix.SYS_FCHMOD {
			setArg(ctx.Thread, regs, 2, uint64(ctx.Args[1]))
			setNumber(ctx.Thread, regs, unix.SYS_FCHMODAT)
		} else {
			setArg(ctx.Thread, regs, 2, uint64(ctx.Args[1]))
			setArg(ctx.Thread, regs, 3, uint64(ctx.Args[2]))
			setArg(ctx.Thread, regs, 4, 0)
			setNumber(ctx.Thread, regs, unix.SYS_FCHOWNAT)
		}
	case unix.SYS_UTIMENSAT, sysFutimesat, unix.SYS_FCHOWNAT, sysFchmodat2:
		// (dirfd, path, ...): the pinned path is absolute, and its magic link is to be followed
		if !s.redirectPath(ctx, regs, 1, path) {
			return
		}
		setArg(ctx.Thread, regs, 0, uint64(atFDCWD))
		if i, ok := emptyPathFlags[ctx.Nr]; ok {
			setArg(ctx.Thread, regs, i, uint64(ctx.Args[i]&^(unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)))
		}
	default:
		s.intercept(ctx.Thread, regs, negErrno(syscall.EROFS))
	}
}

// emptyPathFlags is the argument holding the AT_ flags of each changing syscall that takes AT_EMPTY_PATH to mean its descriptor.
var emptyPathFlags = map[uintptr]int{
	unix.SYS_FCHOWNAT:  4,
	unix.SYS_UTIMENSAT: 3,
	sysFchmodat2:       3,
}

// ---- ioctl ---------------------------------------------------------------------

// ioctls that only ask a filesystem about a file
var fileQueries = map[uint32]bool{
	0x00000001: true, // FIBMAP
	0x00000002: true, // FIGETBSZ
	0x80086601: true, // FS_IOC_GETFLAGS
	0x80046601: true, // FS_IOC32_GETFLAGS
	0x80087601: true, // FS_IOC_GETVERSION
	0x801c581f: true, // FS_IOC_FSGETXATTR
	0xc020660b: true, // FS_IOC_FIEMAP
	0x81009431: true, // FS_IOC_GETFSLABEL
	0xc0046686: true, // FS_IOC_MEASURE_VERITY
	0x400c6615: true, // FS_IOC_GET_ENCRYPTION_POLICY
	0x80111500: true, // FS_IOC_GETFSUUID
}

// the type bytes under which filesystems number the ioctls that change files and filesystems: generic and ext4 ('f'), version ('v'), XFS and the freeze and trim requests ('X'), btrfs and cloning (0x94), F2FS, FAT, NILFS, OCFS2, ReiserFS, Ceph, and CIFS
var filesystemIoctlTypes = []byte{'f', 'v', 'X', 0x94, 0xf5, 'r', 'n', 'o', 0xcd, 0x97, 0xcf}

// terminal and socket ioctls, by type byte: nothing a file of the tree answers
const (
	ttyIoctlType    = 'T'
	socketIoctlType = 0x89
)

// handleIoctl fails the ioctls that could change a file through a descriptor opened only for reading.  What a filesystem numbers its changes under is refused on any descriptor, from the command alone; any other command a file of the tree does not answer at all.
func (s *supervisor) handleIoctl(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	cmd := uint32(ctx.Args[1])
	kind := byte(cmd >> 8)
	switch {
	case cmd == unix.TIOCGPGRP || cmd == unix.TIOCGSID: // the terminal's foreground group and its session, which the kernel reports by the host's numbers
		ctx.Thread.PendingPID = &simulation.PendingPID{Addr: ctx.Args[2], Group: true}
		return
	case cmd == unix.TIOCSPGRP:
		s.substituteGroup(ctx, regs, ctx.Args[2], true)
		return
	case fileQueries[cmd] || kind == ttyIoctlType || kind == socketIoctlType:
		return
	case bytes.IndexByte(filesystemIoctlTypes, kind) >= 0:
		s.intercept(ctx.Thread, regs, negErrno(syscall.EROFS))
		return
	}
	// a device or the like answers its own; a command swapped onto a file after this check cannot be one that changes it
	switch _, errno := s.pinDescriptor(ctx, ctx.Args[0]); errno {
	case 0:
	case syscall.EROFS:
		s.intercept(ctx.Thread, regs, negErrno(syscall.ENOTTY))
	default:
		s.intercept(ctx.Thread, regs, negErrno(errno))
	}
}

// ---- syscalls the VFS does not serve --------------------------------------------

// syscalls newer than the constants available to this module
const (
	sysOpenTreeAttr = 467
	sysFileGetattr  = 468
	sysFileSetattr  = 469
)

// refused lists the syscalls that name files, or act on the host's filesystems, in ways the VFS does not serve: left to the kernel they would act on the host's.  Each fails as where the facility is missing or forbidden, so that programs fall back; the phase that serves one removes it.
var refused = map[uintptr]syscall.Errno{
	// the mount table and root directory (phase 9; mount and umount2 of a tmpfs are served: mount_linux.go)
	unix.SYS_PIVOT_ROOT:    syscall.EPERM,
	unix.SYS_OPEN_TREE:     syscall.ENOSYS,
	sysOpenTreeAttr:        syscall.ENOSYS,
	unix.SYS_MOVE_MOUNT:    syscall.ENOSYS,
	unix.SYS_FSOPEN:        syscall.ENOSYS,
	unix.SYS_FSCONFIG:      syscall.ENOSYS,
	unix.SYS_FSMOUNT:       syscall.ENOSYS,
	unix.SYS_FSPICK:        syscall.ENOSYS,
	unix.SYS_MOUNT_SETATTR: syscall.ENOSYS,
	unix.SYS_STATMOUNT:     syscall.ENOSYS,
	unix.SYS_LISTMOUNT:     syscall.ENOSYS,

	// file handles name files without a path
	unix.SYS_NAME_TO_HANDLE_AT: syscall.EOPNOTSUPP,
	unix.SYS_OPEN_BY_HANDLE_AT: syscall.EPERM,

	// watches on host paths and mounts
	unix.SYS_FANOTIFY_INIT: syscall.EPERM,
	unix.SYS_FANOTIFY_MARK: syscall.EPERM,

	// privileged operations naming a file
	unix.SYS_ACCT:        syscall.EPERM,
	unix.SYS_SWAPON:      syscall.EPERM,
	unix.SYS_SWAPOFF:     syscall.EPERM,
	unix.SYS_QUOTACTL:    syscall.EPERM,
	unix.SYS_QUOTACTL_FD: syscall.EPERM,
	unix.SYS_BPF:         syscall.EPERM, // pins objects to paths
	sysUselib:            syscall.ENOSYS,

	// what acts on the host as a whole, which a program that is not root is refused by the kernel and a guest that is virtual root is not to be given: the phases that serve them (Phase 6, with the module registry) take them off
	unix.SYS_REBOOT:        syscall.EPERM,
	unix.SYS_KEXEC_LOAD:    syscall.EPERM,
	unix.SYS_INIT_MODULE:   syscall.EPERM,
	unix.SYS_FINIT_MODULE:  syscall.EPERM,
	unix.SYS_DELETE_MODULE: syscall.EPERM,
	unix.SYS_VHANGUP:       syscall.EPERM,
	unix.SYS_SETTIMEOFDAY:  syscall.EPERM,
	unix.SYS_CLOCK_SETTIME: syscall.EPERM,
	unix.SYS_ADJTIMEX:      syscall.EPERM, // the form that only reads the clock too: the modes are in the guest's memory, which it could change after a look at them, and a program that reads the time asks clock_gettime
	unix.SYS_CLOCK_ADJTIME: syscall.EPERM,

	// inode attributes by path (kernels newer than this module's constants)
	sysFileGetattr: syscall.ENOSYS,
	sysFileSetattr: syscall.ENOSYS,
}
