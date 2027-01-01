//go:build linux

// The files of /proc whose contents the supervisor writes: a task's `status` and `stat`, which the host's kernel writes with the supervisor's numbers and the host's capabilities and identity, and which the guest is to read with its own.  The host's file is read, and the lines that differ are put right ([proc.Status], [proc.Stat]); the result is a file of memory that the guest is given a descriptor of, as it is of a file of an in-memory tree (memopen_linux.go), since the kernel has nothing of it to open.

package ptrace

import (
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/proc"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// openProcFile answers the guest's open of the file r of a task's /proc directory, which the supervisor writes, and deals with the syscall: a read-only open is given a descriptor of the file as the guest is to see it (every one of them is readable by all, as the kernel's is), and any other is refused, as it is of a file that only the kernel writes.
func (s *supervisor) openProcFile(ctx *simulation.SyscallCtx, regs *ptraceRegs, r *vfs.Resolved, flags int32, creds *vfs.Creds) {
	fail := func(errno syscall.Errno) {
		s.intercept(ctx.Thread, regs, negErrno(errno))
	}
	switch {
	case flags&(unix.O_CREAT|unix.O_EXCL) == unix.O_CREAT|unix.O_EXCL:
		fail(syscall.EEXIST)
		return
	case flags&unix.O_ACCMODE != unix.O_RDONLY || flags&unix.O_TRUNC != 0:
		if r.ProcFile.System && strings.HasPrefix(r.ProcFile.Name, "sys/") && r.HasAccessPerm(creds, 0o222) {
			fail(syscall.EROFS) // /proc/sys is a read-only mount, as it is in a container: what a guest sets is the guest's, and this is not the place of it
		} else {
			fail(syscall.EACCES)
		}
		return
	}
	data, errno := s.procFileData(ctx, r.ProcFile)
	if errno != 0 { // coverage exception: the task was found by the resolution a moment ago, and one that ends in between is the window of a race that no test can arrange
		fail(errno)
		return
	}
	s.handOverBytes(ctx, regs, r.VPath, flags, data)
}

// procFileData is what the file f of a task says to the guest that asks: the host's file of the task, with what the guest has a different value of put in.
func (s *supervisor) procFileData(ctx *simulation.SyscallCtx, f *vfs.ProcFile) ([]byte, syscall.Errno) {
	if f.System {
		if generate, ok := systemFiles[f.Name]; ok {
			return generate(ctx.Process), 0
		}
		return nil, syscall.ENOENT // coverage exception: the files that the VFS says are the supervisor's are those of the table, which a test checks
	}
	ns := ctx.Process.PIDNamespace()
	target, ok := ns.Lookup(simulation.VirtualPID(f.Task.ID))
	if !ok || target.Ended() { // gone since it was found
		return nil, syscall.ENOENT
	}
	task := target.ProcTask()
	task.Running = target == ctx.Process // the reader is running, whatever the host says of a task that the supervisor has stopped to answer
	switch f.Name {                      // the mounts are the simulation's, and nothing of the host's
	case "cgroup":
		return proc.Cgroup(), 0
	case "mounts":
		return proc.Mounts(s.mountTable(ctx.Sim, target)), 0
	case "mountinfo":
		return proc.MountInfo(s.mountTable(ctx.Sim, target)), 0
	}
	// ISOLATION: read of the host's /proc for one supervised task.
	// Checked against: the supervisor file access rule -- the path is the host's name for a task of the guest's own PID namespace, which the VFS made from the number that the guest named, and not from guest input.
	// Safe because: nothing is modified, and what is read is rewritten to the guest's own values before the guest has any of it.
	host, err := os.ReadFile(f.Path)
	if err != nil {
		return nil, vfs.ErrnoOf(err)
	}
	if f.Name == "maps" || f.Name == "smaps" {
		return proc.Maps(host, s.mapPath(target)), 0
	}
	pgid, _ := syscall.Getpgid(target.HostPID())
	sid, _ := unix.Getsid(target.HostPID())
	task.PGID, task.SID = virtualGroup(ns, pgid), virtualGroup(ns, sid)
	if f.Name == "stat" {
		task.Terminal = s.guestTerminal(ns, host)
		return proc.Stat(host, task), 0
	}
	return proc.Status(host, task), 0
}

// systemFiles make the files of the system, by the path below /proc that the VFS names them by, for the task that reads them.
var systemFiles = map[string]func(reader *simulation.Process) []byte{
	"cmdline":               func(*simulation.Process) []byte { return proc.Cmdline() },
	"filesystems":           func(*simulation.Process) []byte { return proc.Filesystems() },
	"sys/kernel/hostname":   func(reader *simulation.Process) []byte { return proc.Name(reader.UTS().Hostname()) },
	"sys/kernel/domainname": func(reader *simulation.Process) []byte { return proc.Name(reader.UTS().Domainname()) },
}

// mapPath is the name that the guest has for a file of the host's that the task has mapped: the path that the guest sees it by, where a layer of the simulation holds it; the program it runs, where the supervisor gave it the program in a file of memory; and what is no file of the guest's, a file of memory that the supervisor made or something of the host's that no layer has, as it is.
func (s *supervisor) mapPath(task *simulation.Process) func(string) string {
	return func(host string) string {
		if strings.HasPrefix(host, "/memfd:simulacra-program") { // a file of memory that is not deleted, as far as the guest knows: it is the program's file
			if exe := task.Exe(); exe != "" {
				return exe
			}
			return host
		}
		if path, ok := s.sim.VFS.VirtualPathOfHost(host); ok {
			return path
		}
		return host
	}
}

// guestTerminal is the terminal that the host's `stat` of a task gives, if it is one that the guest has a device for: a slave of the host's devpts that /dev/pts lists (see ptySlaves), which a guest that holds it can open by the number that the stat gives; with the group in front of it as the guest numbers it, as the terminal's own calls say it.  The terminal of the supervisor that no guest holds, and any other kind, is none.
func (s *supervisor) guestTerminal(ns *simulation.PIDNamespace, host []byte) proc.Terminal {
	device, group, _ := proc.HostTerminal(host) // a file that says none, or cannot be read so, is the device 0, which is no slave
	n, pty := proc.PtyNumber(device)
	if !pty || !slices.ContainsFunc(s.ptySlaves(), func(p vfs.PtySlave) bool { return p.N == n }) {
		return proc.Terminal{}
	}
	return proc.Terminal{Device: device, Group: virtualGroup(ns, group)}
}

// virtualGroup is the guest's ID for a process group or session that the host has the ID host of.  One that no supervised task leads (the group of the supervisor itself) is the initial process's, as a container's init leads its own.
func virtualGroup(ns *simulation.PIDNamespace, host int) int {
	if host <= 0 {
		return 0
	}
	if id, ok := ns.VirtualID(host); ok {
		return int(id)
	}
	return int(simulation.InitVirtualPID)
}

// handOverBytes arranges for the guest to be given a file of memory holding data in answer to its open of vpath, with the flags that matter to the description of it: the open is not run, but answered with the number of the descriptor that the calls queued to run before it deliver.  The file is sealed, so that nothing the guest does to its descriptor changes what the next reader is given.
func (s *supervisor) handOverBytes(ctx *simulation.SyscallCtx, regs *ptraceRegs, vpath string, flags int32, data []byte) {
	file, err := sealedFile(data)
	if err != nil { // coverage exception: the kernel has files of memory, and room for them, or the supervisor would not have got this far
		s.intercept(ctx.Thread, regs, negErrno(syscall.ENOMEM))
		return
	}
	s.intercept(ctx.Thread, regs, 0) // the open is answered, not run; its result is the descriptor received, which the last of the calls puts there
	ctx.Thread.PendingOpenRecord = true
	ctx.Thread.PendingOpenVFSPath = vpath // the descriptor is the file of that name, whose size and mode are what /proc says of them
	tgid, l := ctx.Process.HostTGID(), msgLayoutOf(abi(ctx.Thread.ABI))
	s.queueInjection(ctx.HostPID, func(in *injection) []injectedCall {
		deliver := func(received uint32) { in.thread.PendingRax = uint64(received) }
		return s.handOverCalls(in, file.Fd(), flags, tgid, l, deliver, func() { file.Close() }) //nolint:errcheck // the description has been sent, or there is none to send
	})
}

// sealedFile is a file of memory that holds data and can be changed no more.  It is closed with the last reference to it if whoever has it never does.
func sealedFile(data []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate("simulacra-proc", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil { // coverage exception: the kernel has files of memory, and the supervisor a descriptor to spare, or it would not have got this far
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "simulacra-proc")
	if _, err := file.Write(data); err != nil { // coverage exception: a file of memory has room for a page or two, unless the host is out of memory
		file.Close() //nolint:errcheck // nothing was handed over
		return nil, err
	}
	if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE); err != nil { // coverage exception: a file that was made to be sealed can be
		file.Close() //nolint:errcheck // nothing was handed over
		return nil, err
	}
	return file, nil
}

// mountTable is the mounts that the task sees: those whose point is under the task's root, with their points as seen from it, each after the one that it is on.
func (s *supervisor) mountTable(sim *simulation.Simulation, task *simulation.Process) []proc.Mount {
	root := task.Root()
	all := sim.VFS.Mounts()
	sort.SliceStable(all, func(i, j int) bool { // a mount is made on one that is there already, and the kernel lists them in the order they were made: the table of the simulation is not in that order (/dev is put in last)
		if di, dj := strings.Count(all[i].Target, "/"), strings.Count(all[j].Target, "/"); di != dj {
			return di < dj
		}
		return all[i].ID < all[j].ID
	})
	var out []proc.Mount
	for _, m := range all {
		point := simulation.SeenFromRoot(root, m.Target)
		if strings.HasPrefix(point, "(unreachable)") {
			continue // the kernel does not list what is not under the root of the reader
		}
		fsType, source := mountNames(m)
		out = append(out, proc.Mount{
			ID: int(m.ID), Parent: int(parentMount(all, m)), Dev: mountDevice(sim.VFS, m), Root: "/", Point: point,
			ReadOnly: m.ReadOnly || len(m.Layers) > 0 && m.WritableIndex() < 0,
			NoSUID:   m.NoSUID, NoDev: m.NoDev, NoExec: m.NoExec,
			FSType: fsType, Source: source,
		})
	}
	return out
}

// parentMount is the number of the mount that m is on: the one whose point is the longest that is above its own, or at it and older (zero for the root's, whose parent is no mount of the table).
func parentMount(all []*vfs.Mount, m *vfs.Mount) uint64 {
	var parent *vfs.Mount
	for _, o := range all {
		if o == m || !vfs.PathIsUnder(o.Target, m.Target) || len(o.Target) == len(m.Target) && o.ID > m.ID {
			continue
		}
		if parent == nil || len(o.Target) > len(parent.Target) || len(o.Target) == len(parent.Target) && o.ID > parent.ID {
			parent = o
		}
	}
	if parent == nil {
		return 0
	}
	return parent.ID
}

// mountDevice is the "major:minor" that a mount says of its filesystem: the device that the files of it have, and for a filesystem with none (the synthetic ones) a number of its own out of the range that the kernel gives its anonymous devices, which starts at 0:40 here.
func mountDevice(v *vfs.VirtualFS, m *vfs.Mount) string {
	if r, err := v.Resolve(m.Target, vfs.ResolveOpts{Follow: true}); err == nil {
		if st, err := r.StatT(); err == nil && st.Dev != 0 {
			return fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev))
		}
	}
	return fmt.Sprintf("0:%d", 40+m.ID)
}

// mountNames are the type of the filesystem of a mount, and what it is said to be mounted from: a tree of layers is an overlay, and a directory of the host is the type that the host says it is, from nowhere in particular.
func mountNames(m *vfs.Mount) (fsType, source string) {
	switch {
	case m.FSType == vfs.FSTypeProc || m.FSType == vfs.FSTypeDevtmpfs || m.FSType == vfs.FSTypeTmpfs:
		return string(m.FSType), string(m.FSType)
	case len(m.Layers) != 1 || m.Layers[0].IsMem():
		return "overlay", "overlay"
	}
	var st unix.Statfs_t
	// ISOLATION: statfs of a directory that a mount of the simulation is made of.
	// Checked against: the supervisor file access rule -- the path is the directory of a layer that the user gave, or the host's own root.
	// Safe because: nothing is modified, and only the type of the filesystem is taken from it.
	if dir := m.Layers[0].Backend.Dir(); unix.Statfs(dir, &st) == nil {
		if name, ok := filesystemTypes[uint64(uint32(st.Type))]; ok {
			return name, "none"
		}
	}
	return "unknown", "none"
}

// filesystemTypes are the names of the filesystems that a host is commonly on, by the magic number that statfs gives them.
var filesystemTypes = map[uint64]string{
	0xEF53: "ext4", 0x58465342: "xfs", 0x9123683E: "btrfs", 0x01021994: "tmpfs", 0x794c7630: "overlay", 0x2fc12fc1: "zfs",
	0x65735546: "fuse", 0x6969: "nfs", 0x73717368: "squashfs", 0x858458f6: "ramfs", 0x4d44: "vfat", 0xF2F52010: "f2fs",
}
