package simulation

import (
	"fmt"
	"strconv"
	"strings"
	"syscall"

	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// What a guest's mount(2) of a tmpfs says, as the kernel reads it: the flags, and the data, a string of comma-separated options.  A mount a guest makes is one of the simulation's own, which is not the supervisor's (guest umount may remove it), and is made over a directory of the guest's view.

// tmpfsPage is the unit a tmpfs counts its size in: the page of the machines it is served on.
const tmpfsPage = 4096

// TmpfsMountFlags are the flags of mount(2) that a tmpfs takes, which a mount made with others (a bind, a move, a change of propagation, a remount) is not made of.
const TmpfsMountFlags = unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC | unix.MS_SYNCHRONOUS | unix.MS_MANDLOCK | unix.MS_DIRSYNC | unix.MS_NOSYMFOLLOW | unix.MS_NOATIME | unix.MS_NODIRATIME | unix.MS_SILENT | unix.MS_POSIXACL | unix.MS_RELATIME | unix.MS_I_VERSION | unix.MS_STRICTATIME | unix.MS_LAZYTIME | unix.MS_KERNMOUNT

// MountFlags strips the legacy magic from the flags of a mount(2), which the kernel ignores in the high half.
func MountFlags(flags uint64) uint64 {
	if flags&unix.MS_MGC_MSK == unix.MS_MGC_VAL {
		flags &^= unix.MS_MGC_MSK
	}
	return flags
}

// ApplyTmpfsFlags sets what the flags of a mount(2) of a tmpfs say in spec: read-only, and the flags of the mount that are enforced.  The access time options are taken as they are for any tmpfs mount, which is to say that nothing is enforced of them.
func ApplyTmpfsFlags(spec *MountSpec, flags uint64) {
	if flags&unix.MS_RDONLY != 0 {
		ro := true
		spec.ReadOnly = &ro
	}
	spec.NoSUID = spec.NoSUID || flags&unix.MS_NOSUID != 0
	spec.NoDev = spec.NoDev || flags&unix.MS_NODEV != 0
	spec.NoExec = spec.NoExec || flags&unix.MS_NOEXEC != 0
	spec.NoAtime = spec.NoAtime || flags&unix.MS_NOATIME != 0
	spec.NoDirAtime = spec.NoDirAtime || flags&unix.MS_NODIRATIME != 0
	spec.Relatime = spec.Relatime || flags&unix.MS_RELATIME != 0
}

// memparse reads the number of the kernel's size options: digits with an optional suffix of K, M, G, T, P or E (either case), each 1024 times the one before; rest is what follows.
func memparse(s string) (n uint64, rest string, err error) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, s, syscall.EINVAL
	}
	n, err = strconv.ParseUint(s[:i], 10, 64)
	if err != nil {
		return 0, s, syscall.EINVAL
	}
	rest = s[i:]
	if rest != "" {
		if shift := strings.IndexByte("KMGTPE", rest[0]&^0x20); shift >= 0 { // either case
			if n > (1<<63-1)>>(10*(shift+1)) {
				return 0, s, syscall.EINVAL
			}
			n <<= 10 * (shift + 1)
			rest = rest[1:]
		}
	}
	return n, rest, nil
}

// TmpfsSeen says which options a data string had, which a remount needs to know: one that is not there leaves what the tmpfs has as it is, and one that is there with 0 for its size takes the limit away.
type TmpfsSeen uint

// the options a data string can have that a remount can change
const (
	SeenSize TmpfsSeen = 1 << iota
	SeenInodes
	SeenReadOnly
)

// ApplyTmpfsData sets what the data string of a mount(2) of a tmpfs says in spec, as the kernel reads it: `size=` in bytes with the suffixes of the kernel's, or a percentage of ram, and a count of `nr_blocks=`, which are pages; `nr_inodes=`; `mode=` in octal; `uid=` and `gid=`; and the generic `ro` and `rw` (and the ones that mean nothing to a tmpfs here).  The size is a number of pages, as a tmpfs's is, so one that is not a multiple of a page is made one.  EINVAL for anything else, `mpol=` and `huge=` included, which need a real tmpfs.
func ApplyTmpfsData(spec *MountSpec, data string, ram uint64) (seen TmpfsSeen, err error) {
	if data == "" {
		return 0, nil
	}
	for opt := range strings.SplitSeq(data, ",") {
		if opt == "" {
			continue
		}
		key, val, hasVal := strings.Cut(opt, "=")
		switch key {
		case "ro", "rw":
			if hasVal {
				return 0, syscall.EINVAL
			}
			ro := key == "ro"
			spec.ReadOnly = &ro
			seen |= SeenReadOnly
		case "sync", "dirsync", "lazytime", "mand", "silent", "posixacl", "noswap":
			// accepted, and nothing of a tmpfs here
		case "size":
			n, rest, err := memparse(val)
			switch {
			case err != nil || !hasVal:
				return 0, syscall.EINVAL
			case rest == "%":
				if n > 100 {
					return 0, syscall.EINVAL
				}
				n = ram / 100 * n
			case rest != "":
				return 0, syscall.EINVAL
			}
			spec.Size = int64((n + tmpfsPage - 1) / tmpfsPage * tmpfsPage)
			seen |= SeenSize
		case "nr_blocks":
			n, rest, err := memparse(val)
			if err != nil || rest != "" || !hasVal || n > (1<<63-1)/tmpfsPage {
				return 0, syscall.EINVAL
			}
			spec.Size = int64(n * tmpfsPage)
			seen |= SeenSize
		case "nr_inodes":
			n, rest, err := memparse(val)
			if err != nil || rest != "" || !hasVal {
				return 0, syscall.EINVAL
			}
			spec.Inodes = int64(n)
			seen |= SeenInodes
		case "mode":
			m, err := strconv.ParseUint(val, 8, 32)
			if err != nil || !hasVal {
				return 0, syscall.EINVAL
			}
			mode := uint32(m & 0o7777)
			spec.Mode = &mode
		case "uid", "gid":
			id, err := strconv.ParseUint(val, 10, 32)
			if err != nil || !hasVal {
				return 0, syscall.EINVAL
			}
			if key == "uid" {
				u := uint32(id)
				spec.UID = &u
			} else {
				g := uint32(id)
				spec.GID = &g
			}
		default:
			return 0, syscall.EINVAL // including mpol= and huge=, which need a real tmpfs
		}
	}
	return seen, nil
}

// NewTmpfsMount makes the mount that a guest's mount(2) of a tmpfs at target makes, with the tree that is the tmpfs: the supervisor does not own it, so the guest may unmount it.  It is not added to the table.
func NewTmpfsMount(target string, spec MountSpec) (*vfs.Mount, error) {
	spec.Type, spec.Destination = "tmpfs", target
	if spec.Size < 0 || spec.Inodes < 0 {
		return nil, fmt.Errorf("a negative limit: %w", syscall.EINVAL)
	}
	layer, err := buildTmpfsLayer(&spec)
	if err != nil { // coverage exception: the limits were checked above
		return nil, err
	}
	return &vfs.Mount{
		FSType: vfs.FSTypeTmpfs, Target: target, Layers: []vfs.Layer{layer},
		NoSUID: spec.NoSUID, NoExec: spec.NoExec, NoDev: spec.NoDev,
	}, nil
}

// EachProcess calls f for each process of the simulation until it returns true, which it reports.
func (s *Simulation) EachProcess(f func(*Process) bool) bool {
	s.mu.Lock()
	procs := make([]*Process, 0, len(s.Processes))
	for _, p := range s.Processes {
		procs = append(procs, p)
	}
	s.mu.Unlock()
	for _, p := range procs {
		if f(p) {
			return true
		}
	}
	return false
}

// FDEntries is a copy of what the process's descriptors are known to be.
func (p *Process) FDEntries() []FDEntry {
	p.fds.mu.Lock()
	defer p.fds.mu.Unlock()
	out := make([]FDEntry, 0, len(p.fds.entries))
	for _, e := range p.fds.entries {
		out = append(out, e)
	}
	return out
}
