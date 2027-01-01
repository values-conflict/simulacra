// Package proc writes the contents of the files of /proc that say something of a task that the host's own would say otherwise: `status` and `stat` of a task, as the reader's PID namespace and the guest's credentials have it.  Each takes what the host's file says, which has what only the kernel knows (memory, signals, context switches), and puts the guest's values where the file has the supervisor's or the host's.
package proc

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Caps are the five capability sets of a task, as the kernel writes them (bit n for capability n).
type Caps struct {
	Inheritable, Permitted, Effective, Bounding, Ambient uint64
}

// Terminal is the controlling terminal of a task, as its `stat` says it: the device (the kernel's encoding of the major and minor numbers) and the process group that is in front of it, in the guest's numbers.  The zero value is no terminal.
type Terminal struct {
	Device, Group int
}

// ptyMajor is the major number of the slaves of a devpts.
const ptyMajor = 136

// HostTerminal is the controlling terminal that the host's `stat` of a task says: the device and the group in front of it, and whether the file is one that can be read so.  A device of zero is no terminal.
func HostTerminal(host []byte) (device, group int, ok bool) {
	s := string(host)
	end := strings.LastIndexByte(s, ')')
	if end < 0 {
		return 0, 0, false
	}
	fields := strings.SplitN(strings.TrimPrefix(s[end+1:], " "), " ", 7) // the state, the parent, the group, the session, the terminal, the terminal's group, and the rest
	if len(fields) < 7 {
		return 0, 0, false
	}
	device, err := strconv.Atoi(fields[4])
	if err != nil {
		return 0, 0, false
	}
	group, err = strconv.Atoi(fields[5])
	if err != nil {
		return 0, 0, false
	}
	return device, group, true
}

// PtyNumber is the number of the slave of a devpts that a device of a `stat` is, if it is one.
func PtyNumber(device int) (int, bool) {
	if major := device >> 8 & 0xfff; major != ptyMajor {
		return 0, false
	}
	return device&0xff | device>>12&0xfff00, true // the kernel's encoding of a device number, of which the minor is split around the major
}

// Task is what the guest sees of a task: the IDs of its PID namespace, and the identity it has in the guest's view.
type Task struct {
	// ID is the task's own ID (the Pid of its status), and Group the ID of its thread group (its Tgid).
	ID, Group int
	// Parent is the ID of the parent of the task's process, zero if it has none in the namespace.
	Parent int
	// PGID and SID are the IDs of its process group and session.
	PGID, SID int
	// Terminal is the terminal that the task has as its own, which is none unless the guest can know it (see [Stat]).
	Terminal Terminal
	// Running is whether the task is the one reading the file, which is running as it does; any other is taken to be asleep.
	Running bool
	// UID and GID are the real, effective, saved and file system IDs.
	UID, GID [4]uint32
	// Groups are the supplementary groups.
	Groups []uint32
	// Caps are the capability sets.
	Caps Caps
	// NoNewPrivs is whether the task can no longer gain privileges by an exec.
	NoNewPrivs bool
}

// state is what the guest is told of a task that the host reports as stopped for tracing, which every supervised task is while its syscall is being dealt with: it was running if it is the reader, and asleep otherwise.
func (t Task) state(host byte) byte {
	switch {
	case host != 't':
		return host
	case t.Running:
		return 'R'
	}
	return 'S'
}

// Status is the file `status` of a task: the host's, with the lines that name IDs, the identity and the capabilities rewritten.  A line that the host's file does not have is not added, and one that this does not know is kept.
func Status(host []byte, t Task) []byte {
	out := make([]byte, 0, len(host)+64)
	for line := range bytes.Lines(host) {
		key, rest, found := strings.Cut(string(line), ":")
		if !found {
			out = append(out, line...)
			continue
		}
		var value string
		switch key {
		case "State":
			if v := strings.TrimLeft(rest, " \t"); len(v) == 0 || v[0] != 't' {
				out = append(out, line...)
				continue
			}
			state := t.state('t')
			value = fmt.Sprintf("\t%c (%s)\n", state, stateName(state))
		case "Tgid", "NStgid":
			value = number(t.Group)
		case "Pid", "NSpid":
			value = number(t.ID)
		case "PPid":
			value = number(t.Parent)
		case "TracerPid":
			value = number(0) // no guest traces another yet, and the host's number is the supervisor's
		case "NSpgid":
			value = number(t.PGID)
		case "NSsid":
			value = number(t.SID)
		case "Uid":
			value = ids(t.UID)
		case "Gid":
			value = ids(t.GID)
		case "Groups":
			value = groups(t.Groups)
		case "CapInh":
			value = capSet(t.Caps.Inheritable)
		case "CapPrm":
			value = capSet(t.Caps.Permitted)
		case "CapEff":
			value = capSet(t.Caps.Effective)
		case "CapBnd":
			value = capSet(t.Caps.Bounding)
		case "CapAmb":
			value = capSet(t.Caps.Ambient)
		case "NoNewPrivs":
			if t.NoNewPrivs {
				value = number(1)
			} else {
				value = number(0)
			}
		default:
			out = append(out, line...)
			continue
		}
		out = append(out, key...)
		out = append(out, ':')
		out = append(out, value...)
	}
	return out
}

// stateName is the word that the kernel gives a state letter of a task.
func stateName(state byte) string {
	if state == 'R' {
		return "running"
	}
	return "sleeping"
}

func number(n int) string { return "\t" + strconv.Itoa(n) + "\n" }

func ids(v [4]uint32) string {
	return fmt.Sprintf("\t%d\t%d\t%d\t%d\n", v[0], v[1], v[2], v[3])
}

// groups is a supplementary group list as the kernel writes it: each followed by a space.
func groups(g []uint32) string {
	var b strings.Builder
	b.WriteByte('\t')
	for _, id := range g {
		b.WriteString(strconv.FormatUint(uint64(id), 10))
		b.WriteByte(' ')
	}
	b.WriteByte('\n')
	return b.String()
}

func capSet(v uint64) string { return fmt.Sprintf("\t%016x\n", v) }

// Stat is the file `stat` of a task: the host's, with the ID, the parent, the process group and the session as the guest numbers them.  The terminal is the task's [Terminal], which is none (0 and -1, as the kernel writes a task that has none) unless the guest has a device for it: the terminal of the supervisor is the host's.  The rest, which is the kernel's to know, is kept.  A file it cannot read is returned as it is.
func Stat(host []byte, t Task) []byte {
	s := string(host)
	open, end := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')') // the name is the kernel's, and may hold a parenthesis: the last one ends it
	if open < 0 || end < open {
		return host
	}
	fields := strings.SplitN(strings.TrimPrefix(s[end+1:], " "), " ", 7) // the state, the parent, the group, the session, the terminal, the terminal's group, and the rest
	if len(fields) < 7 || len(fields[0]) != 1 {
		return host
	}
	state := t.state(fields[0][0])
	tty, tpgid := 0, -1
	if t.Terminal.Device != 0 {
		tty, tpgid = t.Terminal.Device, t.Terminal.Group
	}
	return fmt.Appendf(nil, "%d %s %c %d %d %d %d %d %s", t.ID, s[open:end+1], state, t.Parent, t.PGID, t.SID, tty, tpgid, fields[6])
}

// Cmdline is the file `cmdline` of the system: what a kernel that booted the guest was given.  The host's is its own boot parameters (its root device, its options, what a program that reads them would act on), and the guest is given the least that a program that reads them can work with.
func Cmdline() []byte { return []byte("BOOT_IMAGE=/vmlinuz\n") }

// Filesystems is the file `filesystems` of the system: the types that a `mount` may name, as the guest has them (some are for devices that nothing here has, which a program that is told they are not there refuses to go on for).  Each line is the type, with `nodev` before it if no device is behind it.
func Filesystems() []byte {
	var b strings.Builder
	for _, t := range []struct {
		nodev bool
		name  string
	}{
		{true, "sysfs"}, {true, "tmpfs"}, {true, "proc"}, {true, "cgroup"}, {true, "cgroup2"}, {true, "devtmpfs"}, {true, "devpts"},
		{true, "mqueue"}, {true, "overlay"}, {false, "ext4"}, {false, "xfs"},
	} {
		if t.nodev {
			b.WriteString("nodev")
		}
		b.WriteString("\t" + t.name + "\n")
	}
	return []byte(b.String())
}

// Name is the file of a name of a UTS namespace (`hostname`, `domainname` of the kernel's sysctl): the name and a newline.
func Name(name string) []byte { return []byte(name + "\n") }

// Mount is one mount of a task's view of the filesystem, as its `mountinfo` and `mounts` tell it.
type Mount struct {
	// ID is the mount's number, and Parent the number of the mount that it is on (zero if that is not in the table: the root's is).
	ID, Parent int
	// Dev is the "major:minor" of the filesystem's device.
	Dev string
	// Root is the directory of the filesystem that the mount is the root of, and Point is where it is mounted, as the task sees it from its own root.
	Root, Point string
	// ReadOnly, NoSUID, NoDev, NoExec are the flags of the mount.
	ReadOnly, NoSUID, NoDev, NoExec bool
	// FSType is the type of the filesystem, and Source what it was mounted from.
	FSType, Source string
}

// options is the flags of the mount as the kernel writes them: the access, what is not allowed, and how the times are kept.
func (m Mount) options() string {
	opts := []string{"rw"}
	if m.ReadOnly {
		opts[0] = "ro"
	}
	for _, flag := range []struct {
		set  bool
		name string
	}{{m.NoSUID, "nosuid"}, {m.NoDev, "nodev"}, {m.NoExec, "noexec"}} {
		if flag.set {
			opts = append(opts, flag.name)
		}
	}
	return strings.Join(append(opts, "relatime"), ",")
}

// superOptions is the options of the filesystem itself: its access, which is the mount's unless another mount of it says otherwise.
func (m Mount) superOptions() string {
	if m.ReadOnly {
		return "ro"
	}
	return "rw"
}

// mangle writes a name as the kernel does in these files, with the characters that would split a line or a field (space, tab, newline, backslash) as the octal of their value.
func mangle(name string) string {
	return strings.NewReplacer(" ", `\040`, "\t", `\011`, "\n", `\012`, `\`, `\134`).Replace(name)
}

// MountInfo is the file `mountinfo`: a line for each mount, in the order given.  No optional field is written: the propagation of a mount is not kept.
func MountInfo(mounts []Mount) []byte {
	var b strings.Builder
	for _, m := range mounts {
		fmt.Fprintf(&b, "%d %d %s %s %s %s - %s %s %s\n", m.ID, m.Parent, m.Dev, mangle(m.Root), mangle(m.Point), m.options(), m.FSType, mangle(m.Source), m.superOptions())
	}
	return []byte(b.String())
}

// Mounts is the file `mounts`: the same mounts, as the lines of a table of filesystems (source, point, type, options, and the two numbers that nothing uses).
func Mounts(mounts []Mount) []byte {
	var b strings.Builder
	for _, m := range mounts {
		// the options of the mount are those of the filesystem as well, as the kernel writes them here
		fmt.Fprintf(&b, "%s %s %s %s 0 0\n", mangle(m.Source), mangle(m.Point), m.FSType, m.options())
	}
	return []byte(b.String())
}

// mapsLine is a line of `maps` (and the first of each area in `smaps`): the range, the permissions, the offset, the device, the inode, and then, after the white space that pads it, the name of what is mapped, if it has one.
var mapsLine = regexp.MustCompile(`^([0-9a-f]+-[0-9a-f]+ [-rwxps]{4} [0-9a-f]+ [0-9a-f]+:[0-9a-f]+ [0-9]+\s+)(/.*)$`)

// Maps is the file `maps` (or `smaps`) of a task: the host's, with the name of each file that is mapped made the name that the guest has for it, by translate, which is given the path as the host has it (with " (deleted)" after it where the file is gone) and says it as the guest has it.  What is mapped and has no name, or a name that is no path (`[stack]`, `[vdso]`), is as it was.
func Maps(host []byte, translate func(path string) string) []byte {
	out := make([]byte, 0, len(host))
	for line := range bytes.Lines(host) {
		text := strings.TrimSuffix(string(line), "\n")
		if m := mapsLine.FindStringSubmatch(text); m != nil {
			out = append(out, m[1]...)
			out = append(out, translate(m[2])...)
			out = append(out, '\n')
			continue
		}
		out = append(out, line...)
	}
	return out
}

// Cgroup is the file `cgroup` of a task: the one hierarchy of the unified kind, at its root.  The host's says where in the host's tree the supervisor runs, which is no tree of the guest's; the groups that a guest can make are another phase's.
func Cgroup() []byte { return []byte("0::/\n") }
