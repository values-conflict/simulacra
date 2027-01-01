// Package proc writes the contents of the files of /proc that say something of a task that the host's own would say otherwise: `status` and `stat` of a task, as the reader's PID namespace and the guest's credentials have it.  Each takes what the host's file says, which has what only the kernel knows (memory, signals, context switches), and puts the guest's values where the file has the supervisor's or the host's.
package proc

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

// Caps are the five capability sets of a task, as the kernel writes them (bit n for capability n).
type Caps struct {
	Inheritable, Permitted, Effective, Bounding, Ambient uint64
}

// Task is what the guest sees of a task: the IDs of its PID namespace, and the identity it has in the guest's view.
type Task struct {
	// ID is the task's own ID (the Pid of its status), and Group the ID of its thread group (its Tgid).
	ID, Group int
	// Parent is the ID of the parent of the task's process, zero if it has none in the namespace.
	Parent int
	// PGID and SID are the IDs of its process group and session.
	PGID, SID int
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

// Stat is the file `stat` of a task: the host's, with the ID, the parent, the process group and the session as the guest numbers them.  The terminal is none (the terminal of the supervisor is the host's, and the guest has no device of the host's to match it with).  The rest, which is the kernel's to know, is kept.  A file it cannot read is returned as it is.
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
	return fmt.Appendf(nil, "%d %s %c %d %d %d 0 -1 %s", t.ID, s[open:end+1], state, t.Parent, t.PGID, t.SID, fields[6])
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
