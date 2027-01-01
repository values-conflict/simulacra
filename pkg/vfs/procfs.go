package vfs

import (
	"math"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// ProcTask is one task of the reader's PID namespace, as the reader's /proc has it: the names of its directories are virtual IDs, and the kernel has it by its own.
type ProcTask struct {
	// ID is the virtual ID of the task (a thread ID, and for the leader of a thread group the group's ID as well).
	ID int
	// Group is the virtual ID of the thread group the task is in.
	Group int
	// Host is the kernel's ID for the task, which names its directory in the host's /proc.
	Host int
	// UID and GID own what /proc has of the task: the kernel's are those of the task's effective identity, which for a guest is the virtual one.
	UID, GID uint32
	// Zombie is whether the task has ended and its parent has not reaped it: the kernel has its directory until it does, and the supervisor's own record of it may outlast that, where the parent ignored the end of its child.
	Zombie bool
}

// ProcView is the reader's view of the tasks its /proc has: those of the PID namespace it is in.  A reader that has none (nil) is shown the host's directories as they are.
type ProcView interface {
	// Task is the task that a virtual ID names in the reader's namespace.
	Task(id int) (ProcTask, bool)
	// Groups lists the virtual IDs of the thread groups, in order.
	Groups() []int
	// Threads lists the virtual IDs of the threads of the thread group, in order.
	Threads(group int) []int
	// Link is where the link of the task that is named "exe", "cwd" or "root" leads in the guest's view, or "" where the host's is right.
	Link(id int, name string) string
	// NS is the number that the namespace of the task named by a link of ns/ has, or zero if it is the host's.
	NS(id int, name string) uint64
	// FD is the path that the task's descriptor was opened by, or "" if the supervisor has none for it (a pipe, a socket, a descriptor that it did not see opened), which the host's link says what it is.
	FD(id, fd int) string
}

// ProcFile is a file of /proc that the supervisor writes the contents of, from what the host has and what the guest sees instead: a task's `status` and `stat`, and the files of the system that say what the guest is (the names of its UTS namespace, the command line of its kernel).
type ProcFile struct {
	// Name is the file's name: "status", "stat", "mountinfo", "mounts", "maps", "smaps" or "cgroup" of a task, and the path below /proc of a file of the system ("cmdline", "sys/kernel/hostname").
	Name string
	// Path is the path of the host's file.
	Path string
	// Task is the task the file is of, if it is of one.  Its Host is the one to read the host's file of.
	Task ProcTask
	// System says that the file is of the system and no task's.
	System bool
}

// procGenerated are the files of a task's /proc directory whose contents say what the host knows, where the guest's view differs.
var procGenerated = map[string]bool{"status": true, "stat": true, "mountinfo": true, "mounts": true, "maps": true, "smaps": true, "cgroup": true}

// procSystem are the files of /proc, by their path below it, whose contents are the guest's and not the host's.
var procSystem = map[string]bool{"cmdline": true, "filesystems": true, "sys/kernel/hostname": true, "sys/kernel/domainname": true}

// procNumber is the task ID that a name of /proc spells, as the kernel reads one: decimal digits, with no sign, no leading zero and no spaces.
func procNumber(name string) (int, bool) {
	n, err := strconv.Atoi(name)
	if err != nil || n <= 0 || n > math.MaxInt32 || strconv.Itoa(n) != name { // the kernel's IDs are 32 bits at most, and must not wrap into one that is a task's
		return 0, false
	}
	return n, true
}

// procWalk says what the names below /proc (parts, the path of the mount) lead to in the host's /proc, for a reader whose tasks are those of view: a number is a virtual ID, which the host's directories have as the kernel's ID for the task.  task is the task whose directory the names are in (nil for /proc itself, and for a name that is not a number), which is the thread that a name below a "task" directory gives, where there is one.  A number that names no task, or a thread that is not of the group it is named under, is ENOENT.
func procWalk(parts []string, view ProcView) (host []string, task *ProcTask, err error) {
	host = append([]string(nil), parts...)
	if len(parts) == 0 {
		return host, nil, nil
	}
	id, ok := procNumber(parts[0])
	if !ok {
		return host, nil, nil // self, thread-self, and what is not a task's
	}
	t, ok := view.Task(id)
	if !ok {
		return nil, nil, syscall.ENOENT
	}
	host[0] = strconv.Itoa(t.Host)
	task = &t
	if len(parts) >= 3 && parts[1] == "task" {
		tid, ok := procNumber(parts[2])
		if !ok {
			return nil, nil, syscall.ENOENT
		}
		thread, ok := view.Task(tid)
		if !ok || thread.Group != t.Group {
			return nil, nil, syscall.ENOENT
		}
		host[2] = strconv.Itoa(thread.Host)
		task = &thread
	}
	return host, task, nil
}

// ProcSystemFiles lists the files of the system that the supervisor writes the contents of, by their path below /proc.
func ProcSystemFiles() []string {
	names := make([]string, 0, len(procSystem))
	for name := range procSystem {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// procTail is what follows the directory of a task, or of one of its threads, in the names of the host's /proc that lead to something of it: nil for a name that is not below one.
func procTail(names []string) []string {
	switch {
	case len(names) >= 2 && names[1] != "task":
		return names[1:]
	case len(names) >= 4 && names[1] == "task":
		return names[3:]
	}
	return nil
}

// procLink is where the link that the names lead to ("exe", "cwd", "root" of the task) leads, in the guest's view, or "" for a name that is another, or where the host's link is right.
func procLink(view ProcView, names []string, task *ProcTask) string {
	tail := procTail(names)
	if len(tail) != 1 {
		return ""
	}
	switch tail[0] {
	case "exe", "cwd", "root":
		return view.Link(task.ID, tail[0])
	}
	return ""
}

// procNSLink is the kind and number of the namespace that the names lead to as a link of ns/ of the task, and zero for a link that is not one, or of a namespace that is the host's.
func procNSLink(view ProcView, names []string, task *ProcTask) (kind string, ino uint64) {
	tail := procTail(names)
	if len(tail) != 2 || tail[0] != "ns" {
		return "", 0
	}
	ino = view.NS(task.ID, tail[1])
	return strings.TrimSuffix(tail[1], "_for_children"), ino
}

// procFDLink is the name that the task opened the descriptor by, for the names that lead to one of its links in fd/, or "" for any other.
func procFDLink(view ProcView, names []string, task *ProcTask) string {
	tail := procTail(names)
	if len(tail) != 2 || tail[0] != "fd" {
		return ""
	}
	fd, err := strconv.Atoi(tail[1])
	if err != nil || fd < 0 || strconv.Itoa(fd) != tail[1] {
		return ""
	}
	return view.FD(task.ID, fd)
}

// procFileOf is the generated file that the names (of the host's /proc, as procWalk gives them) lead to, if they lead to one: a task's own, or a thread's below its "task" directory, or one of the system's.
func procFileOf(names []string, task *ProcTask) *ProcFile {
	if task == nil {
		if name := strings.Join(names, "/"); procSystem[name] {
			return &ProcFile{Name: name, Path: "/proc/" + name, System: true}
		}
		return nil
	}
	switch {
	case len(names) == 2 && procGenerated[names[1]]:
		return &ProcFile{Name: names[1], Path: "/proc/" + strings.Join(names, "/"), Task: *task}
	case len(names) == 4 && names[1] == "task" && procGenerated[names[3]]:
		return &ProcFile{Name: names[3], Path: "/proc/" + strings.Join(names, "/"), Task: *task}
	}
	return nil
}

// procMasked are the names in /proc that a guest does not find: what a container's runtime covers with a file of nothing or a directory with none (the kernel's own memory, the keys of the host, the debugging files of its scheduler, its devices' directories, and the file that reboots the host), which a kernel that did not have them would answer ENOENT for.
var procMasked = map[string]bool{
	"acpi": true, "asound": true, "kcore": true, "keys": true, "latency_stats": true, "scsi": true,
	"sched_debug": true, "sysrq-trigger": true, "timer_list": true, "timer_stats": true,
}

// ProcReadOnly are the directories of /proc that are read-only mounts of their own in a container, and are so here: a guest does not set what the host's kernel is (its parameters, its interrupts, its buses and its file systems), whatever the host lets the supervisor do.
var ProcReadOnly = []string{"bus", "fs", "irq", "sys"}

// procListing is the directory listing of the host's /proc, or of a task's "task" directory, for the reader: what is masked is left out, and where the reader has a PID namespace its tasks are in place of the host's (the numbers of the host's are dropped, and the virtual IDs put in, as entries of directories the reader's tasks own).
func (v *VirtualFS) procListing(r *Resolved, entries []DirEntry, view ProcView) []DirEntry {
	var ids []int
	if view != nil && r.Rel == "/" {
		ids = view.Groups()
	} else if view != nil && r.Proc != nil {
		ids = view.Threads(r.Proc.Group)
	}
	out := make([]DirEntry, 0, len(entries)+len(ids))
	for _, e := range entries {
		if _, isTask := procNumber(e.Name); (!isTask || view == nil) && !(r.Rel == "/" && procMasked[e.Name]) {
			out = append(out, e)
		}
	}
	for _, id := range ids {
		t, ok := view.Task(id)
		if !ok { // gone since the listing was made
			continue
		}
		if t.Zombie { // the supervisor's record of one may outlast the kernel's, where the parent did not wait for it to be reaped
			if _, err := v.lookupComponent(r.Mount, "/"+strconv.Itoa(t.Host)); err != nil {
				continue
			}
		}
		out = append(out, DirEntry{
			Name: strconv.Itoa(id),
			Ino:  v.stableSyntheticIno(r.Mount.ID, r.Rel+"/"+strconv.Itoa(id), 0),
			Mode: syscall.S_IFDIR | 0o555,
			UID:  t.UID, GID: t.GID,
		})
	}
	sortDirEntries(out)
	return out
}
