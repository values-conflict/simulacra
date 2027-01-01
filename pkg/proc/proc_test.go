package proc

import (
	"strings"
	"testing"
)

// the `status` of a task that the supervisor is stopped at a syscall of, as a kernel writes it, with the host's numbers and identity
const hostStatus = "Name:\tcat\n" +
	"Umask:\t0022\n" +
	"State:\tt (tracing stop)\n" +
	"Tgid:\t48211\n" +
	"Ngid:\t0\n" +
	"Pid:\t48212\n" +
	"PPid:\t48210\n" +
	"TracerPid:\t48200\n" +
	"Uid:\t1000\t1000\t1000\t1000\n" +
	"Gid:\t1000\t1000\t1000\t1000\n" +
	"FDSize:\t64\n" +
	"Groups:\t4 24 27 \n" +
	"NStgid:\t48211\n" +
	"NSpid:\t48212\n" +
	"NSpgid:\t48211\n" +
	"NSsid:\t48100\n" +
	"VmRSS:\t    1024 kB\n" +
	"Threads:\t2\n" +
	"CapInh:\t0000000000000000\n" +
	"CapPrm:\t0000000000000000\n" +
	"CapEff:\t0000000000000000\n" +
	"CapBnd:\t000001ffffffffff\n" +
	"CapAmb:\t0000000000000000\n" +
	"NoNewPrivs:\t1\n" +
	"Seccomp:\t0\n"

func guestTask() Task {
	return Task{
		ID: 7, Group: 5, Parent: 1, PGID: 5, SID: 1,
		UID:    [4]uint32{0, 1, 2, 3},
		GID:    [4]uint32{10, 11, 12, 13},
		Groups: []uint32{20, 21},
		Caps: Caps{
			Inheritable: 0x10, Permitted: 0x1ffffffffff, Effective: 0x0000000000000400, Bounding: 0x1ffffffffff, Ambient: 1 << 13,
		},
	}
}

// Every line that names an ID, the identity or a capability set is the guest's, in the form the kernel writes it, and the rest is the host's as it was.
func TestStatusHasTheGuestsValues(t *testing.T) {
	got := string(Status([]byte(hostStatus), guestTask()))
	want := strings.NewReplacer(
		"State:\tt (tracing stop)", "State:\tS (sleeping)",
		"Tgid:\t48211", "Tgid:\t5",
		"Pid:\t48212", "Pid:\t7",
		"PPid:\t48210", "PPid:\t1",
		"TracerPid:\t48200", "TracerPid:\t0",
		"Uid:\t1000\t1000\t1000\t1000", "Uid:\t0\t1\t2\t3",
		"Gid:\t1000\t1000\t1000\t1000", "Gid:\t10\t11\t12\t13",
		"Groups:\t4 24 27 ", "Groups:\t20 21 ",
		"NStgid:\t48211", "NStgid:\t5",
		"NSpid:\t48212", "NSpid:\t7",
		"NSpgid:\t48211", "NSpgid:\t5",
		"NSsid:\t48100", "NSsid:\t1",
		"CapInh:\t0000000000000000", "CapInh:\t0000000000000010",
		"CapPrm:\t0000000000000000", "CapPrm:\t000001ffffffffff",
		"CapEff:\t0000000000000000", "CapEff:\t0000000000000400",
		"CapAmb:\t0000000000000000", "CapAmb:\t0000000000002000",
		"NoNewPrivs:\t1", "NoNewPrivs:\t0",
	).Replace(hostStatus)
	if got != want {
		t.Errorf("status:\n%s\nwant:\n%s", got, want)
	}
}

// A task that reads its own file is running; a supervised task that the host reports as stopped is otherwise asleep; a state that is not the stop of the supervisor is the host's own.
func TestStatusState(t *testing.T) {
	for _, tc := range []struct {
		host    string
		running bool
		want    string
	}{
		{"State:\tt (tracing stop)\n", true, "State:\tR (running)\n"},
		{"State:\tt (tracing stop)\n", false, "State:\tS (sleeping)\n"},
		{"State:\tZ (zombie)\n", true, "State:\tZ (zombie)\n"},
		{"State:\tT (stopped)\n", false, "State:\tT (stopped)\n"},
		{"State:\t\n", false, "State:\t\n"},
	} {
		task := guestTask()
		task.Running = tc.running
		if got := string(Status([]byte(tc.host), task)); got != tc.want {
			t.Errorf("host %q, running %v: %q, want %q", tc.host, tc.running, got, tc.want)
		}
	}
}

// A line without a colon, a key that nobody rewrites, and a task with no supplementary groups or privileges are written as the kernel writes them.
func TestStatusOddities(t *testing.T) {
	task := Task{ID: 1, Group: 1, NoNewPrivs: true}
	got := string(Status([]byte("no colon here\nCustom:\tvalue\nGroups:\t1 2 \nNoNewPrivs:\t0\nCapEff:\t0000000000000001\n"), task))
	want := "no colon here\nCustom:\tvalue\nGroups:\t\nNoNewPrivs:\t1\nCapEff:\t0000000000000000\n"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := Status(nil, task); len(got) != 0 {
		t.Errorf("status of an empty file = %q", got)
	}
}

// The ID, the parent, the group and the session of `stat` are the guest's, the terminal is none, and the rest is the host's.
func TestStat(t *testing.T) {
	host := "48212 (cat) t 48210 48211 48100 34817 48211 4194304 123 0 0 0 1 2 0 0 20 0 1 0 100 1000 2 18446744073709551615\n"
	got := string(Stat([]byte(host), guestTask()))
	want := "7 (cat) S 1 5 1 0 -1 4194304 123 0 0 0 1 2 0 0 20 0 1 0 100 1000 2 18446744073709551615\n"
	if got != want {
		t.Errorf("stat:\n%q\nwant:\n%q", got, want)
	}
	running := guestTask()
	running.Running = true
	if got := string(Stat([]byte(host), running)); !strings.HasPrefix(got, "7 (cat) R 1 5 1 0 -1 ") {
		t.Errorf("stat of the reader = %q", got)
	}
}

// A task that has a terminal that the guest has a device for says it, with the group in front of it as the guest numbers it; one that has none says so as the kernel does.
func TestStatTerminal(t *testing.T) {
	host := "48212 (cat) t 48210 48211 48100 34817 48211 4194304 123\n"
	task := guestTask()
	task.Terminal = Terminal{Device: 34817, Group: 5}
	if got, want := string(Stat([]byte(host), task)), "7 (cat) S 1 5 1 34817 5 4194304 123\n"; got != want {
		t.Errorf("stat = %q, want %q", got, want)
	}
	task.Terminal = Terminal{Device: 34817} // a terminal that nothing is in front of: the group is the kernel's zero
	if got, want := string(Stat([]byte(host), task)), "7 (cat) S 1 5 1 34817 0 4194304 123\n"; got != want {
		t.Errorf("stat with no group in front = %q, want %q", got, want)
	}
}

// The host's `stat` names its terminal by the device and the group in front of it, where a file that cannot be read so names none.
func TestHostTerminal(t *testing.T) {
	for _, tc := range []struct {
		host          string
		device, group int
		ok            bool
	}{
		{"48212 (cat) t 48210 48211 48100 34817 48211 4194304 123\n", 34817, 48211, true},
		{"1 (init) S 0 1 1 0 -1 4194560 1\n", 0, -1, true},
		{"9 (a) b (c)) Z 8 7 6 5 4 3 2 1\n", 5, 4, true},
		{"", 0, 0, false},
		{"1 (x) S 1 2 3\n", 0, 0, false},
		{"1 (x) S 1 2 3 x 5 6\n", 0, 0, false},
		{"1 (x) S 1 2 3 4 y 6\n", 0, 0, false},
	} {
		device, group, ok := HostTerminal([]byte(tc.host))
		if device != tc.device || group != tc.group || ok != tc.ok {
			t.Errorf("HostTerminal(%q) = %d, %d, %v, want %d, %d, %v", tc.host, device, group, ok, tc.device, tc.group, tc.ok)
		}
	}
}

// A slave of a devpts is told by its major number, and its number is the minor, which the kernel's encoding of a device splits around the major above 255.
func TestPtyNumber(t *testing.T) {
	for _, tc := range []struct {
		device int
		n      int
		ok     bool
	}{
		{136<<8 | 1, 1, true},
		{136<<8 | 255, 255, true},
		{136<<8 | 300&0xff | (300&^0xff)<<12, 300, true},
		{4<<8 | 1, 0, false}, // a virtual console
		{5<<8 | 2, 0, false}, // the terminal of the process
		{0, 0, false},
	} {
		if n, ok := PtyNumber(tc.device); n != tc.n || ok != tc.ok {
			t.Errorf("PtyNumber(%d) = %d, %v, want %d, %v", tc.device, n, ok, tc.n, tc.ok)
		}
	}
}

// A task name with parentheses in it, and spaces, is kept whole: the last one ends it.
func TestStatNameWithParentheses(t *testing.T) {
	host := "9 (a) b (c)) Z 8 7 6 5 4 3 2 1\n"
	if got, want := string(Stat([]byte(host), Task{ID: 2, Parent: 1, PGID: 1, SID: 1})), "2 (a) b (c)) Z 1 1 1 0 -1 3 2 1\n"; got != want {
		t.Errorf("stat = %q, want %q", got, want)
	}
}

// A file that is not a `stat` is returned as it is.
func TestStatMalformed(t *testing.T) {
	for _, host := range []string{"", "no parentheses 1 2 3\n", "1 (x) \n", "1 (x) Z 1 2\n", "1 (x) ZZ 1 2 3 4 5 6\n", ") (\n"} {
		if got := string(Stat([]byte(host), guestTask())); got != host {
			t.Errorf("stat of %q = %q, want it unchanged", host, got)
		}
	}
}

// The kernel's command line is the same everywhere, and ends its line.
func TestCmdline(t *testing.T) {
	got := string(Cmdline())
	if got != "BOOT_IMAGE=/vmlinuz\n" {
		t.Errorf("cmdline = %q", got)
	}
}

// Each line of the filesystems is a type, after `nodev` if no device is behind it, and a program that looks for one of the types that a container's runtime asks for finds it.
func TestFilesystems(t *testing.T) {
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(Filesystems()), "\n"), "\n") {
		nodev, name, ok := strings.Cut(line, "\t")
		if !ok || name == "" || nodev != "" && nodev != "nodev" {
			t.Errorf("line %q is not of the form the kernel writes", line)
		}
		seen[name] = true
	}
	for _, want := range []string{"proc", "tmpfs", "sysfs", "devtmpfs", "devpts", "mqueue", "cgroup", "cgroup2", "overlay", "ext4", "xfs"} {
		if !seen[want] {
			t.Errorf("filesystems lacks %s", want)
		}
	}
	if !strings.HasSuffix(string(Filesystems()), "\n") {
		t.Error("the last line is not ended")
	}
}

func TestName(t *testing.T) {
	if got := string(Name("spoon")); got != "spoon\n" {
		t.Errorf("name = %q", got)
	}
	if got := string(Name("")); got != "\n" {
		t.Errorf("empty name = %q", got)
	}
}

// A mount is a line of each file in the form that the kernel writes it: numbers, the filesystem's device, the root and the point, the flags, the separator and the filesystem's own type, source and options, with a name that has a space or a backslash in it written in octal.
func TestMountFiles(t *testing.T) {
	mounts := []Mount{
		{ID: 1, Dev: "0:41", Root: "/", Point: "/", FSType: "overlay", Source: "overlay"},
		{ID: 2, Parent: 1, Dev: "0:5", Root: "/", Point: "/dev", NoSUID: true, NoExec: true, FSType: "devtmpfs", Source: "devtmpfs"},
		{ID: 3, Parent: 1, Dev: "0:46", Root: "/", Point: "/proc/sys", ReadOnly: true, NoSUID: true, NoDev: true, NoExec: true, FSType: "proc", Source: "proc"},
		{ID: 4, Parent: 1, Dev: "8:1", Root: "/a b", Point: `/mnt/x y\z`, FSType: "ext4", Source: "none"},
	}
	wantInfo := "1 0 0:41 / / rw,relatime - overlay overlay rw\n" +
		"2 1 0:5 / /dev rw,nosuid,noexec,relatime - devtmpfs devtmpfs rw\n" +
		"3 1 0:46 / /proc/sys ro,nosuid,nodev,noexec,relatime - proc proc ro\n" +
		"4 1 8:1 /a\\040b /mnt/x\\040y\\134z rw,relatime - ext4 none rw\n"
	if got := string(MountInfo(mounts)); got != wantInfo {
		t.Errorf("mountinfo:\n%s\nwant:\n%s", got, wantInfo)
	}
	wantMounts := "overlay / overlay rw,relatime 0 0\n" +
		"devtmpfs /dev devtmpfs rw,nosuid,noexec,relatime 0 0\n" +
		"proc /proc/sys proc ro,nosuid,nodev,noexec,relatime 0 0\n" +
		"none /mnt/x\\040y\\134z ext4 rw,relatime 0 0\n"
	if got := string(Mounts(mounts)); got != wantMounts {
		t.Errorf("mounts:\n%s\nwant:\n%s", got, wantMounts)
	}
	if len(MountInfo(nil)) != 0 || len(Mounts(nil)) != 0 {
		t.Error("no mounts is an empty file")
	}
}

// Each line of maps that names a file has the name that the guest has for it, with the padding kept, and the lines that do not, and the lines of smaps that are not of an area, are as they were.
func TestMaps(t *testing.T) {
	host := "55d0c8c0d000-55d0c8c0e000 r--p 00000000 08:01 1234                      /tmp/root/bin/prog\n" +
		"55d0c8c0e000-55d0c8c0f000 r-xp 00001000 08:01 1234                      /tmp/root/bin/prog (deleted)\n" +
		"7f0000000000-7f0000021000 rw-p 00000000 00:00 0 \n" +
		"7f1000000000-7f1000001000 r--p 00000000 00:05 77                        /memfd:simulacra-program (deleted)\n" +
		"7ffc00000000-7ffc00021000 rw-p 00000000 00:00 0                          [stack]\n" +
		"7ffc00100000-7ffc00102000 r--p 00000000 00:00 0                          [vvar]\n" +
		"Size:                132 kB\n" +
		"Rss:                   4 kB\n"
	got := string(Maps([]byte(host), func(p string) string {
		if rest, ok := strings.CutPrefix(p, "/tmp/root"); ok {
			return rest
		}
		return strings.Replace(p, "/memfd:simulacra-program", "/bin/prog", 1)
	}))
	want := strings.NewReplacer("/tmp/root/bin/prog", "/bin/prog", "/memfd:simulacra-program", "/bin/prog").Replace(host)
	if got != want {
		t.Errorf("maps:\n%s\nwant:\n%s", got, want)
	}
	if string(Maps(nil, nil)) != "" {
		t.Error("an empty file is empty")
	}
}

func TestCgroup(t *testing.T) {
	if got := string(Cgroup()); got != "0::/\n" {
		t.Errorf("cgroup = %q", got)
	}
}
