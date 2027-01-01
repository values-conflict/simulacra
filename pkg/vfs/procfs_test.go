package vfs

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/values-conflict/simulacra/pkg/vfs/upper"
)

// testView is a PID namespace of a few tasks, as the VFS asks of one: a group led by 5 with a thread 6 (which the host has as this process's own ID), and a group led by 9.
type testView struct{ tasks map[int]ProcTask }

func newTestView(host int) testView {
	return testView{map[int]ProcTask{
		5: {ID: 5, Group: 5, Host: host, UID: 1000, GID: 2000},
		6: {ID: 6, Group: 5, Host: host, UID: 1000, GID: 2000},
		9: {ID: 9, Group: 9, Host: host, UID: 0, GID: 0},
	}}
}

func (v testView) Task(id int) (ProcTask, bool) { t, ok := v.tasks[id]; return t, ok }

func (v testView) Groups() []int {
	var ids []int
	for id, t := range v.tasks {
		if id == t.Group {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

func (v testView) Link(id int, name string) string {
	switch {
	case id == 5 && name == "exe":
		return "/bin/prog"
	case id == 6 && name == "cwd":
		return "/work"
	case id == 9 && name == "root":
		return "/"
	}
	return ""
}

func (v testView) NS(id int, name string) uint64 {
	switch {
	case (id == 5 || id == 6) && name == "uts":
		return 4026532111
	case id == 5 && (name == "pid" || name == "pid_for_children"):
		return 4026531836
	}
	return 0
}

func (v testView) FD(id, fd int) string {
	if id == 5 && fd == 0 {
		return "/bin/prog"
	}
	return ""
}

func (v testView) Threads(group int) []int {
	var ids []int
	for id, t := range v.tasks {
		if t.Group == group {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// procVFS is a VFS with the host's /proc mounted as the synthetic one is, and a reader whose PID namespace is view.
func procVFS(t *testing.T) (*VirtualFS, ResolveOpts, int) {
	t.Helper()
	host := os.Getpid()
	dir := t.TempDir()
	if err := os.MkdirAll(dir+"/bin", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/bin/prog", []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	v := buildTestVFS(t, dir, "", nil, nil).V
	proc, err := upper.New("/proc")
	if err != nil {
		t.Fatal(err)
	}
	v.AddMount(&Mount{FSType: FSTypeProc, Target: "/proc", Layers: []Layer{{Backend: proc}}})
	t.Cleanup(func() { v.Close() }) //nolint:errcheck // test teardown
	return v, ResolveOpts{Follow: true, Self: &Self{TGID: host, TID: host, VTGID: 5, VTID: 6, Procs: newTestView(host)}}, host
}

// A number in /proc is a task of the reader's namespace, and is the kernel's for it in the host's /proc: the host's own number for the task is no task of the reader's, and neither is a number that the namespace does not have.
func TestProcNumbersAreTheReadersOwn(t *testing.T) {
	v, opts, host := procVFS(t)
	r, err := v.Resolve("/proc/5", opts)
	if err != nil {
		t.Fatal(err)
	}
	if r.VPath != "/proc/5" || r.Rel != fmt.Sprintf("/%d", host) || r.Proc == nil || r.Proc.ID != 5 {
		t.Errorf("/proc/5 = %q at %q for %+v", r.VPath, r.Rel, r.Proc)
	}
	if r.UID != 1000 || r.GID != 2000 {
		t.Errorf("/proc/5 is owned by %d:%d, want the task's 1000:2000", r.UID, r.GID)
	}
	for _, name := range []string{fmt.Sprintf("/proc/%d", host), "/proc/7", "/proc/5/task/9", "/proc/05", "/proc/+5", "/proc/5/task/x", "/proc/9999999999999999999", "/proc/5/task/7/status"} {
		if host == 5 || host == 9 {
			t.Skip("the host's number for this process is one of the test's")
		}
		if _, err := v.Resolve(name, opts); err != syscall.ENOENT {
			t.Errorf("%s: %v, want ENOENT", name, err)
		}
	}
	if r, err := v.Resolve("/proc/5/task/6", opts); err != nil || r.Proc == nil || r.Proc.ID != 6 {
		t.Errorf("/proc/5/task/6 = %+v, %v", r, err)
	}
}

// /proc/self and /proc/thread-self are the reader's numbers, and go through to its task.
func TestProcSelfIsTheReaders(t *testing.T) {
	v, opts, _ := procVFS(t)
	for name, want := range map[string]string{"/proc/self": "5", "/proc/thread-self": "5/task/6"} {
		noFollow := opts
		noFollow.Follow = false
		r, err := v.Resolve(name, noFollow)
		if err != nil || r.SymlinkTarget != want {
			t.Errorf("%s leads to %q, %v, want %q", name, r.SymlinkTarget, err, want)
		}
	}
	r, err := v.Resolve("/proc/self/status", opts)
	if err != nil || r.VPath != "/proc/5/status" || r.ProcFile == nil || r.ProcFile.Name != "status" || r.ProcFile.Task.ID != 5 {
		t.Errorf("/proc/self/status = %+v, %v", r, err)
	}
	if r, err = v.Resolve("/proc/thread-self/stat", opts); err != nil || r.ProcFile == nil || r.ProcFile.Name != "stat" || r.ProcFile.Task.ID != 6 {
		t.Errorf("/proc/thread-self/stat = %+v, %v", r, err)
	}
	// with no view of its own, the numbers are the host's, as they were
	plain := ResolveOpts{Follow: true, Self: &Self{TGID: 77, TID: 78}}
	if r, err = v.Resolve("/proc/thread-self", ResolveOpts{Self: plain.Self}); err != nil || r.SymlinkTarget != "77/task/78" {
		t.Errorf("/proc/thread-self of a reader with no view = %q, %v", r.SymlinkTarget, err)
	}
}

// The files that the supervisor writes are a task's `status` and `stat`, and those of a thread below its "task" directory; nothing else is one.
func TestProcFiles(t *testing.T) {
	v, opts, host := procVFS(t)
	for name, want := range map[string]string{
		"/proc/5/status":        fmt.Sprintf("/proc/%d/status", host),
		"/proc/5/stat":          fmt.Sprintf("/proc/%d/stat", host),
		"/proc/5/task/6/status": fmt.Sprintf("/proc/%d/task/%d/status", host, host),
		"/proc/5/task/6/stat":   fmt.Sprintf("/proc/%d/task/%d/stat", host, host),
	} {
		r, err := v.Resolve(name, opts)
		if err != nil || r.ProcFile == nil || r.ProcFile.Path != want {
			t.Errorf("%s = %+v, %v, want the file at %s", name, r.ProcFile, err, want)
		}
	}
	for _, name := range []string{"/proc/5/comm", "/proc/5/task", "/proc/5", "/proc/5/task/6", "/proc", "/proc/uptime", "/proc/5/task/6/comm"} {
		r, err := v.Resolve(name, opts)
		if err != nil || r.ProcFile != nil {
			t.Errorf("%s: %+v, %v, want a file that the kernel writes", name, r.ProcFile, err)
		}
	}
}

// What lists tasks is /proc, and the "task" directory of a task: the host's numbers are dropped, and the reader's put in, as directories the tasks own.
func TestProcListing(t *testing.T) {
	v, opts, host := procVFS(t)
	names := func(dir string) (out []string, owners map[string][2]uint32) {
		t.Helper()
		entries, err := v.ReadDirMergedFor(dir, opts)
		if err != nil {
			t.Fatal(dir, err)
		}
		owners = map[string][2]uint32{}
		for _, e := range entries {
			out = append(out, e.Name)
			owners[e.Name] = [2]uint32{e.UID, e.GID}
		}
		return out, owners
	}
	root, owners := names("/proc")
	for _, want := range []string{"5", "9", "self", "uptime"} {
		if !slices.Contains(root, want) {
			t.Errorf("/proc lacks %q: %v", want, root)
		}
	}
	for _, not := range []string{"6", fmt.Sprint(host)} {
		if slices.Contains(root, not) {
			t.Errorf("/proc has %q: %v", not, root)
		}
	}
	if owners["5"] != [2]uint32{1000, 2000} || owners["9"] != [2]uint32{0, 0} {
		t.Errorf("owners of the tasks' directories: %v", owners)
	}
	if !slices.IsSorted(root) {
		t.Errorf("/proc is not in order: %v", root)
	}
	if threads, _ := names("/proc/5/task"); !slices.Equal(threads, []string{"5", "6"}) {
		t.Errorf("/proc/5/task = %v, want its two threads", threads)
	}
	if threads, _ := names("/proc/9/task"); !slices.Equal(threads, []string{"9"}) {
		t.Errorf("/proc/9/task = %v, want its one", threads)
	}
	if inside, _ := names("/proc/5"); !slices.Contains(inside, "status") || !slices.Contains(inside, "task") {
		t.Errorf("/proc/5 = %v", inside)
	}
	// a reader with no view is listed the host's
	plain := ResolveOpts{Follow: true, Self: &Self{TGID: host, TID: host}}
	if entries, err := v.ReadDirMergedFor("/proc", plain); err != nil || !slices.ContainsFunc(entries, func(e DirEntry) bool { return e.Name == fmt.Sprint(host) }) {
		t.Errorf("the host's own /proc lacks this process: %v", err)
	}
	if v.DirNeedsMerge(&Resolved{ProcList: true}) != true {
		t.Error("a listing of tasks is served by the supervisor")
	}
}

func TestProcNumber(t *testing.T) {
	for name, want := range map[string]int{"1": 1, "42": 42, "2147483647": 2147483647} {
		if n, ok := procNumber(name); !ok || n != want {
			t.Errorf("procNumber(%q) = %d, %v", name, n, ok)
		}
	}
	for _, name := range []string{"", "0", "-1", "+1", "01", "1 ", "a", "self", "1.5", "99999999999999999999", "2147483648", "4294967297"} {
		if n, ok := procNumber(name); ok {
			t.Errorf("procNumber(%q) = %d, want none", name, n)
		}
	}
}

// vanishing is a view whose listing has a task that is gone when the listing asks about it.
type vanishing struct{ testView }

func (v vanishing) Task(id int) (ProcTask, bool) {
	if id == 9 {
		return ProcTask{}, false
	}
	return v.testView.Task(id)
}

// A task that the namespace lists and has lost by the time the listing is made is left out of it.
func TestProcListingLeavesOutATaskThatIsGone(t *testing.T) {
	v, opts, host := procVFS(t)
	opts.Self.Procs = vanishing{newTestView(host)}
	entries, err := v.ReadDirMergedFor("/proc", ResolveOpts{Follow: true, Self: opts.Self})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		if _, isTask := procNumber(e.Name); isTask {
			got = append(got, e.Name)
		}
	}
	if !slices.Equal(got, []string{"5"}) {
		t.Errorf("tasks listed = %v, want 5 alone: 9 is gone", got)
	}
}

// The files of the system that the supervisor writes are the few that say what the guest is, found by their path below /proc with no task, whether the reader has a view of the tasks or not; what else is below /proc is the host's, and so is any of them to the supervisor's own resolution, which is no guest's.
func TestProcSystemFiles(t *testing.T) {
	v, opts, _ := procVFS(t)
	want := []string{"cmdline", "filesystems", "sys/kernel/domainname", "sys/kernel/hostname"}
	if got := ProcSystemFiles(); !slices.Equal(got, want) {
		t.Fatalf("system files = %v, want %v", got, want)
	}
	plain := ResolveOpts{Follow: true, Self: &Self{TGID: os.Getpid(), TID: os.Getpid()}} // the host's numbers are the guest's
	for _, o := range []ResolveOpts{opts, plain} {
		for _, name := range want {
			r, err := v.Resolve("/proc/"+name, o)
			if err != nil || r.ProcFile == nil || !r.ProcFile.System || r.ProcFile.Name != name || r.ProcFile.Path != "/proc/"+name {
				t.Errorf("/proc/%s = %+v, %v, want the supervisor's file of it", name, r.ProcFile, err)
			}
		}
		for _, name := range []string{"uptime", "sys/kernel/osrelease", "sys/kernel", "sys", "version", "sys/kernel/hostname/x"} {
			if r, err := v.Resolve("/proc/"+name, o); err == nil && r.ProcFile != nil {
				t.Errorf("/proc/%s is the supervisor's: %+v", name, r.ProcFile)
			}
		}
	}
	if r, err := v.Resolve("/proc/cmdline", ResolveOpts{Follow: true}); err != nil || r.ProcFile != nil {
		t.Errorf("/proc/cmdline of a resolution that is no guest's = %+v, %v, want the host's own", r.ProcFile, err)
	}
}

// What a container's runtime covers in /proc is not found by a guest, as a kernel that had not got it would answer, and is not listed, whether or not the reader has a view of the tasks; the supervisor's own resolution is no guest's, and finds it.
func TestProcMaskedNames(t *testing.T) {
	v, opts, host := procVFS(t)
	plain := ResolveOpts{Follow: true, Self: &Self{TGID: host, TID: host}}
	for name := range procMasked {
		for _, o := range []ResolveOpts{opts, plain} {
			if _, err := v.Resolve("/proc/"+name, o); err != syscall.ENOENT {
				t.Errorf("/proc/%s = %v, want ENOENT", name, err)
			}
			if _, err := v.Resolve("/proc/"+name+"/inside", o); err != syscall.ENOENT {
				t.Errorf("/proc/%s/inside = %v, want ENOENT", name, err)
			}
		}
	}
	for _, o := range []ResolveOpts{opts, plain} {
		entries, err := v.ReadDirMergedFor("/proc", o)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if procMasked[e.Name] {
				t.Errorf("/proc lists %s, which is masked", e.Name)
			}
		}
	}
	if _, err := os.Stat("/proc/sysrq-trigger"); err == nil {
		if _, err := v.Resolve("/proc/sysrq-trigger", ResolveOpts{Follow: true}); err != nil {
			t.Errorf("the supervisor's own resolution of /proc/sysrq-trigger = %v, want the host's file", err)
		}
	}
	// a name that is masked at the top is only that: a task's directory has files of the same names
	if _, err := v.Resolve("/proc/5/status", opts); err != nil {
		t.Errorf("/proc/5/status = %v", err)
	}
}

// A directory of /proc that has a mount of its own is not the guest's /proc: a number in it is a number of what it holds (the interrupts of /proc/irq), and not a task.
func TestProcDirectoryWithAMountOfItsOwn(t *testing.T) {
	v, opts, _ := procVFS(t)
	dir := t.TempDir()
	if err := os.MkdirAll(dir+"/7/inside", 0o755); err != nil {
		t.Fatal(err)
	}
	backend, err := upper.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	v.AddMount(&Mount{FSType: FSTypeProc, Target: "/proc/irq", ProcBelow: "/irq", ReadOnly: true, Layers: []Layer{{Backend: backend}}})
	r, err := v.Resolve("/proc/irq/7/inside", opts)
	if err != nil || r.Proc != nil || r.VPath != "/proc/irq/7/inside" {
		t.Errorf("/proc/irq/7/inside = %+v, %v, want the directory of the mount, with no task", r, err)
	}
	if entries, err := v.ReadDirMergedFor("/proc/irq", opts); err != nil || len(entries) != 1 || entries[0].Name != "7" {
		t.Errorf("/proc/irq lists %v, %v, want what it holds: 7", entries, err)
	}
}

// The links of a task that is another's to the reader lead where that task sees them (the program it runs, its working directory), and are followed as the guest's own paths; a descriptor that the supervisor saw opened is named by the path it was opened by, when the link is read, and it is the kernel's to follow when it is opened.
func TestProcLinksOfAnotherTask(t *testing.T) {
	v, opts, host := procVFS(t)
	noFollow := opts
	noFollow.Follow = false
	for name, want := range map[string]string{
		"/proc/5/exe":           "/bin/prog",
		"/proc/5/task/6/cwd":    "/work",
		"/proc/9/root":          "/",
		"/proc/5/fd/0":          "/bin/prog",
		"/proc/5/task/5/exe":    "/bin/prog",
		"/proc/6/cwd":           "/work",
		"/proc/self/exe":        "/bin/prog", // the reader is task 5
		"/proc/thread-self/cwd": "/work",     // and thread 6
	} {
		r, err := v.Resolve(name, noFollow)
		if err != nil || !r.IsSymlink || r.SymlinkTarget != want {
			t.Errorf("%s = %q, %v, want a link to %s", name, r.SymlinkTarget, err, want)
		}
	}
	// the kernel's owner of a link of a task is the task's effective identity, where the host's is the supervisor's user
	for name, want := range map[string][2]uint32{"/proc/5/exe": {1000, 2000}, "/proc/5/fd/0": {1000, 2000}, "/proc/5/fd/1": {1000, 2000}, "/proc/self/cwd": {1000, 2000}, "/proc/9/root": {0, 0}} {
		r, err := v.Resolve(name, noFollow)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if r.UID != want[0] || r.GID != want[1] {
			t.Errorf("%s is owned by %d:%d, want the task's %d:%d", name, r.UID, r.GID, want[0], want[1])
		}
	}
	// a descriptor that the view has no name for is the host's link, as it says, and a name that is no number is no descriptor
	if r, err := v.Resolve("/proc/5/fd/1", noFollow); err != nil || !r.IsSymlink || r.SymlinkTarget == "" || r.SymlinkTarget == "/bin/prog" {
		t.Errorf("/proc/5/fd/1 = %q, %v, want the host's own link", r.SymlinkTarget, err)
	}
	for _, name := range []string{"/proc/5/fd/x", "/proc/5/fd/00", "/proc/5/fd/-1"} {
		if r, err := v.Resolve(name, noFollow); err == nil {
			t.Errorf("%s = %+v, want no such descriptor", name, r)
		}
	}
	// the host's own numbers are not the guest's: a link that the host has for the task is not read where a guest's is
	if r, err := v.Resolve("/proc/5/exe", opts); err != nil || r.VPath != "/bin/prog" || r.Magic {
		t.Errorf("/proc/5/exe followed = %+v, %v, want the guest's file /bin/prog", r, err)
	}
	// a descriptor is opened by the kernel: followed, it is a link of the host's, and is a magic one
	if r, err := v.Resolve("/proc/5/fd/0", opts); err != nil || !r.Magic || r.HostPath != fmt.Sprintf("/proc/%d/fd/0", host) {
		t.Errorf("/proc/5/fd/0 followed = %+v, %v, want the host's link of the descriptor, for the kernel to follow", r, err)
	}
}

// A link of ns/ that the guest has a number for says it: the kind of the namespace and its number, the number that a stat of it says (which the host's would not), and the number that a pid_for_children link says with the name of the kind of the namespace; one that it has none for is the host's.
func TestProcNamespaceLinks(t *testing.T) {
	v, opts, host := procVFS(t)
	noFollow := opts
	noFollow.Follow = false
	for name, want := range map[string]string{
		"/proc/5/ns/uts":              "uts:[4026532111]",
		"/proc/5/ns/pid":              "pid:[4026531836]",
		"/proc/5/ns/pid_for_children": "pid:[4026531836]",
		"/proc/self/ns/uts":           "uts:[4026532111]",
		"/proc/5/task/6/ns/uts":       "uts:[4026532111]",
	} {
		r, err := v.Resolve(name, noFollow)
		if err != nil || !r.IsSymlink || r.SymlinkTarget != want {
			t.Errorf("%s = %q, %v, want %s", name, r.SymlinkTarget, err, want)
		}
	}
	if r, err := v.Resolve("/proc/5/ns/mnt", noFollow); err != nil || !strings.HasPrefix(r.SymlinkTarget, "mnt:[") || r.NSIno != 0 {
		t.Errorf("/proc/5/ns/mnt = %q, %v, want the host's", r.SymlinkTarget, err)
	}
	r, err := v.Resolve("/proc/5/ns/uts", opts)
	if err != nil || !r.Magic || r.NSKind != "uts" || r.NSIno != 4026532111 || r.Proc == nil || r.Proc.ID != 5 || r.HostPath != fmt.Sprintf("/proc/%d/ns/uts", host) {
		t.Fatalf("/proc/5/ns/uts followed = %+v, %v, want the host's file of the namespace, for the kernel to open, with the guest's number", r, err)
	}
	if st, err := r.StatT(); err != nil || st.Ino != 4026532111 {
		t.Errorf("stat of the namespace file says inode %v, %v, want the guest's number", st, err)
	}
	if r, err := v.Resolve("/proc/5/ns/mnt", opts); err != nil || r.NSKind != "" || r.NSIno != 0 {
		t.Errorf("/proc/5/ns/mnt followed = %+v, %v, want no number of the guest's", r, err)
	}
}

// The names below a task's directory that lead to a link of it are told from those that do not: a link that is none of the guest's to say (anything but exe, cwd, root, a numbered one of fd/, and the namespaces with numbers) is left to the host, and so is a name that is too short to be one.
func TestProcLinkNames(t *testing.T) {
	view := testView{}
	task := &ProcTask{ID: 5}
	for name, want := range map[string]string{"exe": "/bin/prog"} {
		if got := procLink(view, []string{"123", name}, task); got != want {
			t.Errorf("procLink(%s) = %q, want %q", name, got, want)
		}
	}
	for _, names := range [][]string{{"123"}, {"123", "task"}, {"123", "task", "5"}, {"123", "fd", "3"}, {"123", "status"}, {"123", "ns", "uts"}, {"123", "task", "5", "comm"}} {
		if got := procLink(view, names, task); got != "" {
			t.Errorf("procLink(%v) = %q, want none", names, got)
		}
	}
	for _, names := range [][]string{{"123"}, {"123", "exe"}, {"123", "fd"}, {"123", "fd", "x"}, {"123", "fd", "01"}, {"123", "fd", "-1"}, {"123", "fd", "99999999999999999999"}, {"123", "ns", "3"}} {
		if got := procFDLink(view, names, task); got != "" {
			t.Errorf("procFDLink(%v) = %q, want none", names, got)
		}
	}
	if got := procFDLink(view, []string{"123", "fd", "0"}, task); got != "/bin/prog" {
		t.Errorf("procFDLink of fd 0 = %q, want the path it was opened by", got)
	}
	if got := procFDLink(view, []string{"123", "task", "5", "fd", "0"}, &ProcTask{ID: 5}); got != "/bin/prog" {
		t.Errorf("procFDLink of a thread's fd 0 = %q", got)
	}
	for _, names := range [][]string{{"123"}, {"123", "ns"}, {"123", "fd", "0"}, {"123", "ns", "mnt"}} {
		if kind, ino := procNSLink(view, names, task); ino != 0 {
			t.Errorf("procNSLink(%v) = %s, %d, want none", names, kind, ino)
		}
	}
	if kind, ino := procNSLink(view, []string{"123", "ns", "pid_for_children"}, task); kind != "pid" || ino != 4026531836 {
		t.Errorf("procNSLink of pid_for_children = %s, %d", kind, ino)
	}
}

// /dev/pts has the slaves of the source it is given, as character devices of the terminals' major number that their owner and the tty group read and write, which the host's own /dev/pts/N is opened for; another number is not there, and neither is any when there is no source.
func TestPtsHasTheSlavesOfItsSource(t *testing.T) {
	v := buildTestVFS(t, t.TempDir(), "", nil, nil).V
	t.Cleanup(func() { v.Close() }) //nolint:errcheck // test teardown
	if _, err := v.Resolve("/dev/pts/3", ResolveOpts{Follow: true}); err != syscall.ENOENT {
		t.Errorf("/dev/pts/3 with no source = %v, want ENOENT", err)
	}
	v.SetPtySlaves(func() []PtySlave { return []PtySlave{{N: 3, UID: 7, GID: 5}, {N: 12, UID: 8, GID: 5}} })
	r, err := v.Resolve("/dev/pts/3", ResolveOpts{Follow: true})
	if err != nil || !r.Synthetic || r.Mode != syscall.S_IFCHR|0o620 || r.UID != 7 || r.GID != 5 || r.RdevMajor() != 136 || r.RdevMinor() != 3 || r.HostPath != "/dev/pts/3" {
		t.Errorf("/dev/pts/3 = %+v, %v, want the terminal's slave", r, err)
	}
	for _, name := range []string{"/dev/pts/4", "/dev/pts/03", "/dev/pts/-3", "/dev/pts/x", "/dev/pts/3/x"} {
		if _, err := v.Resolve(name, ResolveOpts{Follow: true}); err == nil {
			t.Errorf("%s is there", name)
		}
	}
	entries, err := v.ReadDirMerged("/dev/pts", nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name)
	}
	if !slices.Equal(names, []string{"12", "3"}) { // by name
		t.Errorf("/dev/pts lists %v, want the two slaves", names)
	}
	// a name that the guest has hidden stays hidden, and a node that it made is its own
	for _, m := range v.Mounts() {
		if m.DevFS != nil {
			m.DevFS.Unlink("pts/3")
		}
	}
	if _, err := v.Resolve("/dev/pts/3", ResolveOpts{Follow: true}); err != syscall.ENOENT {
		t.Errorf("/dev/pts/3 after the guest removed it = %v, want ENOENT", err)
	}
}

// A file of the host's that a layer holds is named by the path the guest sees it by, in the layer whose directory is the longest that holds it, with what the kernel says of a file that is gone kept; a file that no layer holds, and one of a tree of memory, is not found.
func TestVirtualPathOfHost(t *testing.T) {
	root, under := t.TempDir(), t.TempDir()
	v := New()
	t.Cleanup(func() { v.Close() }) //nolint:errcheck // test teardown
	rootLayer, err := upper.New(root)
	if err != nil {
		t.Fatal(err)
	}
	underLayer, err := upper.New(under)
	if err != nil {
		t.Fatal(err)
	}
	v.AddMount(&Mount{FSType: FSTypeBind, Target: "/", Layers: []Layer{{Backend: rootLayer}}})
	v.AddMount(&Mount{FSType: FSTypeBind, Target: "/data", Layers: []Layer{{Backend: underLayer}}})
	for host, want := range map[string]string{
		root + "/bin/prog":               "/bin/prog",
		root + "/bin/prog (deleted)":     "/bin/prog (deleted)",
		root:                             "/",
		under + "/lib/libc.so":           "/data/lib/libc.so",
		under:                            "/data",
		under + "/lib/libc.so (deleted)": "/data/lib/libc.so (deleted)",
	} {
		if got, ok := v.VirtualPathOfHost(host); !ok || got != want {
			t.Errorf("%s = %q, %v, want %q", host, got, ok, want)
		}
	}
	for _, host := range []string{"/nowhere/else", root + "x/bin", "/memfd:simulacra (deleted)", ""} {
		if got, ok := v.VirtualPathOfHost(host); ok {
			t.Errorf("%q = %q, want none: no layer holds it", host, got)
		}
	}
}

// A zombie is listed while the kernel has its directory, and the supervisor's record of one that the kernel no longer has is not: a parent that ignores the end of its child never leaves one, and the record goes unnoticed.  What the zombie's directory is owned by is the identity it had.
func TestProcListingOfZombies(t *testing.T) {
	v, opts, host := procVFS(t)
	view := opts.Self.Procs.(testView)
	view.tasks[11] = ProcTask{ID: 11, Group: 11, Host: host, UID: 1000, GID: 2000, Zombie: true}
	view.tasks[12] = ProcTask{ID: 12, Group: 12, Host: 1 << 30, UID: 1000, GID: 2000, Zombie: true} // past every ID that the host gives
	entries, err := v.ReadDirMergedFor("/proc", opts)
	if err != nil {
		t.Fatal(err)
	}
	owners := map[string][2]uint32{}
	for _, e := range entries {
		owners[e.Name] = [2]uint32{e.UID, e.GID}
	}
	if owners["11"] != [2]uint32{1000, 2000} {
		t.Errorf("the zombie whose directory the host has is listed as %v, want it owned by what it was", owners["11"])
	}
	if _, ok := owners["12"]; ok {
		t.Error("a zombie that the host has no directory for is listed")
	}
	if _, ok := owners["5"]; !ok {
		t.Error("the running tasks are gone from the listing")
	}
}
