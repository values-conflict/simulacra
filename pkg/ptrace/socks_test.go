//go:build linux

package ptrace

import (
	"encoding/binary"
	"os"
	"os/exec"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"unsafe"

	"github.com/values-conflict/simulacra/internal/fault"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// socksGone is the host ID of a process that has ended and been waited for, which no task has now.
func socksGone(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Skipf("cannot run a process: %v", err)
	}
	return cmd.Process.Pid
}

// socksLive starts a process that is no one's guest and returns its host ID, with what ends it when the test does.
func socksLive(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start a process: %v", err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill() //nolint:errcheck // a scratch process
		cmd.Wait()         //nolint:errcheck // which ends with the signal
	})
	return cmd.Process.Pid
}

// socksCtx is the context of a syscall of the task proc, whose memory is that of nothing: reads and writes are asked of what the test says.
func socksCtx(sim *simulation.Simulation, proc *simulation.Process, nr uintptr, args ...uintptr) *simulation.SyscallCtx {
	ctx := &simulation.SyscallCtx{Sim: sim, Process: proc, Thread: proc.Thread(), HostPID: proc.HostPID(), VirtualPID: proc.VirtualPID(), Nr: nr}
	copy(ctx.Args[:], args)
	ctx.ReadMem = func(uintptr, []byte) error { return syscall.EFAULT }
	ctx.WriteMem = func(uintptr, []byte) error { return syscall.EFAULT }
	return ctx
}

// socksAnswered is what the syscall was given to answer with at its exit stop, as an errno (zero for success).
func socksAnswered(t *testing.T, ctx *simulation.SyscallCtx) int64 {
	t.Helper()
	if !ctx.Thread.HasPendingRaxRewrite {
		t.Fatal("the syscall was not answered by the supervisor")
	}
	return int64(ctx.Thread.PendingRax)
}

// socksHeap is where the memory that is read and written by its address is kept, so that it is on the heap and not on a stack that moves.
var socksHeap [][]byte

// socksMemory is n bytes of memory that the host ID of this process reads and writes by address, as it does a guest's.
func socksMemory(n int) []byte {
	buf := make([]byte, n)
	socksHeap = append(socksHeap, buf)
	return buf
}

// socksOwnMemory is the address of the first byte of buf, which the host ID of this process reads and writes as that of a guest.
func socksOwnMemory(buf []byte) uintptr { return uintptr(unsafe.Pointer(&buf[0])) }

// socksFailing has the requests of the kind that are made of this process fail, until the test ends, and counts how many were made.
func socksFailing(t *testing.T, point fault.Point, after int64) *atomic.Int64 {
	t.Helper()
	var seen atomic.Int64
	pid := os.Getpid()
	t.Cleanup(fault.Use(func(p fault.Point, id int, _ uintptr) error {
		if p == point && id == pid && seen.Add(1) > after {
			return syscall.EFAULT
		}
		return nil
	}))
	return &seen
}

// A call that is about a task only in some of its forms is left alone in the others.
func TestSocksTranslatePIDsLeavesWhatIsNoTask(t *testing.T) {
	sim, proc := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	for name, ctx := range map[string]*simulation.SyscallCtx{
		"ptrace asked to be traced":           socksCtx(sim, proc, unix.SYS_PTRACE, unix.PTRACE_TRACEME, 123456789),
		"a counter of a group of cgroup file": socksCtx(sim, proc, unix.SYS_PERF_EVENT_OPEN, 0, 123456789, 0, 0, unix.PERF_FLAG_PID_CGROUP),
	} {
		s.translatePIDs(ctx, &ptraceRegs{}, pidSyscalls[ctx.Nr])
		if ctx.Thread.HasPendingRaxRewrite || len(ctx.Thread.SavedArgs) > 0 {
			t.Errorf("%s: the call was answered or changed", name)
		}
	}
	// and a task that is none is not found, whatever the call
	ctx := socksCtx(sim, proc, unix.SYS_TKILL, 123456789)
	s.translatePIDs(ctx, &ptraceRegs{}, pidSyscalls[unix.SYS_TKILL])
	if got := socksAnswered(t, ctx); got != -int64(syscall.ESRCH) {
		t.Errorf("tkill of no task = %d, want ESRCH", got)
	}
}

// The I/O priority that a user's tasks have together is the best of them, as the kernel says: a task that has none has the middle of the best-effort class, and of two classes the lower number is the better, except that none counts as best effort.
func TestSocksIoprioBest(t *testing.T) {
	const (
		none = 0
		rt   = 1 << ioprioClassShift
		be   = ioprioClassBE << ioprioClassShift
		idle = 3 << ioprioClassShift
	)
	for _, tt := range []struct{ a, b, want uint16 }{
		{none, none, ioprioDefault},
		{none, be | 2, be | 2},
		{be | 6, none, ioprioDefault},
		{be | 1, be | 5, be | 1},
		{be | 5, be | 1, be | 1},
		{rt | 7, be, rt | 7},
		{be, rt | 7, rt | 7},
		{idle, be | 7, be | 7},
		{idle | 1, none, ioprioDefault},
		{idle | 1, idle | 4, idle | 1},
	} {
		if got := ioprioBest(tt.a, tt.b); got != tt.want {
			t.Errorf("ioprioBest(%#x, %#x) = %#x, want %#x", tt.a, tt.b, got, tt.want)
		}
	}
}

// The nice value of a task that is gone is the one that none has, which is what a task that is looked at too late reads as.
func TestSocksNiceOfAGoneTask(t *testing.T) {
	gone := func(nr, tid, arg uintptr) (uintptr, syscall.Errno) { return 0, syscall.ESRCH }
	if got := niceOf(gone, 1); got != 20 {
		t.Errorf("niceOf a task that is gone = %d, want 20", got)
	}
	found := func(nr, tid, arg uintptr) (uintptr, syscall.Errno) { return 25, 0 } // 20 - nice
	if got := niceOf(found, 1); got != -5 {
		t.Errorf("niceOf = %d, want -5", got)
	}
}

// A task that the simulation lists and the host no longer has fails what is asked of it, whichever of the four calls it is, and the others are asked all the same.
func TestSocksPriorityOfATaskThatIsGone(t *testing.T) {
	sim, proc := newTestProc(t, socksGone(t))
	s := &supervisor{sim: sim}
	for name, call := range map[string][]uintptr{
		"getpriority": {unix.SYS_GETPRIORITY, 2, 0},
		"setpriority": {unix.SYS_SETPRIORITY, 2, 0, 5},
		"ioprio_get":  {unix.SYS_IOPRIO_GET, 3, 0},
		"ioprio_set":  {unix.SYS_IOPRIO_SET, 3, 0, 2 << ioprioClassShift},
	} {
		ctx := socksCtx(sim, proc, call[0], call[1:]...)
		s.userPriority(ctx, &ptraceRegs{}, call[1] == 3)
		if got := socksAnswered(t, ctx); got != -int64(syscall.ESRCH) {
			t.Errorf("%s of a task that is gone = %d, want ESRCH", name, got)
		}
	}
}

// What a user's tasks have together is read from each of them: the nice value that is the best (the greatest 20 - nice), and the I/O priority that is.
func TestSocksPriorityOfTwoTasks(t *testing.T) {
	sim, parent := newTestProc(t, os.Getpid())
	other := simulation.NewChildProcess(socksLive(t), parent, 2, 0)
	sim.AddProcess(other.HostPID(), other)
	s := &supervisor{sim: sim}

	nice := func(pid int) uintptr {
		r, _, errno := syscall.Syscall(unix.SYS_GETPRIORITY, 0, uintptr(pid), 0)
		if errno != 0 {
			t.Fatal(errno)
		}
		return r
	}
	ctx := socksCtx(sim, parent, unix.SYS_GETPRIORITY, 2, 0)
	s.userPriority(ctx, &ptraceRegs{}, false)
	if got, want := socksAnswered(t, ctx), int64(max(nice(os.Getpid()), nice(other.HostPID()))); got != want {
		t.Errorf("getpriority of a user = %d, want %d", got, want)
	}

	ioprio := func(pid int) uint16 {
		r, _, errno := syscall.Syscall(unix.SYS_IOPRIO_GET, 1, uintptr(pid), 0)
		if errno != 0 {
			t.Skipf("cannot read the I/O priority of a process: %v", errno)
		}
		return uint16(r)
	}
	ctx = socksCtx(sim, parent, unix.SYS_IOPRIO_GET, 3, 0)
	s.userPriority(ctx, &ptraceRegs{}, true)
	if got, want := socksAnswered(t, ctx), int64(ioprioBest(ioprio(os.Getpid()), ioprio(other.HostPID()))); got != want {
		t.Errorf("ioprio_get of a user = %#x, want %#x", got, want)
	}
}

// A limit of a 32-bit task is two words, and the one that every bit of is set is none; one that cannot be read is the kernel's to say (EFAULT).
func TestSocksReadRlimit32(t *testing.T) {
	sim, proc := newTestProc(t, os.Getpid())
	ctx := socksCtx(sim, proc, unix.SYS_SETRLIMIT)
	if _, err := readRlimit32(ctx, 8); err == nil {
		t.Error("a limit that cannot be read was read")
	}
	ctx.ReadMem = func(_ uintptr, buf []byte) error {
		copy(buf, []byte{0xff, 0xff, 0xff, 0xff, 7, 0, 0, 0})
		return nil
	}
	rl, err := readRlimit32(ctx, 8)
	if err != nil || rl.Cur != unix.RLIM_INFINITY || rl.Max != 7 {
		t.Errorf("readRlimit32 = %+v, %v, want an unlimited soft limit and a hard limit of 7", rl, err)
	}
}

// The limits of a process that is not in the simulation are the kernel's to say when the IDs are the host's, and a call that gives no address of its own is not answered by the supervisor.
func TestSocksPrlimitOfAProcessOutsideTheSimulation(t *testing.T) {
	sim, err := simulation.NewSimulation(simulation.Config{ReadOnly: true, PIDHost: true})
	if err != nil {
		t.Fatal(err)
	}
	proc := simulation.NewProcess(os.Getpid(), os.Getpid(), simulation.VirtualPID(os.Getpid()), sim.RootPIDNS, &simulation.SharedRlimits{}, &simulation.SharedCreds{})
	sim.AddProcess(os.Getpid(), proc)
	s := &supervisor{sim: sim}
	ctx := socksCtx(sim, proc, unix.SYS_PRLIMIT64, 1, unix.RLIMIT_NOFILE)
	s.handlePrlimit64(ctx, &ptraceRegs{})
	if ctx.Thread.HasPendingRaxRewrite {
		t.Error("a process of the host's that the simulation does not have was answered for")
	}
}

// A lock that another process holds is asked with a structure whose process ID is at a place that depends on the ABI, the ARM EABI aligning the wide offsets of the structure that i386 packs.
func TestSocksFlockPIDOffset(t *testing.T) {
	for _, tt := range []struct {
		name         string
		narrow, pads bool
		cmd          uint32
		want         uintptr
	}{
		{"a 64-bit task", false, false, fGetlk, 24},
		{"a 64-bit task, whatever the command", false, true, fOFDGetlk, 24},
		{"i386, the query of 32-bit offsets", true, false, fGetlk, 12},
		{"i386, the query of wide offsets", true, false, fGetlk64, 20},
		{"i386, the query of an open file description", true, false, fOFDGetlk, 20},
		{"the ARM EABI, the query of 32-bit offsets", true, true, fGetlk, 12},
		{"the ARM EABI, the query of wide offsets", true, true, fGetlk64, 24},
		{"the ARM EABI, the query of an open file description", true, true, fOFDGetlk, 24},
	} {
		if got := flockPIDOffsetFor(tt.narrow, tt.pads, tt.cmd); got != tt.want {
			t.Errorf("%s: flockPIDOffsetFor = %d, want %d", tt.name, got, tt.want)
		}
	}
	if got := flockPIDOffset(false, fGetlk); got != flockPID {
		t.Errorf("flockPIDOffset of a 64-bit task = %d, want %d", got, flockPID)
	}
	for _, tt := range []struct {
		a              abi
		notify, thread uintptr
	}{{abiNarrow, 8, 12}, {abiNative, 12, 16}} {
		if n, id := sigeventOffsets(tt.a); n != tt.notify || id != tt.thread {
			t.Errorf("sigeventOffsets(%v) = %d, %d, want %d, %d", tt.a, n, id, tt.notify, tt.thread)
		}
	}
}

// A field that names a task is made real by writing it into the guest's memory for the call, and when that cannot be done the call is EFAULT; a number that is no task of the simulation is ESRCH, except for capset, which refuses every task but the caller.
func TestSocksSubstituteFieldWhereMemoryFails(t *testing.T) {
	sim, proc := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	field := func(id int32) func(uintptr, []byte) error {
		return func(_ uintptr, buf []byte) error {
			binary.LittleEndian.PutUint32(buf, uint32(id))
			return nil
		}
	}
	// the caller's own number, which is a task of the simulation, in memory that cannot be written
	ctx := socksCtx(sim, proc, unix.SYS_CAPGET, 100)
	ctx.ReadMem = field(int32(proc.VirtualPID()))
	s.handleCapability(ctx, &ptraceRegs{})
	if got := socksAnswered(t, ctx); got != -int64(syscall.EFAULT) {
		t.Errorf("a field that cannot be written = %d, want EFAULT", got)
	}
	// a number that is no task
	ctx = socksCtx(sim, proc, unix.SYS_CAPGET, 100)
	ctx.ReadMem = field(123456789)
	s.handleCapability(ctx, &ptraceRegs{})
	if got := socksAnswered(t, ctx); got != -int64(syscall.ESRCH) {
		t.Errorf("capget of no task = %d, want ESRCH", got)
	}
	// which capset leaves to the kernel, that refuses it as it refuses every task but the caller
	var written []byte
	ctx.Thread.HasPendingRaxRewrite = false
	ctx = socksCtx(sim, proc, unix.SYS_CAPSET, 100)
	ctx.ReadMem = field(123456789)
	ctx.WriteMem = func(_ uintptr, buf []byte) error { written = append([]byte(nil), buf...); return nil }
	s.handleCapability(ctx, &ptraceRegs{})
	if ctx.Thread.HasPendingRaxRewrite || len(written) != 4 || int32(binary.LittleEndian.Uint32(written)) != noSuchPID {
		t.Errorf("capset of no task left %v for the kernel, and was answered: %t", written, ctx.Thread.HasPendingRaxRewrite)
	}
	// a timer for a thread, in memory that cannot be written
	event := make([]byte, 20)
	binary.LittleEndian.PutUint32(event[12:], sigevThreadID)
	binary.LittleEndian.PutUint32(event[16:], uint32(proc.VirtualPID()))
	ctx = socksCtx(sim, proc, unix.SYS_TIMER_CREATE, 0, 100)
	ctx.ReadMem = func(_ uintptr, buf []byte) error { copy(buf, event); return nil }
	proc.Thread().ABI = uint8(abiNative)
	s.handleTimerCreate(ctx, &ptraceRegs{})
	if got := socksAnswered(t, ctx); got != -int64(syscall.EFAULT) {
		t.Errorf("a timer whose event cannot be written = %d, want EFAULT", got)
	}
}

// The ID that the kernel reports is made virtual in memory that is read, and when it cannot be, the guest is left what the kernel gave it.
func TestSocksFinishPIDWhereMemoryFails(t *testing.T) {
	sim, _ := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	socksFailing(t, fault.ReadMem, 0)
	s.finishPID(os.Getpid(), sim.RootPIDNS, &simulation.PendingPID{Addr: 8}, &ptraceRegs{}) // nothing to assert but that it ends
}

// A name that the kernel wrote is made the guest's only if it is of a socket that the supervisor made, and what cannot be read or written of the guest's is not made worse.
func TestSocksFixName(t *testing.T) {
	sim, _ := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	const real = "/tmp/simulacra-socks/n1"
	s.backings.name(real, "guest-name")

	buf := socksMemory(256) // the address, and the length of it after
	lengthAt := socksOwnMemory(buf) + 200
	fill := func(path string, told int) {
		clear(buf)
		binary.LittleEndian.PutUint16(buf, unix.AF_UNIX)
		copy(buf[2:], path)
		binary.LittleEndian.PutUint32(buf[200:], uint32(told))
	}
	nameOf := func() string { return string(buf[2:12]) }
	told := func() uint32 { return binary.LittleEndian.Uint32(buf[200:]) }

	// a name of the supervisor's own is the guest's
	fill(real, 2+len(real)+1)
	s.fixName(os.Getpid(), socksOwnMemory(buf), lengthAt, 128)
	if nameOf() != "guest-name" || told() != 2+10+1 {
		t.Errorf("a name of a socket the supervisor made: %q of length %d, want the guest's", nameOf(), told())
	}
	// one that is not is left as it is
	fill("/run/host.sock", 2+14+1)
	s.fixName(os.Getpid(), socksOwnMemory(buf), lengthAt, 128)
	if nameOf() != "/run/host." || told() != 2+14+1 {
		t.Errorf("a name of another socket: %q of length %d, want it as it was", nameOf(), told())
	}

	// what the kernel wrote cannot be read of the guest: the length, and then the address
	fill(real, 2+len(real)+1)
	seen := socksFailing(t, fault.ReadMem, 0)
	s.fixName(os.Getpid(), socksOwnMemory(buf), lengthAt, 128)
	if seen.Load() != 1 || nameOf() != real[:10] {
		t.Errorf("the length that cannot be read: %d requests, name %q", seen.Load(), nameOf())
	}
}

func TestSocksFixNameWhereMemoryFailsLater(t *testing.T) {
	sim, _ := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	const real = "/tmp/simulacra-socks/n2"
	s.backings.name(real, "guest-name")
	buf := socksMemory(256)
	binary.LittleEndian.PutUint16(buf, unix.AF_UNIX)
	copy(buf[2:], real)
	binary.LittleEndian.PutUint32(buf[200:], uint32(2+len(real)+1))

	// the address cannot be read once the length has been
	seen := socksFailing(t, fault.ReadMem, 1)
	s.fixName(os.Getpid(), socksOwnMemory(buf), socksOwnMemory(buf)+200, 128)
	if seen.Load() != 2 || string(buf[2:12]) != real[:10] {
		t.Errorf("the address that cannot be read: %d requests, name %q", seen.Load(), buf[2:12])
	}
}

func TestSocksFixNameWhereTheGuestCannotBeWritten(t *testing.T) {
	sim, _ := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	const real = "/tmp/simulacra-socks/n3"
	s.backings.name(real, "guest-name")
	buf := socksMemory(256)
	binary.LittleEndian.PutUint16(buf, unix.AF_UNIX)
	copy(buf[2:], real)
	binary.LittleEndian.PutUint32(buf[200:], uint32(2+len(real)+1))
	seen := socksFailing(t, fault.WriteMem, 0)
	s.fixName(os.Getpid(), socksOwnMemory(buf), socksOwnMemory(buf)+200, 128)
	if seen.Load() != 1 || string(buf[2:12]) != real[:10] {
		t.Errorf("the address that cannot be written: %d requests, name %q", seen.Load(), buf[2:12])
	}
}

// The scratch memory of a task that has none is not an excuse to pass the call on with the name that the guest used: the call fails with what the lack is.
func TestSocksAddressWhereThereIsNoScratchMemory(t *testing.T) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Skipf("no unix sockets: %v", err)
	}
	defer unix.Close(fd) //nolint:errcheck // a scratch socket
	sim, proc := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	abstract := append(binary.LittleEndian.AppendUint16(nil, unix.AF_UNIX), 0, 'x')
	ctx := socksCtx(sim, proc, unix.SYS_CONNECT, uintptr(fd), 8, uintptr(len(abstract)))
	ctx.ReadMem = func(_ uintptr, buf []byte) error { copy(buf, abstract); return nil }
	s.handleAddress(ctx, &ptraceRegs{}, 1, false)
	if got := socksAnswered(t, ctx); got != -int64(syscall.ENOMEM) {
		t.Errorf("connect with no scratch memory = %d, want ENOMEM", got)
	}
}

// A sendmmsg is sent as one sendmsg, and what it was sent as is reported as the vector says: not at all when the send failed, and EFAULT when the length cannot be put in the vector.
func TestSocksFinishSentOne(t *testing.T) {
	sim, _ := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	regs := &ptraceRegs{}
	regs.setResult(negErrno(syscall.EPIPE))
	s.finishSentOne(os.Getpid(), 8, regs)
	if int64(regs.result()) != -int64(syscall.EPIPE) {
		t.Errorf("a send that failed was answered %d, want EPIPE as it was", int64(regs.result()))
	}
	regs.setResult(5)
	s.finishSentOne(os.Getpid(), 8, regs) // an address that is nothing's
	if int64(regs.result()) != -int64(syscall.EFAULT) {
		t.Errorf("a length that cannot be written was answered %d, want EFAULT", int64(regs.result()))
	}
	vector := socksMemory(128)
	regs.setResult(5)
	s.finishSentOne(os.Getpid(), socksOwnMemory(vector), regs)
	if regs.result() != 1 || binary.LittleEndian.Uint32(vector[msgLayoutOf(regs.abi).size:]) != 5 {
		t.Errorf("a send of 5 bytes was answered %d with %d in the vector", regs.result(), binary.LittleEndian.Uint32(vector[msgLayoutOf(regs.abi).size:]))
	}
}

// What the supervisor puts in the answer of a waitid is made of what the kernel wrote, which is a child that the simulation knows, or is told as none; and memory that cannot be read or written is the guest's EFAULT.
func TestSocksFinishWaitid(t *testing.T) {
	sim, _ := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	info := socksMemory(128)
	at := siginfoPIDOffset(abiNative)
	wait := &simulation.PendingWait{Nr: unix.SYS_WAITID, InfoAddr: socksOwnMemory(info)}

	// a child that nothing of the simulation's is: the host's ID is not given to the guest
	binary.LittleEndian.PutUint32(info[at:], 4000000)
	regs := &ptraceRegs{}
	s.finishWait(os.Getpid(), sim.RootPIDNS, wait, regs)
	if got := binary.LittleEndian.Uint32(info[at:]); got != 0 {
		t.Errorf("an unknown child was reported as %d, want 0", got)
	}

	// the memory is gone: the read, and then the write
	for _, after := range []int64{0} {
		regs = &ptraceRegs{}
		seen := socksFailing(t, fault.ReadMem, after)
		s.finishWait(os.Getpid(), sim.RootPIDNS, wait, regs)
		if seen.Load() == 0 || int64(regs.result()) != -int64(syscall.EFAULT) {
			t.Errorf("a siginfo that cannot be read: %d requests, answered %d, want EFAULT", seen.Load(), int64(regs.result()))
		}
	}
}

func TestSocksFinishWaitidWhereTheGuestCannotBeWritten(t *testing.T) {
	sim, _ := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	info := socksMemory(128)
	binary.LittleEndian.PutUint32(info[siginfoPIDOffset(abiNative):], 4000000)
	wait := &simulation.PendingWait{Nr: unix.SYS_WAITID, InfoAddr: socksOwnMemory(info)}
	regs := &ptraceRegs{}
	seen := socksFailing(t, fault.WriteMem, 0)
	s.finishWait(os.Getpid(), sim.RootPIDNS, wait, regs)
	if seen.Load() == 0 || int64(regs.result()) != -int64(syscall.EFAULT) {
		t.Errorf("a siginfo that cannot be written: %d requests, answered %d, want EFAULT", seen.Load(), int64(regs.result()))
	}
}

// A signal that a guest collected is made the guest's in what it was written to, and memory that has gone since is left alone.
func TestSocksTranslateCollected(t *testing.T) {
	sim, proc := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	raw := socksMemory(siginfoHeader)
	binary.LittleEndian.PutUint32(raw[0:], uint32(syscall.SIGUSR1))
	binary.LittleEndian.PutUint32(raw[8:], siUser)
	binary.LittleEndian.PutUint32(raw[siginfoPIDOffset(abiNative):], 4000000)

	seen := socksFailing(t, fault.ReadMem, 0)
	s.translateCollected(os.Getpid(), proc, socksOwnMemory(raw), abiNative)
	if seen.Load() != 1 || binary.LittleEndian.Uint32(raw[siginfoPIDOffset(abiNative):]) != 4000000 {
		t.Errorf("a siginfo that cannot be read was changed (%d requests)", seen.Load())
	}
}

func TestSocksTranslateCollectedWhereTheGuestCannotBeWritten(t *testing.T) {
	sim, proc := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	raw := socksMemory(siginfoHeader)
	binary.LittleEndian.PutUint32(raw[0:], uint32(syscall.SIGUSR1))
	binary.LittleEndian.PutUint32(raw[8:], siUser)
	binary.LittleEndian.PutUint32(raw[siginfoPIDOffset(abiNative):], 4000000)
	seen := socksFailing(t, fault.WriteMem, 0)
	s.translateCollected(os.Getpid(), proc, socksOwnMemory(raw), abiNative)
	if seen.Load() != 1 || binary.LittleEndian.Uint32(raw[siginfoPIDOffset(abiNative):]) != 4000000 {
		t.Errorf("a siginfo that cannot be written was changed (%d requests)", seen.Load())
	}
}

// A signal whose sender is no one has no sender to make virtual: it is a signal of the kernel's.
func TestSocksRewriteSenderOfNoOne(t *testing.T) {
	sim, proc := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	if s.rewriteSender(proc, syscall.SIGUSR1, siUser, make([]byte, 4)) {
		t.Error("a signal with no sender was rewritten")
	}
}

// What kill is to say when the process that asks is gone, and when one that it names is not one that this process traces (a task that a table holds wrongly is never signalled).
func TestSocksKillWhereTheTasksAreNotTraced(t *testing.T) {
	sim, gone := newTestProc(t, socksGone(t))
	s := &supervisor{sim: sim}
	ctx := socksCtx(sim, gone, unix.SYS_KILL, 0, 0)
	if got := s.killMany(ctx, 0, 0); got != negErrno(syscall.ESRCH) {
		t.Errorf("kill(0) of a caller that is gone = %d, want ESRCH", int64(got))
	}

	// a process of the group that this one does not trace is not signalled, and what that says is what kill says if there is no other
	sim2, caller := newTestProc(t, os.Getpid())
	other := simulation.NewChildProcess(socksLive(t), caller, 2, 0)
	sim2.AddProcess(other.HostPID(), other)
	s2 := &supervisor{sim: sim2}
	runtime.LockOSThread() // the group of a process is looked at by whichever thread runs the test
	defer runtime.UnlockOSThread()
	if got := s2.killMany(socksCtx(sim2, caller, unix.SYS_KILL, 0, 0), 0, 0); got != negErrno(syscall.ESRCH) {
		t.Errorf("kill(0, 0) of a group whose members this process does not trace = %d, want ESRCH", int64(got))
	}
}

// What a child says of a socket of its peer is the guest's own view of the peer, and what cannot be read of the guest, or of how much it has room for, is left alone.
func TestSocksFinishPeerCred(t *testing.T) {
	sim, proc := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	cred := socksMemory(16)
	length := socksMemory(4)
	set := func(n int) {
		clear(cred)
		binary.LittleEndian.PutUint32(cred[0:], uint32(os.Getpid()))
		binary.LittleEndian.PutUint32(cred[4:], uint32(os.Geteuid()))
		binary.LittleEndian.PutUint32(cred[8:], uint32(os.Getegid()))
		binary.LittleEndian.PutUint32(length, uint32(n))
	}
	// less than a word is no field
	set(3)
	s.finishPeerCred(os.Getpid(), proc, socksOwnMemory(cred), socksOwnMemory(length))
	if binary.LittleEndian.Uint32(cred) != uint32(os.Getpid()) {
		t.Error("room for less than a word was written to")
	}
	// the length that cannot be read, and the credentials
	set(12)
	seen := socksFailing(t, fault.ReadMem, 0)
	s.finishPeerCred(os.Getpid(), proc, socksOwnMemory(cred), socksOwnMemory(length))
	if seen.Load() != 1 || binary.LittleEndian.Uint32(cred) != uint32(os.Getpid()) {
		t.Errorf("a length that cannot be read: %d requests", seen.Load())
	}
}

func TestSocksFinishPeerCredWhereTheCredentialsCannotBeRead(t *testing.T) {
	sim, proc := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	cred := socksMemory(16)
	length := socksMemory(4)
	binary.LittleEndian.PutUint32(length, 12)
	seen := socksFailing(t, fault.ReadMem, 1)
	s.finishPeerCred(os.Getpid(), proc, socksOwnMemory(cred), socksOwnMemory(length))
	if seen.Load() != 2 {
		t.Errorf("the credentials that cannot be read: %d requests, want 2", seen.Load())
	}
}

// The credentials of a peer are asked of the call that has the option and the level, and no other.
func TestSocksPeerCredIsArmedForItsOptionOnly(t *testing.T) {
	sim, proc := newTestProc(t, os.Getpid())
	s := &supervisor{sim: sim}
	for name, args := range map[string][]uintptr{
		"another option":    {3, unix.SOL_SOCKET, unix.SO_TYPE, 8, 8},
		"another level":     {3, unix.SOL_IP, unix.SO_PEERCRED, 8, 8},
		"no address":        {3, unix.SOL_SOCKET, unix.SO_PEERCRED, 0, 8},
		"no length address": {3, unix.SOL_SOCKET, unix.SO_PEERCRED, 8, 0},
	} {
		ctx := socksCtx(sim, proc, unix.SYS_GETSOCKOPT, args...)
		s.handlePeerCred(ctx)
		if ctx.Thread.OnExit != nil {
			t.Errorf("%s: the translation was armed", name)
		}
	}
	ctx := socksCtx(sim, proc, unix.SYS_GETSOCKOPT, 3, unix.SOL_SOCKET, unix.SO_PEERCRED, 8, 8)
	s.handlePeerCred(ctx)
	if ctx.Thread.OnExit == nil {
		t.Fatal("the translation was not armed for the option")
	}
	ctx.Thread.OnExit(-int64(syscall.EBADF)) // a call that failed has nothing to translate
	ctx.Thread.OnExit = nil
}
