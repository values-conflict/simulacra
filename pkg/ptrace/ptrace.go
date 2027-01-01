//go:build linux

// Package ptrace implements the PTRACE_SYSCALL-based syscall interception frontend for Linux.  All ptrace() calls are routed through a single OS-locked goroutine (T_ptrace) to satisfy the Linux ptrace threading constraint.
//
// Phase 1 model: PTRACE_SYSCALL is used for ALL resumes. Intercepted syscalls redirect ORIG_RAX to SYS_GETPID at the entry stop (making the kernel execute a harmless syscall), then rewrite RAX at the exit stop.  This avoids a Linux 6.6 kernel behaviour where PTRACE_SYSCALL from a PTRACE_SYSEMU stop does not execute the syscall: kernel/entry/common.c snapshots syscall_work before the stop and the SYSCALL_EMU bit in that snapshot is never cleared, so the syscall is unconditionally skipped regardless of how the tracer resumes.
package ptrace

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/values-conflict/simulacra/internal/fault"
	"github.com/values-conflict/simulacra/internal/scratch"
	"github.com/values-conflict/simulacra/pkg/simulation"
	"github.com/values-conflict/simulacra/pkg/vfs"
	"golang.org/x/sys/unix"
)

// ptraceReq is a request from a B_pid goroutine to T_ptrace to execute one ptrace call.
//
// Memory safety: when the ptrace call writes into supervisor memory (GETREGS, GETSIGINFO, GETEVENTMSG), the pointer is transmitted as unsafe.Pointer (GC-tracked).  T_ptrace converts to uintptr inside the Syscall6 call expression (Go Rule 4 -- the compiler keeps the referent alive through the call)
type ptraceReq struct {
	op       uintptr
	pid      int
	addr     uintptr
	dataPtr  unsafe.Pointer // non-nil for pointer args; GC-tracked
	dataVal  uintptr        // used when dataPtr is nil
	then     *ptraceReq     // a further request to run if this one succeeds, saving a round trip
	resultCh chan error
}

// stop is a wait4() result delivered by waitCollect to T_ptrace.
type stop struct {
	pid     int
	wstatus syscall.WaitStatus
	rusage  syscall.Rusage
}

// ptraceEvent is dispatched from T_ptrace to a per-pid B_pid goroutine.
type ptraceEvent struct {
	pid     int
	wstatus syscall.WaitStatus
	rusage  syscall.Rusage
}

// supervisor holds all state for one guest simulation run. ctx is intentionally absent: context is passed through function parameters per Go convention -- the done/runnerDone channels serve lifecycle signalling
type supervisor struct {
	sim *simulation.Simulation

	ptraceReqCh chan ptraceReq

	// wait events queued by the process-wide collector for T_ptrace
	stopsMu    sync.Mutex
	stops      []stop
	stopsReady chan struct{}

	dispatchCh   sync.Map // int → chan ptraceEvent
	doneCh       sync.Map // int → chan struct{}
	pendingStops sync.Map // int → chan ptraceEvent (pre-birth)

	statusMu   sync.Mutex
	exitCode   int            // initial process status (guarded by statusMu)
	exitSignal syscall.Signal // signal that killed the initial process (guarded by statusMu)
	initExited atomic.Bool    // the initial process is gone: nothing may outlive it

	// child subreaper injection into the initial process, touched only by its own B_pid goroutine after startup
	initHostPID   int
	wantSubreaper bool
	// wantNoNewPrivs is set until the kernel's flag has been set in the initial process, if the simulation's configuration has it
	wantNoNewPrivs bool

	needsSetup sync.Map // tasks whose new image awaits setup -- key: host TID (int)
	injections sync.Map // setup in progress -- key: host TID (int); value: *injection

	backings backingStore // the real FIFOs and sockets behind those of an in-memory tree

	queuedInjections sync.Map // calls a handler has asked to have run before the syscall it is serving -- key: host TID (int); value: func(*injection) []injectedCall
	arenas           sync.Map // scratch memory of each task's image -- key: host TID (int); value: *scratchArena
	comms            sync.Map // task names awaiting a new image's setup -- key: host TID (int); value: string
	handed           sync.Map // files the initial process was given for writing -- key: fileID

	done       chan struct{} // closed when all guest processes have exited
	doneOnce   sync.Once
	runnerDone chan struct{} // closed when T_ptrace goroutine exits
	fatalCh    chan error    // receives at most one error: T_ptrace panic recovery or watchdog stall

	preRaiseRlimits [16]unix.Rlimit
	guestUmask      int  // the umask the guest starts with: the one simulacra itself was started with
	hostBinary      bool // the initial program is a host file, not looked up in the guest's view

	// pendingForkVirtualPID stores the virtual child PID at PTRACE_EVENT_CLONE so the parent's exit stop can rewrite RAX -- key: parentHostPID (int)
	pendingForkVirtualPID sync.Map

	// threads holds CLONE_THREAD tasks, which do not count as processes -- key: host TID (int); value: *simulation.Process
	threads sync.Map

	// orphans holds the tasks of a thread group that is being killed, which no handler was told of and which are let go on to their end (orphans_linux.go) -- key: host TID (int)
	orphans sync.Map

	tracerTID int // the thread that is the tracer of every guest task: T_ptrace's

	// stallSeen is what the watchdog saw at its last check: the stamp of each goroutine that had an event waiting and had made no progress for a second -- key: host PID (int).  Only [supervisor.watchdogCheckStalled] reads and writes it (so it needs no lock), and a goroutine is a stall when it is seen with the same stamp twice.
	stallSeen map[int]int64
}

// Run forks and traces the guest command binary under the supervisor's ptrace control, returning once the initial process has exited and everything else with it.  binary names a file in the guest's view, looked up on the guest's PATH if it has no slash.  The context controls the simulation's lifetime: cancelling ctx sends SIGKILL to all guest processes via PTRACE_O_EXITKILL and causes Run to return.
func Run(ctx context.Context, sim *simulation.Simulation, preRaiseRlimits [16]unix.Rlimit, guestUmask int, binary string, args []string) (*simulation.RunResult, error) {
	return run(ctx, sim, preRaiseRlimits, guestUmask, binary, args, false)
}

// RunHostBinary is [Run] for an initial program that is a file on the host, whatever the guest's view holds: the supervisor's own executable, re-run as a registered guest function.
func RunHostBinary(ctx context.Context, sim *simulation.Simulation, preRaiseRlimits [16]unix.Rlimit, guestUmask int, binary string, args []string) (*simulation.RunResult, error) {
	return run(ctx, sim, preRaiseRlimits, guestUmask, binary, args, true)
}

func run(ctx context.Context, sim *simulation.Simulation, preRaiseRlimits [16]unix.Rlimit, guestUmask int, binary string, args []string, hostBinary bool) (*simulation.RunResult, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	s := &supervisor{
		sim:             sim,
		ptraceReqCh:     make(chan ptraceReq, 1024),
		stopsReady:      make(chan struct{}, 1),
		done:            make(chan struct{}),
		runnerDone:      make(chan struct{}),
		fatalCh:         make(chan error, 1),
		preRaiseRlimits: preRaiseRlimits,
		guestUmask:      guestUmask,
		hostBinary:      hostBinary,
	}

	defer s.backings.close()
	scratch.Expect(os.TempDir()) // the store of real sockets and FIFOs is made there, when one is first wanted, and a listing of the directory that was begun before is not one that the kernel serves (see [scratch.Own])

	waits.join()
	defer waits.leave()

	startErrCh := make(chan error, 1)
	go s.runTPtrace(ctx, binary, args, startErrCh)
	if err := <-startErrCh; err != nil {
		return nil, err
	}

	// wait for natural completion, context cancellation, or a fatal error (T_ptrace panic / watchdog stall)
	var fatalErr error
	select {
	case <-s.done:
	case <-ctx.Done():
		// External cancellation; T_ptrace will exit and PTRACE_O_EXITKILL will send SIGKILL to all remaining guest processes.
	case fatalErr = <-s.fatalCh:
		// T_ptrace's locked OS thread is about to terminate (or already has), which triggers PTRACE_O_EXITKILL for this simulation's guests only -- cancel below lets runTPtrace's own select return promptly.
	}
	cancel()
	<-s.runnerDone // wait for T_ptrace's OS thread to exit before returning
	if fatalErr != nil {
		return nil, fatalErr
	}
	if !s.initExited.Load() {
		// cancelled with the initial process still running: it dies with the tracer
		return &simulation.RunResult{ExitCode: 128 + int(syscall.SIGKILL), Signal: syscall.SIGKILL}, nil
	}
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	return &simulation.RunResult{ExitCode: s.exitCode, Signal: s.exitSignal}, nil
}

// setStatus records the initial process's status as the simulation's.
func (s *supervisor) setStatus(exitCode int, sig syscall.Signal) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	s.exitCode, s.exitSignal = exitCode, sig
}

// reverseLookupCWD maps the supervisor's host cwd to a virtual path per the DESIGN.md "Working directory" reverse-lookup algorithm: for every bind mount (an overlay layer too) whose Source is a path-prefix of hostCWD, the candidate is Destination + (hostCwd - Source).  The longest Source prefix wins; among equal-length prefixes the most recently declared mount wins; the implicit src=/,dst=/ passthrough base always matches as a last resort (hostCwd unchanged).  An overlay layer is a bind mount like another: `cd DIR; simulacra run --overlay . cmd` starts the guest at / (the directory is the layer's root), as `--root` does.
func (s *supervisor) reverseLookupCWD(hostCWD string) string {
	candidate := hostCWD // the implicit base (src=/, dst=/)
	bestLen := 1         // len("/")
	for i := range s.sim.Mounts {
		m := &s.sim.Mounts[i]
		if m.Type != "bind" {
			continue
		}
		if m.Source == hostCWD || strings.HasPrefix(hostCWD, m.Source+"/") {
			// >= so that an equal-length later declaration beats an earlier one (and beats the implicit base on an explicit src=/)
			if len(m.Source) >= bestLen {
				candidate = path.Clean(m.Destination + strings.TrimPrefix(hostCWD, m.Source)) // a root's "/" and the rest would make "//rest"
				bestLen = len(m.Source)
			}
		}
	}
	return candidate
}

// runTPtrace is the OS-locked goroutine that owns all ptrace() calls.  When its goroutine exits (normally, via panic recovery, or via ctx cancellation), the locked OS thread terminates, triggering PTRACE_O_EXITKILL on all remaining guests -- see runtime.LockOSThread's documented behavior. Never calls os.Exit/syscall.Exit: this is library code and must not terminate a process that may be running unrelated work (e.g. other Simulations in the same test binary).
func (s *supervisor) runTPtrace(ctx context.Context, binary string, args []string, startErrCh chan<- error) {
	defer close(s.runnerDone)
	defer s.killRemainingGuests() // runs before runnerDone closes
	defer func() {
		if r := recover(); r != nil {
			slog.Error("T_ptrace panic", "panic", r)
			err := fmt.Errorf("%w: %v", simulation.ErrSupervisorCrashed, r)
			select {
			case s.fatalCh <- err:
			default:
			}
		}
	}()
	runtime.LockOSThread()
	s.tracerTID = unix.Gettid()

	cmd := &exec.Cmd{Path: binary, Args: append([]string{binary}, args...)}
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = s.sim.Environ
	if cmd.Env == nil {
		cmd.Env = []string{} // nil means empty, not "inherit supervisor environment"
	}
	// the initial working directory, per the DESIGN.md "Working directory" section: --workdir when given (a relative value resolves against the reverse-lookup base cwd), otherwise the host cwd mapped through the reverse-lookup algorithm.  A resolvable candidate becomes BOTH the exec's host directory and the tracked virtual CWD (the AT_FDCWD base for every relative path syscall).  A missing candidate is never a hard failure: an implicit miss starts the guest at / (WARN); an explicit --workdir miss is kept AS-IS (WARN) -- the guest's relative syscalls answer ENOENT until the directory exists (guest-creatable from phase 4 on), and the kernel's real cwd is a placeholder host directory that no intercepted path syscall ever reaches
	virtualCWD := "/"
	explicit := s.sim.Workdir != ""
	candidate := s.sim.Workdir
	if explicit && candidate[0] != '/' {
		if hostCWD, err := os.Getwd(); err == nil {
			candidate = path.Join(s.reverseLookupCWD(hostCWD), candidate) // a relative --workdir resolves against the reverse-lookup base cwd
		}
	} else if !explicit {
		hostCWD, _ := os.Getwd()
		candidate = s.reverseLookupCWD(hostCWD)
	}
	if r, err := s.sim.VFS.Resolve(candidate, vfs.ResolveOpts{Follow: true}); err == nil && r.Mode&unix.S_IFMT == unix.S_IFDIR {
		cmd.Dir = r.HostPath
		virtualCWD = path.Clean(candidate)
	} else {
		rootHost, rootErr := s.sim.VFS.Resolve("/", vfs.ResolveOpts{Follow: true})
		if rootErr == nil && rootHost.Mode&unix.S_IFMT == unix.S_IFDIR {
			cmd.Dir = rootHost.HostPath // placeholder kernel cwd (explicit as-is case)
		}
		if explicit {
			slog.Warn("--workdir does not exist in VFS; using as-is", "workdir", candidate)
			virtualCWD = path.Clean(candidate)
		} else {
			slog.Warn("cwd does not exist in VFS; defaulting to /", "cwd", candidate)
		}
	}
	var image execPlan
	if !s.hostBinary {
		var err error
		if image, err = s.planCommand(binary, virtualCWD); err != nil {
			startErrCh <- err
			return
		}
		cmd.Path = image.host
		if image.argv != nil {
			cmd.Args = append(image.texts(), args...)
		}
	}
	err := startWithUmask(cmd, s.guestUmask)
	if emu := image.emulation; err != nil && emu != nil && errors.Is(err, syscall.ENOEXEC) {
		// the kernel has no emulator registered for the program: run it in the one on the PATH, as a registration would have
		retry := &exec.Cmd{Path: emu.emulator, Args: append(emu.texts(), args...), SysProcAttr: cmd.SysProcAttr, Stdin: cmd.Stdin, Stdout: cmd.Stdout, Stderr: cmd.Stderr, Env: cmd.Env, Dir: cmd.Dir}
		image.exec = emu.exec
		cmd, err = retry, startWithUmask(retry, s.guestUmask)
	}
	if err != nil {
		startErrCh <- err
		return
	}
	hostPID := cmd.Process.Pid
	cmd = nil //nolint:ineffassign

	vpid, err := s.sim.RootPIDNS.Assign(hostPID)
	if err != nil { // coverage exception: the namespace is new, and its IDs run out only after 2^31 of them are given
		slog.Error("PID allocation", "err", err)
		abortStart(hostPID)
		startErrCh <- err
		return
	}

	limits, err := s.applyInitialRlimits(hostPID)
	if err != nil {
		abortStart(hostPID)
		startErrCh <- err
		return
	}
	initRlimits := &simulation.SharedRlimits{}
	initRlimits.Init(limits)
	initCreds := &simulation.SharedCreds{
		VirtualRUID:   s.sim.VirtualUID,
		VirtualEUID:   s.sim.VirtualUID,
		VirtualSUID:   s.sim.VirtualUID,
		VirtualRGID:   s.sim.VirtualGID,
		VirtualEGID:   s.sim.VirtualGID,
		VirtualSGID:   s.sim.VirtualGID,
		VirtualFsUID:  s.sim.VirtualUID,
		VirtualFsGID:  s.sim.VirtualGID,
		VirtualGroups: s.sim.SupplementaryGroups, // getgroups reflects Config.SupplementaryGroups
		VirtualCaps:   s.sim.InitialCaps,

		VirtualNoNewPrivs: s.sim.NoNewPrivileges,
	}
	proc := simulation.NewProcess(hostPID, hostPID, vpid, s.sim.RootPIDNS, initRlimits, initCreds)
	proc.SetCWD(virtualCWD)
	proc.SetExe(image.exec.Exe)
	s.applyExecTransition(proc, image.exec.Path, true) // the initial program's SUID/SGID bits count like any other's
	if image.exec.Comm != "" {
		s.comms.Store(hostPID, image.exec.Comm)
	}
	s.sim.AddProcess(hostPID, proc)

	eventCh := make(chan ptraceEvent, 1024)
	doneC := make(chan struct{})
	s.dispatchCh.Store(hostPID, eventCh)
	s.doneCh.Store(hostPID, doneC)

	s.initHostPID = hostPID
	s.sim.VFS.SetPtySlaves(s.ptySlaves)           // /dev/pts has the terminals that the guests hold
	s.wantSubreaper = !s.sim.RootPIDNS.Identity() // under --pid=host the guest keeps the host's reaping
	s.wantNoNewPrivs = s.sim.NoNewPrivileges

	s.needsSetup.Store(hostPID, struct{}{})
	waits.claim(hostPID, s)
	go s.runBPid(ctx, hostPID, proc)
	go s.watchdog(ctx)

	close(startErrCh)

	signals := s.sim.Signals // nil, which never delivers, when the embedder proxies none
	for {
		select {
		case <-s.stopsReady:
			for _, ev := range s.takeStops() {
				s.dispatchStop(ev)
			}
		case req := <-s.ptraceReqCh:
			s.execPtraceReq(req)
		case sig, open := <-signals:
			if !open {
				signals = nil
				continue
			}
			s.proxySignal(sig)
		case <-s.done:
			return
		case <-ctx.Done():
			return
		}
	}
}

// applyInitialRlimits puts the guest's starting limits on the freshly started (still stopped) initial process and returns its virtual view of them: the limits simulacra itself inherited, overridden by Config.Ulimits.
func (s *supervisor) applyInitialRlimits(hostPID int) ([16]unix.Rlimit, error) {
	limits := s.preRaiseRlimits
	apply := map[int]bool{}
	for _, u := range s.sim.Ulimits {
		limits[u.Resource] = unix.Rlimit{Cur: u.Soft, Max: u.Hard}
		apply[int(u.Resource)] = !u.Resource.VirtualOnly()
	}
	for resource, enforce := range apply {
		if !enforce {
			continue
		}
		// ISOLATION: native prlimit on the initial guest process.
		// Checked against: the isolation invariant -- per-process limits reach nothing outside that process (per-user ones are virtual only).
		// Safe because: hostPID is the guest process just started.
		if err := unix.Prlimit(hostPID, resource, &limits[resource], nil); err != nil {
			return limits, fmt.Errorf("apply ulimit %s: %w", simulation.UlimitResource(resource), err)
		}
	}
	if _, overridden := apply[unix.RLIMIT_NOFILE]; !overridden {
		// the guest inherited the supervisor's raised soft limit: give it back the one simulacra started with
		if err := unix.Prlimit(hostPID, unix.RLIMIT_NOFILE, &limits[unix.RLIMIT_NOFILE], nil); err != nil { // coverage exception: the soft limit that simulacra started with is not above the hard one that the guest inherited, which a task may always set
			slog.Debug("restore guest RLIMIT_NOFILE", "err", err)
		}
	}
	return limits, nil
}

// abortStart destroys an initial process whose startup failed.
func abortStart(hostPID int) {
	syscall.Kill(hostPID, syscall.SIGKILL) //nolint:errcheck // already failing
	var ws syscall.WaitStatus
	syscall.Wait4(hostPID, &ws, syscall.WALL, nil) //nolint:errcheck // reap if possible
}

// execPtraceReq runs a ptrace request, and any that follow it.  Must only be called from T_ptrace.
func (s *supervisor) execPtraceReq(req ptraceReq) {
	var err error
	for r := &req; r != nil && err == nil; r = r.then {
		if err = fault.At(fault.Ptrace, r.pid, r.op); err != nil {
			continue
		}
		if r.dataPtr != nil {
			// Convert to uintptr in call expression (Go Rule 4).
			_, _, e := unix.Syscall6(unix.SYS_PTRACE, r.op, uintptr(r.pid),
				r.addr, uintptr(r.dataPtr), 0, 0)
			if e != 0 {
				err = e
			}
		} else {
			err = rawPtrace(r.op, r.pid, r.addr, r.dataVal)
		}
	}
	req.resultCh <- err
}

func rawPtrace(op uintptr, pid int, addr, data uintptr) error {
	_, _, e := unix.Syscall6(unix.SYS_PTRACE, op, uintptr(pid), addr, data, 0, 0)
	if e != 0 {
		return e
	}
	return nil
}

// sendPtraceReq asks T_ptrace to run req and waits for its result.  When T_ptrace is gone nothing will ever answer, and a goroutine waiting here would never return, so ESRCH ("no such process", as for a task that died while stopped) is the answer then.
func (s *supervisor) sendPtraceReq(req ptraceReq) error {
	select {
	case s.ptraceReqCh <- req:
	case <-s.runnerDone:
		return syscall.ESRCH
	}
	select {
	case err := <-req.resultCh:
		return err
	case <-s.runnerDone:
		select {
		case err := <-req.resultCh: // answered just before it went
			return err
		default:
			return syscall.ESRCH
		}
	}
}

// ptraceSyscall resumes pid with PTRACE_SYSCALL (used for ALL resumes in Phase 1).
func (s *supervisor) ptraceSyscall(pid, sig int) error {
	return s.sendPtraceReq(ptraceReq{
		op: unix.PTRACE_SYSCALL, pid: pid, dataVal: uintptr(sig),
		resultCh: make(chan error, 1),
	})
}

// ptraceCont resumes pid with PTRACE_CONT (for PTRACE_EVENT_EXIT).
func (s *supervisor) ptraceCont(pid, sig int) error {
	return s.sendPtraceReq(ptraceReq{
		op: unix.PTRACE_CONT, pid: pid, dataVal: uintptr(sig),
		resultCh: make(chan error, 1),
	})
}

func (s *supervisor) ptraceSetOptions(pid int, opts uintptr) error {
	return s.sendPtraceReq(ptraceReq{
		op: unix.PTRACE_SETOPTIONS, pid: pid, dataVal: opts,
		resultCh: make(chan error, 1),
	})
}

// ptraceGetRegs returns a heap-allocated PtraceRegs (GC-safe pointer passing).
func (s *supervisor) ptraceGetEventMsg(pid int) (uintptr, error) {
	val := new(uintptr)
	err := s.sendPtraceReq(ptraceReq{
		op: unix.PTRACE_GETEVENTMSG, pid: pid, dataPtr: unsafe.Pointer(val),
		resultCh: make(chan error, 1),
	})
	return *val, err
}

func (s *supervisor) ptraceGetSiginfo(pid int) (unix.Siginfo, error) {
	info := new(unix.Siginfo)
	err := s.sendPtraceReq(ptraceReq{
		op: unix.PTRACE_GETSIGINFO, pid: pid, dataPtr: unsafe.Pointer(info),
		resultCh: make(chan error, 1),
	})
	return *info, err
}

// dispatchStop routes a wait4 event to the appropriate B_pid channel.
func (s *supervisor) dispatchStop(ev stop) {
	if ev.wstatus.Exited() || ev.wstatus.Signaled() {
		// The kernel wakes a process's parent when this report is read, and the stops that come after it are dispatched after it, so the parent's next call can be handled before the task's own goroutine has retired it: here is the one place where its end is known in the order that the guest can see it.  A parent that has waited for the child, and not reaped it, looks at /proc next: it is there as a zombie from here, and not in the while that the goroutine takes to get to it.
		if p, ok := s.sim.LoadProcess(ev.pid); ok {
			p.MarkEnded()
			s.keepZombie(ev.pid, p)
		}
	}
	e := ptraceEvent(ev)
	eventChAny, ok1 := s.dispatchCh.Load(ev.pid)
	doneChAny, ok2 := s.doneCh.Load(ev.pid)
	if !ok1 || !ok2 {
		if _, orphan := s.orphans.Load(ev.pid); orphan {
			s.reapOrphanStop(ev)
			return
		}
		ch, _ := s.pendingStops.LoadOrStore(ev.pid, make(chan ptraceEvent, 256))
		ch.(chan ptraceEvent) <- e
		return
	}
	eventCh := eventChAny.(chan ptraceEvent)
	doneC := doneChAny.(chan struct{})
	select {
	case eventCh <- e:
	case <-doneC:
	}
}

func (s *supervisor) watchdog(ctx context.Context) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s.watchdogCheckStalled() {
				// signalled once; Run() will cancel ctx and this goroutine will be torn down along with everything else
				return
			}
			s.adoptStrays()
		}
	}
}

// watchdogCheckStalled scans all live B_pid goroutines for a stall and, if found, reports it via fatalCh.  Returns true if a stall was found.  Split out from watchdog so the detection logic is directly unit-testable without waiting on the real ticker.
//
// A stall is a goroutine that has an event waiting (a non-empty dispatchCh), has not gone round its loop for over a second, and is seen so at two checks in a row with the same stamp.  The second sighting is what tells it from a goroutine that was idle: the stamp is of when the goroutine began to wait, so an idle one (a main thread parked in a futex for the length of the guest's life) has an old stamp, and for the moment between an event being queued for it and its being scheduled to receive it, it looks the same as a stuck one, the more so when the host is loaded.  A goroutine that is only slow to be scheduled stamps again (and the stamp it has is a new one at the next check); a stuck one does not.
func (s *supervisor) watchdogCheckStalled() bool {
	now := time.Now().UnixMilli()
	seen := make(map[int]int64)
	stalled := false
	s.dispatchCh.Range(func(key, val any) bool {
		pid := key.(int)
		ch := val.(chan ptraceEvent)
		waiting := len(ch)
		if waiting == 0 {
			return true
		}
		proc, ok := s.sim.LoadProcess(pid)
		if !ok {
			return true
		}
		ts := proc.Thread().WatchdogTs.Load()
		if ts == 0 || now-ts <= 1000 {
			return true
		}
		seen[pid] = ts
		if s.stallSeen[pid] != ts {
			return true // the first sighting: the next check says whether it has moved
		}
		slog.Error("watchdog: B_pid stalled", "pid", pid, "waiting", waiting, "quiet", time.Duration(now-ts)*time.Millisecond)
		// a stall that is not seen again is one that this cannot be told of, so what every goroutine was doing is put with it, the way a test that times out does
		var stacks strings.Builder
		if p := pprof.Lookup("goroutine"); p != nil {
			p.WriteTo(&stacks, 2) //nolint:errcheck // a strings.Builder does not fail
		}
		slog.Error("watchdog: goroutines", "stacks", stacks.String())
		err := fmt.Errorf("%w: pid %d, with %d events waiting, no progress for %s", simulation.ErrWatchdogStalled, pid, waiting, time.Duration(now-ts)*time.Millisecond)
		select {
		case s.fatalCh <- err:
		default:
		}
		stalled = true
		return false
	})
	s.stallSeen = seen
	return stalled
}

const ptraceOptions = uintptr(
	unix.PTRACE_O_EXITKILL |
		unix.PTRACE_O_TRACECLONE |
		unix.PTRACE_O_TRACEFORK |
		unix.PTRACE_O_TRACEEXEC |
		unix.PTRACE_O_TRACEVFORK |
		unix.PTRACE_O_TRACEEXIT |
		unix.PTRACE_O_TRACEVFORKDONE |
		unix.PTRACE_O_TRACESYSGOOD,
)

// ---- B_pid goroutine -------------------------------------------------------

func (s *supervisor) runBPid(ctx context.Context, hostPID int, proc *simulation.Process) {
	eventChAny, _ := s.dispatchCh.Load(hostPID)
	doneChAny, _ := s.doneCh.Load(hostPID)
	eventCh := eventChAny.(chan ptraceEvent)
	doneC := doneChAny.(chan struct{})
	thread := proc.Thread()

	defer func() {
		close(doneC)
		s.dispatchCh.Delete(hostPID)
		s.doneCh.Delete(hostPID)
		s.pendingForkVirtualPID.Delete(hostPID)
		s.threads.Delete(hostPID)
		s.needsSetup.Delete(hostPID)
		s.injections.Delete(hostPID)
		s.comms.Delete(hostPID)
	}()

	if ch, ok := s.pendingStops.LoadAndDelete(hostPID); ok {
		psCh := ch.(chan ptraceEvent)
	DRAIN:
		for {
			select {
			case ev := <-psCh:
				s.handleEvent(ctx, hostPID, proc, thread, ev)
			default:
				break DRAIN
			}
		}
	}

	for {
		thread.WatchdogTs.Store(time.Now().UnixMilli())
		var ev ptraceEvent
		select {
		case ev = <-eventCh:
		case <-ctx.Done():
			return
		}
		s.handleEvent(ctx, hostPID, proc, thread, ev)
		if thread.ExitRequested() {
			return
		}
	}
}

func (s *supervisor) handleEvent(ctx context.Context, hostPID int, proc *simulation.Process, thread *simulation.TracedThread, ev ptraceEvent) {
	wstatus := ev.wstatus

	if ev.pid == 0 {
		thread.SetExitRequested() // retired: this thread ID no longer exists (see adoptExecThread)
		return
	}

	if !thread.BootstrapComplete {
		s.handleBootstrap(hostPID, proc, thread, wstatus)
		return
	}

	switch {
	case wstatus.Exited():
		s.handleExit(hostPID, proc, thread, wstatus.ExitStatus(), 0, ev.rusage)
	case wstatus.Signaled():
		s.handleExit(hostPID, proc, thread, 128+int(wstatus.Signal()), wstatus.Signal(), ev.rusage)
	case wstatus.Stopped():
		sig := wstatus.StopSignal()
		ptEvent := int(wstatus) >> 16
		switch {
		case ptEvent != 0:
			s.handlePtraceEvent(ctx, hostPID, proc, thread, wstatus, ptEvent)
		case sig == syscall.SIGTRAP|0x80:
			s.handleSyscallStop(ctx, hostPID, proc, thread)
		case sig == syscall.SIGTRAP:
			s.handlePlainSIGTRAP(hostPID, proc, thread)
		default:
			s.handleSignalDelivery(hostPID, proc, thread, int(sig))
		}
	}
}

func (s *supervisor) handleBootstrap(hostPID int, proc *simulation.Process, thread *simulation.TracedThread, wstatus syscall.WaitStatus) {
	sig := wstatus.StopSignal()
	switch {
	case sig == syscall.SIGTRAP && int(wstatus)>>16 == 0:
		if proc.IsInit() {
			// not before this stop: the process has been started when its parent hears of it, but not yet made readable through /proc (a new image is not dumpable until its exec is done), and a listing that fails would count nothing as handed over
			s.recordHandedFiles(hostPID)
		}
		regs, err := s.ptraceGetRegs(hostPID)
		if err == nil {
			s.zeroAuxvSysinfoEhdr(hostPID, regs)
		}
		s.ptraceSetOptions(hostPID, ptraceOptions) //nolint:errcheck
		thread.BootstrapComplete = true
		thread.AwaitingPassthroughExit = false
		// Phase 1: PTRACE_SYSCALL (not PTRACE_SYSEMU) for bootstrap resume -- on Linux 6.6, PTRACE_SYSCALL from a PTRACE_SYSEMU stop does not execute the syscall; PTRACE_SYSCALL throughout avoids the mixed-mode issue
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck

	case sig == syscall.SIGSTOP && int(wstatus)>>16 == 0:
		if thread.ChildTID != 0 {
			// CLONE_CHILD_SETTID: the kernel has stored the host TID by now
			if err := s.writeMem(hostPID, thread.ChildTID, tidBytes(proc.VirtualTID())); err != nil {
				slog.Debug("CLONE_CHILD_SETTID rewrite", "pid", hostPID, "err", err)
			}
			thread.ChildTID = 0
		}
		thread.BootstrapComplete = true
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck

	default: // coverage exception (timing): the first stop of a task that the supervisor traces is a trap or a stop, and a stop that is neither (a signal that reaches the task before its first trap, which a run has now and then, and no test can make) is one that is let go on, with a word of it
		slog.Warn("unexpected bootstrap stop", "pid", hostPID, "sig", sig)
		thread.BootstrapComplete = true
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck
	}
}

func (s *supervisor) handlePtraceEvent(ctx context.Context, hostPID int, proc *simulation.Process, thread *simulation.TracedThread, wstatus syscall.WaitStatus, event int) {
	switch event {
	case unix.PTRACE_EVENT_FORK, unix.PTRACE_EVENT_CLONE, unix.PTRACE_EVENT_VFORK:
		s.handleForkClone(ctx, hostPID, proc, thread)

	case unix.PTRACE_EVENT_EXEC:
		// the message is the caller's previous thread ID, which differs when a non-leader thread execs
		if former, err := s.ptraceGetEventMsg(hostPID); err == nil && int(former) != hostPID && former != 0 {
			s.adoptExecThread(hostPID, int(former), thread)
		}
		regs, err := s.ptraceGetRegs(hostPID)
		if err == nil {
			s.zeroAuxvSysinfoEhdr(hostPID, regs)
		}
		// NB: AwaitingPassthroughExit is deliberately NOT cleared: the execve's exit stop still arrives and must pair with its entry, or every later stop on this thread is entry/exit-swapped
		clearPending(thread)        // the old image, and any buffers in it, are gone
		thread.CompatRobustList = 0 // and its robust list
		s.pendingForkVirtualPID.Delete(hostPID)
		s.detachArena(hostPID)
		s.needsSetup.Store(hostPID, struct{}{})
		proc.SetHasExeced(true)
		s.execFDs(hostPID, proc)
		image := thread.Exec
		thread.Exec = simulation.PendingExec{}
		s.applyExecTransition(proc, image.Path, false) // SUID/SGID fakeroot credential transition
		proc.SetExe(image.Exe)
		if image.Comm != "" {
			s.comms.Store(hostPID, image.Comm)
		}
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck

	case unix.PTRACE_EVENT_EXIT:
		if proc.Leader() != proc { // a thread: its joiner is woken as the kernel goes on from here, before any other report of the end, so that this is where it is known in the order that the guest can see it (a process is told of by its report, see dispatchStop)
			proc.MarkEnded()
		}
		s.releaseRobustOnExit(hostPID, proc, thread)
		// A task that is killed while the supervisor is dealing with one stop goes on to its exit event without waiting to be resumed, and the resume of that stop then resumes this one: the resume here would be of whatever stop comes next, and where a thread that execs has killed the leader and taken its ID, that is the thread's, at the stop of its exec event, which it then runs on from before the supervisor has dealt with it (the exec event's message was ESRCH, the stops after it were out of step, and a thread ran on with the registers of a call that the supervisor had set for another: TestExecFromThread, now and then).  So this resumes the task only if it is, just now, in the stop of an exit event.
		if info, err := s.ptraceGetSiginfo(hostPID); errors.Is(err, syscall.ESRCH) || err == nil && int(info.Code)>>8 != unix.PTRACE_EVENT_EXIT {
			slog.Debug("not resuming a task that is not at its exit event", "pid", hostPID, "err", err)
			return
		}
		s.ptraceCont(hostPID, 0) //nolint:errcheck

	case unix.PTRACE_EVENT_VFORK_DONE:
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck

	default:
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck
	}
}

func (s *supervisor) handleSyscallStop(ctx context.Context, hostPID int, proc *simulation.Process, thread *simulation.TracedThread) {
	if thread.AwaitingPassthroughExit {
		thread.AwaitingPassthroughExit = false
		s.handleSyscallExit(hostPID, proc, thread)
		return
	}
	s.handleSyscallEntry(ctx, hostPID, proc, thread)
}

func (s *supervisor) handleSyscallEntry(ctx context.Context, hostPID int, proc *simulation.Process, thread *simulation.TracedThread) {
	regs, info, err := s.ptraceEntry(hostPID)
	switch {
	case errors.Is(err, syscall.ESRCH):
		// process may have exited before we could read registers (benign race)
		slog.Debug("stopped task gone at entry", "pid", hostPID, "err", err)
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck
		return
	case err != nil:
		// a syscall the supervisor cannot read must not run: left stopped, the task dies with the tracer
		select {
		case s.fatalCh <- fmt.Errorf("cannot read a guest syscall (PTRACE_GETREGS, PTRACE_GET_SYSCALL_INFO: Linux 5.3 or later): %w", err):
		default:
		}
		return
	}

	known := entryABI(regs, info.arch)
	thread.ABI = uint8(regs.abi)
	if thread.HasRestartArg {
		// the call is running again after an interrupt that no signal stop came of (the signal was taken by another thread): the kernel loaded its first argument from its own copy, which holds what the supervisor rewrote it to
		*regs.arg(thread.RestartArg.Index) = thread.RestartArg.Value
		thread.HasRestartArg = false
	}
	if s.injectionEntry(hostPID, thread) {
		return
	}
	s.endWindow(hostPID, thread)
	if s.resumeReplay(hostPID, thread) {
		return
	}
	if !known {
		s.refuseForeignABI(hostPID, proc, thread, regs, info.arch)
		return
	}
	regs.setNr(uint64(syscallNumber(regs.nr()))) // everything downstream sees the number the kernel will

	// a new image is set up in place of its first syscall, which then runs again
	if s.startSetup(hostPID, proc, thread, regs) {
		return
	}
	nr, ok := regs.call()
	if !ok {
		slog.Log(ctx, noRowLevel(syscallNumber(regs.nr())), "refused a call of a 32-bit program that the supervisor has no table row for", "pid", proc.VirtualPID(), "nr", syscallNumber(regs.nr()), "comm", taskName(hostPID))
		s.refuseEntry(hostPID, thread, regs)
		return
	}

	args := [6]uintptr{
		uintptr(*regs.arg(0)), uintptr(*regs.arg(1)), uintptr(*regs.arg(2)),
		uintptr(*regs.arg(3)), uintptr(*regs.arg(4)), uintptr(*regs.arg(5)),
	}

	rmem := func(addr uintptr, buf []byte) error { return s.readMem(hostPID, addr, buf) }
	wmem := func(addr uintptr, buf []byte) error { return s.writeMem(hostPID, addr, buf) }

	sctx := simulation.SyscallCtx{
		Ctx:        ctx,
		Sim:        s.sim,
		Process:    proc,
		Thread:     thread,
		HostPID:    hostPID,
		VirtualPID: proc.VirtualPID(),
		Nr:         nr,
		Args:       args,
		ReadMem:    rmem,
		WriteMem:   wmem,
	}

	s.dispatchSyscall(&sctx, regs)

	if sctx.Unknown {
		s.logUnknownSyscall(&sctx)
	}

	// calls the handler has asked to have run before the syscall, which then runs again as it left it
	if s.startInjection(hostPID, thread, regs) {
		return
	}

	// write back any register changes (ORIG_RAX redirect, etc)
	if err := s.ptraceSetRegs(hostPID, regs); err != nil && err != syscall.ESRCH { // ESRCH: killed while stopped
		slog.Error("PTRACE_SETREGS at entry", "pid", hostPID, "err", err)
	}
	thread.AwaitingPassthroughExit = true
	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
}

func (s *supervisor) handleSyscallExit(hostPID int, proc *simulation.Process, thread *simulation.TracedThread) {
	if s.injectionExit(hostPID) {
		return
	}
	s.endWindow(hostPID, thread)

	regs, err := s.ptraceGetRegs(hostPID)
	if err != nil {
		// process may have exited before we could read registers (benign race); the pending state must not leak into a later syscall
		clearPending(thread)
		s.pendingForkVirtualPID.Delete(hostPID)
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck
		return
	}
	regs.abi = abi(thread.ABI)
	if s.retryExec(hostPID, thread, regs) {
		return
	}
	dirty := s.restoreRewrites(hostPID, thread, regs)
	s.finishVFSExit(hostPID, proc, thread, regs)

	if wait := thread.PendingWait; wait != nil {
		thread.PendingWait = nil
		s.finishWait(hostPID, s.sim.RootPIDNS, wait, regs)
		dirty = true
	}

	if addr := thread.PendingSiginfo; addr != 0 {
		thread.PendingSiginfo = 0
		if int64(regs.result()) > 0 { // the signal number collected
			s.translateCollected(hostPID, proc, addr, regs.abi)
		}
	}

	if pending := thread.PendingPID; pending != nil {
		thread.PendingPID = nil
		s.finishPID(hostPID, s.sim.RootPIDNS, pending, regs)
		dirty = true
	}

	if addr := thread.PendingSentOne; addr != 0 {
		thread.PendingSentOne = 0
		s.finishSentOne(hostPID, addr, regs)
		dirty = true
	}

	if addrs := thread.PendingRecv; addrs != nil {
		thread.PendingRecv = nil
		s.finishRecv(hostPID, proc, addrs, regs)
		dirty = true
	}

	thread.CloneNewUTS = false // the event of a clone that made a task was before this
	if flags := thread.PendingUnshare; flags != 0 {
		thread.PendingUnshare = 0
		if regs.result() == 0 {
			s.sim.Unshare(proc, flags)
		}
	}

	// rewrite fork/clone RAX from host child ID to virtual child ID
	if vidAny, ok := s.pendingForkVirtualPID.LoadAndDelete(hostPID); ok && int64(regs.result()) > 0 {
		regs.setResult(uint64(vidAny.(simulation.VirtualPID)))
		dirty = true
	}

	// apply pending supervisor-computed return value (intercepted syscalls)
	if thread.HasPendingRaxRewrite {
		thread.HasPendingRaxRewrite = false
		// write any pending guest memory (prctl PR_GET_PDEATHSIG, getrlimit, etc) -- if the write fails, the guest must see EFAULT, not the cached success value from a write that never landed
		for _, w := range thread.PendingWrites {
			if werr := s.writeMem(hostPID, w.Addr, w.Data); werr != nil {
				slog.Debug("writeMem at syscall exit", "pid", hostPID, "err", werr)
				thread.PendingRax = negErrno(syscall.EFAULT)
				break
			}
		}
		thread.PendingWrites = nil
		regs.setResult(thread.PendingRax)
		dirty = true
	}

	// an execve that failed has left the descriptor of its program in the guest: close it before the guest sees the failure
	if s.closeProgramFD(hostPID, thread, regs) {
		return
	}

	if dirty {
		if err := s.ptraceSetRegs(hostPID, regs); err != nil {
			slog.Error("PTRACE_SETREGS at exit", "pid", hostPID, "err", err)
		}
	}
	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
}

// finishVFSExit applies the exit-stop bookkeeping of open (recording the new descriptor) and of dup(2).
func (s *supervisor) finishVFSExit(hostPID int, proc *simulation.Process, thread *simulation.TracedThread, regs *ptraceRegs) {
	if f := thread.OnExit; f != nil {
		thread.OnExit = nil
		f(int64(regs.result()))
	}
	if thread.PendingOpenRecord {
		result := int64(regs.result())
		if thread.HasPendingRaxRewrite { // an open the supervisor served itself: the descriptor it gave the guest is the result
			result = int64(thread.PendingRax)
		}
		if result >= 0 {
			fd := simulation.VirtualFD(int32(result))
			if old, replaced := proc.GetFD(fd); replaced {
				s.sim.ReleaseEntry(old) // closed without the supervisor seeing
			}
			entry := simulation.NewPassthroughFDEntry(fd, thread.PendingOpenVFSPath, thread.PendingOpenDirCursor)
			entry.Hold, thread.PendingOpenHold = thread.PendingOpenHold, nil // the descriptor has it now
			entry.UTS, thread.PendingOpenUTS = thread.PendingOpenUTS, nil
			entry.PathOnly = thread.PendingOpenPathOnly
			proc.SetFD(fd, entry)
		} else {
			s.sim.ReleaseDirCursor(thread.PendingOpenDirCursor)
		}
		thread.ClearPendingOpenState()
	}

	// the size of a file of an in-memory tree that the guest wrote through its descriptor is the tree's to know
	if hold := thread.MemSyncHold; hold != nil {
		hold.Handle().Info() //nolint:errcheck // asking is what brings the tree up to date; it is closed, or it is not
		thread.MemSyncHold = nil
	}

	// every duplication returns the new descriptor
	if thread.PendingDupIsNew {
		thread.PendingDupIsNew = false
		if int64(regs.result()) >= 0 {
			s.sim.CopyFD(proc, thread.PendingDupSrc, simulation.VirtualFD(int32(regs.result())))
		}
		thread.PendingDupSrc = 0
	}
}

// handlePlainSIGTRAP delivers a SIGTRAP that stops a guest, whatever its si_code: every one is the guest's own.  Ptrace's own traps arrive as event stops and syscall stops (PTRACE_O_TRACESYSGOOD), and the initial exec's is consumed at startup, so what reaches here is a breakpoint the guest executed (int3 is SI_KERNEL, not TRAP_BRKPT), a hardware trap, or a signal sent to it: kill is SI_USER, but tgkill is SI_TKILL, and sigqueue SI_QUEUE, so `raise(SIGTRAP)` never arrived when only SI_USER, TRAP_BRKPT, and TRAP_TRACE were let through.
func (s *supervisor) handlePlainSIGTRAP(hostPID int, proc *simulation.Process, thread *simulation.TracedThread) {
	s.handleSignalDelivery(hostPID, proc, thread, int(syscall.SIGTRAP))
}

func (s *supervisor) handleSignalDelivery(hostPID int, proc *simulation.Process, thread *simulation.TracedThread, sig int) {
	s.restoreRestartArg(hostPID, thread)
	handler := proc.SigHandler(sig)
	if handler == simulation.SigIgn { // coverage exception: SigHandler answers SigDFL for every signal until rt_sigaction is tracked, so no signal is one that the guest ignores
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck
	} else {
		s.translateSender(hostPID, proc, syscall.Signal(sig))
		s.ptraceSyscall(hostPID, sig) //nolint:errcheck
	}
}

func (s *supervisor) logUnknownSyscall(sctx *simulation.SyscallCtx) {
	switch s.sim.UnknownSyscall {
	case simulation.UnknownSyscallPassthroughLog, simulation.UnknownSyscallEnosysLog:
		slog.WarnContext(sctx.Ctx, "unknown syscall", "nr", sctx.Nr, "abi", abi(sctx.Thread.ABI), "pid", sctx.VirtualPID, "comm", taskName(sctx.HostPID), "args", sctx.Args)
	}
}

// taskName returns the name the kernel has for a task, or "" for one that is gone.
func taskName(hostTID int) string {
	// ISOLATION: read of the host's /proc for one task.
	// Checked against: the supervisor file access rule -- the path is built from the ID of a stopped tracee, not from guest input.
	// Safe because: nothing is modified, and what is read, a name the guest may choose, goes only to the log.
	data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", hostTID))
	return strings.TrimSuffix(string(data), "\n")
}

// intercept sets up exit-stop RAX rewrite to val; redirects ORIG_RAX to getpid.
func (s *supervisor) intercept(thread *simulation.TracedThread, regs *ptraceRegs, val uint64) {
	s.redirectHarmless(regs)
	thread.HasPendingRaxRewrite = true
	thread.PendingRax = val
}

// redirectHarmless has the kernel run SYS_GETPID, a harmless no-op, instead of the actual syscall.
func (s *supervisor) redirectHarmless(regs *ptraceRegs) {
	regs.setSyscall(unix.SYS_GETPID)
}

// negErrno converts a syscall.Errno to the Linux RAX representation (-errno).
func negErrno(e syscall.Errno) uint64 { return uint64(-int64(e)) }

// ---- Syscall handlers -----------------------------------------------------

func (s *supervisor) handlePrctl(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	switch int(int32(ctx.Args[0])) {
	case unix.PR_SET_PDEATHSIG:
		// passthrough: the kernel validates and delivers it (a guest's parent is its kernel parent); the supervisor only remembers it
		if sig := ctx.Args[1]; sig <= signalMax {
			ctx.Process.SetPdeathsig(syscall.Signal(sig))
		}

	case unix.PR_GET_PDEATHSIG:
		buf := make([]byte, 4)
		binary.LittleEndian.PutUint32(buf, uint32(ctx.Process.Pdeathsig()))
		s.intercept(ctx.Thread, regs, 0)
		ctx.Thread.StageWrite(ctx.Args[1], buf)

	case unix.PR_SET_DUMPABLE:
		// virtual only: a really non-dumpable guest would lock the supervisor out of its memory
		if ctx.Args[1] > 1 {
			s.intercept(ctx.Thread, regs, negErrno(syscall.EINVAL))
			return
		}
		ctx.Process.SetDumpable(int(ctx.Args[1]))
		s.intercept(ctx.Thread, regs, 0)

	case unix.PR_GET_DUMPABLE:
		s.intercept(ctx.Thread, regs, uint64(ctx.Process.Dumpable()))

	case unix.PR_SET_CHILD_SUBREAPER:
		ctx.Process.SetSubreaper(ctx.Args[1] != 0)
		// the initial process must stay the kernel's subreaper whatever it declares; others pass through
		if ctx.Process.IsInit() && !ctx.Sim.RootPIDNS.Identity() {
			s.intercept(ctx.Thread, regs, 0)
		}

	case unix.PR_GET_CHILD_SUBREAPER:
		var v uint32
		if ctx.Process.Subreaper() {
			v = 1
		}
		s.intercept(ctx.Thread, regs, 0)
		ctx.Thread.StageWrite(ctx.Args[1], binary.LittleEndian.AppendUint32(nil, v))

	case unix.PR_CAPBSET_READ, unix.PR_CAPBSET_DROP:
		s.handleCapbset(ctx, regs, int(int32(ctx.Args[0])))

	case unix.PR_GET_KEEPCAPS, unix.PR_SET_KEEPCAPS, unix.PR_GET_SECUREBITS, unix.PR_SET_SECUREBITS, unix.PR_CAP_AMBIENT, unix.PR_GET_NO_NEW_PRIVS, unix.PR_SET_NO_NEW_PRIVS:
		s.handleCapPrctl(ctx, regs, int(int32(ctx.Args[0])))

	default:
		// other prctl operations: passthrough
	}
}

// madvise advice values that inject memory errors (not in x/sys/unix)
const (
	madvHWPoison    = 100
	madvSoftOffline = 101
)

const allNSFlagsExceptUser = unix.CLONE_NEWPID | unix.CLONE_NEWNS | unix.CLONE_NEWNET |
	unix.CLONE_NEWUTS | unix.CLONE_NEWIPC | unix.CLONE_NEWCGROUP

func (s *supervisor) handleClone(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	flags := ctx.Args[0]
	if flags&unix.CLONE_NEWUSER != 0 {
		s.redirectHarmless(regs)
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = negErrno(syscall.EINVAL)
		return
	}
	if flags&(allNSFlagsExceptUser&^unix.CLONE_NEWUTS) != 0 {
		s.redirectHarmless(regs)
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = negErrno(syscall.ENOSYS)
		return
	}
	kernelFlags := flags
	if flags&unix.CLONE_NEWUTS != 0 {
		if s.refuseNewUTS(ctx, regs) {
			return
		}
		// the namespace is the simulation's, made for the child at the event of its creation (which reads the flags from the registers, where this has taken it out)
		kernelFlags &^= unix.CLONE_NEWUTS
		ctx.Thread.CloneNewUTS = true
	}
	// CLONE_UNTRACED is the one flag that keeps the kernel from attaching the child to its parent's tracer, which would leave the child entirely unsupervised: it would see host PIDs and reach the real kernel, and outlive the simulation.  The kernel offers it so that a tracee can start a task its tracer does not see; here that is exactly what the supervisor must not allow, so the child is created without it.  The guest's own flags are put back at the exit stop.  (CLONE_PTRACE can only add tracing, which the supervisor does anyway.)
	kernelFlags &^= unix.CLONE_UNTRACED
	if kernelFlags != flags {
		setArg(ctx.Thread, regs, 0, uint64(kernelFlags))
	}
	// otherwise passthrough (PTRACE_EVENT_CLONE will handle child setup)
}
