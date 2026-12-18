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
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/values-conflict/simulacra/pkg/seccomp"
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

	needsSetup sync.Map // tasks whose new image awaits setup -- key: host TID (int)
	injections sync.Map // setup in progress -- key: host TID (int); value: *injection
	arenas     sync.Map // scratch memory of each task's image -- key: host TID (int); value: *scratchArena
	comms      sync.Map // task names awaiting a new image's setup -- key: host TID (int); value: string
	handed     sync.Map // files the initial process was given for writing -- key: fileID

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

// reverseLookupCWD maps the supervisor's host cwd to a virtual path per the DESIGN.md "Working directory" reverse-lookup algorithm: for every non-overlay bind mount whose Source is a path-prefix of hostCWD, the candidate is Destination + (hostCwd - Source).  The longest Source prefix wins; among equal-length prefixes the most recently declared mount wins; the implicit src=/,dst=/ passthrough base always matches as a last resort (hostCwd unchanged).  Only non-overlay mounts participate -- an overlay's Source is a separate upper directory, not a mapping of host paths.
func (s *supervisor) reverseLookupCWD(hostCWD string) string {
	candidate := hostCWD // the implicit base (src=/, dst=/)
	bestLen := 1         // len("/")
	for i := range s.sim.Mounts {
		m := &s.sim.Mounts[i]
		if m.Type != "bind" || m.Overlay {
			continue
		}
		if m.Source == hostCWD || strings.HasPrefix(hostCWD, m.Source+"/") {
			// >= so that an equal-length later declaration beats an earlier one (and beats the implicit base on an explicit src=/)
			if len(m.Source) >= bestLen {
				candidate = m.Destination + strings.TrimPrefix(hostCWD, m.Source)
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
	if err := startWithUmask(cmd, s.guestUmask); err != nil {
		startErrCh <- err
		return
	}
	hostPID := cmd.Process.Pid
	cmd = nil //nolint:ineffassign
	s.recordHandedFiles(hostPID)

	vpid, err := s.sim.RootPIDNS.Assign(hostPID)
	if err != nil {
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
	}
	proc := simulation.NewProcess(hostPID, hostPID, vpid, s.sim.RootPIDNS, initRlimits, initCreds)
	proc.SetCWD(virtualCWD)
	proc.SetExe(image.exec.Exe)
	s.applyExecTransition(proc, image.exec.Path) // the initial program's SUID/SGID bits count like any other's
	if image.exec.Comm != "" {
		s.comms.Store(hostPID, image.exec.Comm)
	}
	s.sim.AddProcess(hostPID, proc)

	eventCh := make(chan ptraceEvent, 1024)
	doneC := make(chan struct{})
	s.dispatchCh.Store(hostPID, eventCh)
	s.doneCh.Store(hostPID, doneC)

	s.initHostPID = hostPID
	s.wantSubreaper = !s.sim.RootPIDNS.Identity() // under --pid=host the guest keeps the host's reaping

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
		if err := unix.Prlimit(hostPID, unix.RLIMIT_NOFILE, &limits[unix.RLIMIT_NOFILE], nil); err != nil {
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
	e := ptraceEvent(ev)
	eventChAny, ok1 := s.dispatchCh.Load(ev.pid)
	doneChAny, ok2 := s.doneCh.Load(ev.pid)
	if !ok1 || !ok2 {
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
		}
	}
}

// watchdogCheckStalled scans all live B_pid goroutines for a stall (a
// non-empty dispatchCh whose owning thread hasn't processed an event in
// over 1 second) and, if found, reports it via fatalCh.  Returns true if a
// stall was found.  Split out from watchdog so the detection logic is
// directly unit-testable without waiting on the real ticker.
func (s *supervisor) watchdogCheckStalled() bool {
	now := time.Now().UnixMilli()
	stalled := false
	s.dispatchCh.Range(func(key, val any) bool {
		pid := key.(int)
		ch := val.(chan ptraceEvent)
		if len(ch) == 0 {
			return true
		}
		proc, ok := s.sim.LoadProcess(pid)
		if !ok {
			return true
		}
		ts := proc.Thread().WatchdogTs.Load()
		if ts == 0 {
			return true
		}
		if now-ts > 1000 {
			slog.Error("watchdog: B_pid stalled", "pid", pid)
			err := fmt.Errorf("%w: pid %d", simulation.ErrWatchdogStalled, pid)
			select {
			case s.fatalCh <- err:
			default:
			}
			stalled = true
			return false
		}
		return true
	})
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
		case <-doneC:
			return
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

	default:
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
		clearPending(thread) // the old image, and any buffers in it, are gone
		s.pendingForkVirtualPID.Delete(hostPID)
		s.detachArena(hostPID)
		s.needsSetup.Store(hostPID, struct{}{})
		proc.SetHasExeced(true)
		s.execFDs(hostPID, proc)
		image := thread.Exec
		thread.Exec = simulation.PendingExec{}
		s.applyExecTransition(proc, image.Path) // SUID/SGID fakeroot credential transition
		proc.SetExe(image.Exe)
		if image.Comm != "" {
			s.comms.Store(hostPID, image.Comm)
		}
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck

	case unix.PTRACE_EVENT_EXIT:
		s.releaseRobustOnExit(hostPID, proc)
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
		slog.Warn("refused a call of a 32-bit program that the supervisor has no table row for", "pid", proc.VirtualPID(), "nr", syscallNumber(regs.nr()), "comm", taskName(hostPID))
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

	regs, err := s.ptraceGetRegs(hostPID)
	if err != nil {
		// process may have exited before we could read registers (benign race); the pending state must not leak into a later syscall
		clearPending(thread)
		s.pendingForkVirtualPID.Delete(hostPID)
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck
		return
	}
	regs.abi = abi(thread.ABI)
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
			s.translateCollected(hostPID, proc, addr)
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

	if dirty {
		if err := s.ptraceSetRegs(hostPID, regs); err != nil {
			slog.Error("PTRACE_SETREGS at exit", "pid", hostPID, "err", err)
		}
	}
	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
}

// finishVFSExit applies the exit-stop bookkeeping of open (recording the new descriptor) and of dup(2).
func (s *supervisor) finishVFSExit(hostPID int, proc *simulation.Process, thread *simulation.TracedThread, regs *ptraceRegs) {
	if thread.PendingOpenRecord {
		if int64(regs.result()) >= 0 {
			fd := simulation.VirtualFD(int32(regs.result()))
			if old, replaced := proc.GetFD(fd); replaced {
				s.sim.ReleaseDirCursor(old.DirCursorKey) // closed without the supervisor seeing
			}
			proc.SetFD(fd, simulation.NewPassthroughFDEntry(fd, thread.PendingOpenVFSPath, thread.PendingOpenDirCursor))
		} else {
			s.sim.ReleaseDirCursor(thread.PendingOpenDirCursor)
		}
		thread.ClearPendingOpenState()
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
	if handler == simulation.SigIgn {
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

// ---- Syscall dispatcher ---------------------------------------------------
//
// for intercepted syscalls, the pattern is:
// 1. execute any supervisor-side effects (translate PIDs, store state)
// 2. redirect ORIG_RAX to SYS_GETPID (harmless) when the real syscall must NOT execute (kill, clone with namespace flags, etc)
// 3. set thread.HasPendingRaxRewrite = true and thread.PendingRax = result so handleSyscallExit overwrites RAX at the exit stop
// 4. for truly unknown syscalls: ctx.Unknown = true (logged by caller)
//
// Phase 1 never uses PTRACE_SYSEMU after the bootstrap resume, so all intercepted syscalls incur two stops (entry + exit).

func (s *supervisor) dispatchSyscall(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	if s.guardScratch(ctx, regs) {
		return
	}
	if regs.abi != abiNative {
		s.dispatchNarrow(ctx, regs)
		return
	}
	switch ctx.Nr {
	case unix.SYS_GETPID, unix.SYS_GETPPID, unix.SYS_GETTID:
		s.handleOwnIDs(ctx, regs)

	case unix.SYS_SET_TID_ADDRESS:
		// Passthrough (let kernel register clear_child_tid), then rewrite RAX to virtualTID at exit -- we reuse HasPendingRaxRewrite for this
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = uint64(ctx.Process.VirtualTID())

	case unix.SYS_PRCTL:
		s.handlePrctl(ctx, regs)

	case unix.SYS_KILL:
		s.handleKill(ctx, regs)

	case unix.SYS_RT_SIGTIMEDWAIT:
		ctx.Thread.PendingSiginfo = ctx.Args[1] // collected signals never reach a delivery stop

	case unix.SYS_CAPGET, unix.SYS_CAPSET:
		s.handleCapability(ctx, regs)

	case unix.SYS_SENDMSG, unix.SYS_SENDMMSG:
		if s.handleSend(ctx, regs) {
			s.handleSendHeader(ctx, regs)
		}

	case unix.SYS_CONNECT:
		s.handleAddress(ctx, regs, 1, false)

	case unix.SYS_BIND:
		s.handleAddress(ctx, regs, 1, true)

	case unix.SYS_SENDTO:
		s.handleAddress(ctx, regs, 4, false)

	case unix.SYS_RECVMSG, unix.SYS_RECVMMSG:
		s.handleRecv(ctx)

	case unix.SYS_FUTEX:
		// priority-inheritance lock words hold virtual TIDs, which the kernel would resolve as host threads: report the operations as unsupported (the C library then refuses to create such mutexes)
		if !ctx.Sim.RootPIDNS.Identity() && seccomp.IsPriorityInheritanceFutex(ctx.Args) {
			s.intercept(ctx.Thread, regs, negErrno(syscall.ENOSYS))
		}

	case unix.SYS_GETPRIORITY, unix.SYS_SETPRIORITY:
		s.handlePriority(ctx, regs, prioSelectors)

	case unix.SYS_IOPRIO_GET, unix.SYS_IOPRIO_SET:
		s.handlePriority(ctx, regs, ioprioSelectors)

	case sysGetpgrp, unix.SYS_SETSID:
		ctx.Thread.PendingPID = &simulation.PendingPID{Group: true}

	case unix.SYS_GETPGID, unix.SYS_GETSID:
		s.translatePIDs(ctx, regs, firstArg)
		ctx.Thread.PendingPID = &simulation.PendingPID{Group: true}

	case unix.SYS_TIMER_CREATE:
		s.handleTimerCreate(ctx, regs)

	case unix.SYS_PERF_EVENT_OPEN:
		// pid -1 with a CPU watches every process on it, the host's included; with PERF_FLAG_PID_CGROUP the "PID" is a file descriptor for a cgroup, which is the host's.  Neither names a task, so no translation can confine them
		if int32(ctx.Args[1]) == -1 || ctx.Args[4]&unix.PERF_FLAG_PID_CGROUP != 0 {
			s.intercept(ctx.Thread, regs, negErrno(syscall.EACCES))
			break
		}
		s.translatePIDs(ctx, regs, pidSyscalls[ctx.Nr])

	case unix.SYS_MADVISE:
		// MADV_HWPOISON and MADV_SOFT_OFFLINE inject memory errors into whatever page they name, a host page, and need only the supervisor's CAP_SYS_ADMIN to work: the guest's own would be virtual
		if advice := int32(ctx.Args[2]); advice == madvHWPoison || advice == madvSoftOffline {
			s.intercept(ctx.Thread, regs, negErrno(syscall.EPERM))
		}

	case unix.SYS_PIDFD_GETFD:
		s.intercept(ctx.Thread, regs, negErrno(syscall.EPERM)) // needs fd injection (Phase 8)

	case unix.SYS_IO_URING_SETUP:
		s.intercept(ctx.Thread, regs, negErrno(syscall.ENOSYS)) // a ring does its I/O where no syscall stop sees it

	case unix.SYS_WAIT4, unix.SYS_WAITID:
		s.handleWait(ctx, regs)

	case unix.SYS_CLONE:
		s.handleClone(ctx, regs)

	case unix.SYS_UNSHARE:
		s.handleUnshare(ctx, regs)

	case unix.SYS_SETNS:
		s.handleSetns(ctx, regs)

	case unix.SYS_CLONE3:
		s.redirectHarmless(regs)
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = negErrno(syscall.ENOSYS)

	case unix.SYS_GETRLIMIT:
		s.handleGetrlimit(ctx, regs)

	case unix.SYS_SETRLIMIT:
		s.handleSetrlimit(ctx, regs)

	case unix.SYS_PRLIMIT64:
		s.handlePrlimit64(ctx, regs)

	// VFS read-side (phase 2): fakeroot IDs, stat synthesis, openat/getdents/readlink/execve
	case unix.SYS_GETUID, unix.SYS_GETEUID, unix.SYS_GETGID, unix.SYS_GETEGID:
		s.handleGetID(ctx, regs)

	case unix.SYS_GETRESUID, unix.SYS_GETRESGID:
		s.handleGetres(ctx, regs)

	case unix.SYS_GETGROUPS:
		s.handleGetgroups(ctx, regs)

	case unix.SYS_SETUID, unix.SYS_SETGID, unix.SYS_SETREUID, unix.SYS_SETREGID,
		unix.SYS_SETRESUID, unix.SYS_SETRESGID, unix.SYS_SETFSUID, unix.SYS_SETFSGID:
		s.handleSetID(ctx, regs)

	case unix.SYS_SETGROUPS:
		s.handleSetgroups(ctx, regs)

	case unix.SYS_NEWFSTATAT, unix.SYS_STATX:
		if ctx.Nr == unix.SYS_NEWFSTATAT {
			s.handleNewfstatat(ctx, regs)
		} else {
			s.handleStatx(ctx, regs)
		}

	case sysStat, sysLstat:
		s.handleStatLegacy(ctx, regs)

	case unix.SYS_FSTAT:
		s.handleFstat(ctx, regs)

	case sysReadlink, unix.SYS_READLINKAT:
		s.handleReadlink(ctx, regs)

	case sysOpen:
		s.handleOpen(ctx, regs)

	case unix.SYS_OPENAT:
		s.handleOpenat(ctx, regs)

	case unix.SYS_OPENAT2:
		s.handleOpenat2(ctx, regs)

	case unix.SYS_GETDENTS64, sysGetdents:
		s.handleGetdents(ctx, regs)

	case unix.SYS_LSEEK:
		s.handleLseek(ctx, regs)

	case unix.SYS_EXECVE, unix.SYS_EXECVEAT:
		s.releaseRobustOnExec(ctx)
		s.handleExecve(ctx, regs)

	case sysCreat:
		s.serveOpen(ctx, regs, atFDCWD, 0, unix.O_CREAT|unix.O_WRONLY|unix.O_TRUNC)

	case unix.SYS_CLOSE:
		s.handleClose(ctx)

	case unix.SYS_CLOSE_RANGE:
		s.handleCloseRange(ctx)

	case unix.SYS_DUP, sysDup2, unix.SYS_DUP3:
		s.handleDup(ctx)

	case unix.SYS_FCNTL:
		s.handleFcntl(ctx, regs)

	case unix.SYS_STATFS:
		s.substituteHostPath(ctx, regs, atFDCWD, 0, true, false)

	case unix.SYS_INOTIFY_ADD_WATCH:
		s.substituteHostPath(ctx, regs, atFDCWD, 1, ctx.Args[2]&unix.IN_DONT_FOLLOW == 0, false)

	case unix.SYS_IOCTL:
		s.handleIoctl(ctx, regs)

	case unix.SYS_MMAP:
		s.handleMmap(ctx, regs)

	case sysAccess, unix.SYS_FACCESSAT, unix.SYS_FACCESSAT2:
		s.handleAccess(ctx, regs)

	case unix.SYS_CHDIR, unix.SYS_FCHDIR:
		s.handleChdir(ctx, regs)

	case unix.SYS_GETCWD:
		s.handleGetcwd(ctx, regs)

	default:
		if m, ok := mutations[ctx.Nr]; ok {
			s.handleMutation(ctx, regs, m) // phase 2: read-only VFS
			break
		}
		if errno, ok := refused[ctx.Nr]; ok {
			s.intercept(ctx.Thread, regs, negErrno(errno))
			break
		}
		if s.handleXattr(ctx, regs) {
			break
		}
		if which, ok := pidSyscalls[ctx.Nr]; ok {
			s.translatePIDs(ctx, regs, which)
			break
		}
		if seccomp.Allowed(ctx.Nr, ctx.Args) {
			break // explicitly classified as passthrough: not subject to the unknown-syscall policy
		}
		s.unclassified(ctx, regs)
	}
}

// unclassified applies the unknown-syscall policy to a call that nothing classifies: passed through, or failed ENOSYS, and logged by the caller.
func (s *supervisor) unclassified(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	ctx.Unknown = true
	switch s.sim.UnknownSyscall {
	case simulation.UnknownSyscallEnosys, simulation.UnknownSyscallEnosysLog:
		s.redirectHarmless(regs)
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = negErrno(syscall.ENOSYS)
	}
}

// handleOwnIDs answers what a task knows of itself: its process, parent, and thread IDs are the virtual ones.  It reads nothing of the guest's memory, so it serves every ABI.
func (s *supervisor) handleOwnIDs(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	switch ctx.Nr {
	case unix.SYS_GETPID:
		s.intercept(ctx.Thread, regs, uint64(ctx.Process.VirtualPID()))
	case unix.SYS_GETPPID:
		if !ctx.Sim.RootPIDNS.Identity() { // under --pid=host the kernel's answer is the right one
			s.intercept(ctx.Thread, regs, uint64(ctx.Process.VirtualPPID()))
		}
	case unix.SYS_GETTID:
		s.intercept(ctx.Thread, regs, uint64(ctx.Process.VirtualTID()))
	}
}

// dispatchNarrow serves a call of the 32-bit ABI.  The handlers of dispatchSyscall read the guest's memory as the native ABI lays it out (its pointer width, its structures), so none serves a 32-bit call until it has been made to read through the ABI (Phase 2.75): until then the call is refused, and what is served is what needs no such handler.  What the native dispatcher leaves alone passes through here too, under the same policy.
func (s *supervisor) dispatchNarrow(ctx *simulation.SyscallCtx, regs *ptraceRegs) {
	switch ctx.Nr {
	case unix.SYS_GETPID, unix.SYS_GETPPID, unix.SYS_GETTID:
		s.handleOwnIDs(ctx, regs)
	case unix.SYS_READ, unix.SYS_WRITE:
		s.unclassified(ctx, regs) // no ABI classifies them yet
	default:
		if seccomp.Allowed(ctx.Nr, ctx.Args) {
			return
		}
		slog.Warn("refused a call of a 32-bit program that no handler of the supervisor reads the guest for yet", "pid", ctx.VirtualPID, "call", ctx.Nr, "comm", taskName(ctx.HostPID))
		s.redirectHarmless(regs)
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = negErrno(syscall.ENOSYS)
	}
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
	if flags&allNSFlagsExceptUser != 0 {
		s.redirectHarmless(regs)
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = negErrno(syscall.ENOSYS)
		return
	}
	// CLONE_UNTRACED is the one flag that keeps the kernel from attaching the child to its parent's tracer, which would leave the child entirely unsupervised: it would see host PIDs and reach the real kernel, and outlive the simulation.  The kernel offers it so that a tracee can start a task its tracer does not see; here that is exactly what the supervisor must not allow, so the child is created without it.  The guest's own flags are put back at the exit stop.  (CLONE_PTRACE can only add tracing, which the supervisor does anyway.)
	if flags&unix.CLONE_UNTRACED != 0 {
		setArg(ctx.Thread, regs, 0, uint64(flags&^unix.CLONE_UNTRACED))
	}
	// otherwise passthrough (PTRACE_EVENT_CLONE will handle child setup)
}
