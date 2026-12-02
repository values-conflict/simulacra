//go:build linux

// Package ptrace implements the PTRACE_SYSCALL-based syscall interception frontend for Linux.  All ptrace() calls are routed through a single OS-locked goroutine (T_ptrace) to satisfy the Linux ptrace threading constraint.
//
// Phase 1 model: PTRACE_SYSCALL is used for ALL resumes. Intercepted syscalls redirect ORIG_RAX to SYS_GETPID at the entry stop (making the kernel execute a harmless syscall), then rewrite RAX at the exit stop.  This avoids a Linux 6.6 kernel behaviour where PTRACE_SYSCALL from a PTRACE_SYSEMU stop does not execute the syscall: kernel/entry/common.c snapshots syscall_work before the stop and the SYSCALL_EMU bit in that snapshot is never cleared, so the syscall is unconditionally skipped regardless of how the tracer resumes.
package ptrace

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/values-conflict/simulacra/pkg/seccomp"
	"github.com/values-conflict/simulacra/pkg/simulation"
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
	waitCh      chan stop

	dispatchCh   sync.Map // int → chan ptraceEvent
	doneCh       sync.Map // int → chan struct{}
	pendingStops sync.Map // int → chan ptraceEvent (pre-birth)

	exitCode   int
	done       chan struct{} // closed when all guest processes have exited
	doneOnce   sync.Once
	runnerDone chan struct{} // closed when T_ptrace goroutine exits
	fatalCh    chan error    // receives at most one error: T_ptrace panic recovery or watchdog stall

	preRaiseRlimits [16]unix.Rlimit

	// pendingForkVirtualPID stores the virtual child PID at PTRACE_EVENT_CLONE so the parent's exit stop can rewrite RAX -- key: parentHostPID (int)
	pendingForkVirtualPID sync.Map

	// threadPIDs marks CLONE_THREAD child hostPIDs -- threads share the parent's virtualPID (no PID allocation) and do not affect ProcessCount on exit -- key: childHostPID (int); value: struct{}
	threadPIDs sync.Map
}

// Run forks and traces binary under the supervisor's ptrace control.  The context controls the simulation's lifetime: cancelling ctx sends SIGKILL to all guest processes via PTRACE_O_EXITKILL and causes Run to return.
func Run(ctx context.Context, sim *simulation.Simulation, preRaiseRlimits [16]unix.Rlimit, binary string, args []string) (int, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	s := &supervisor{
		sim:             sim,
		ptraceReqCh:     make(chan ptraceReq, 1024),
		waitCh:          make(chan stop, 256),
		done:            make(chan struct{}),
		runnerDone:      make(chan struct{}),
		fatalCh:         make(chan error, 1),
		preRaiseRlimits: preRaiseRlimits,
	}

	startErrCh := make(chan error, 1)
	go s.runTPtrace(ctx, binary, args, startErrCh)
	if err := <-startErrCh; err != nil {
		return 0, err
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
		return 0, fatalErr
	}
	return s.exitCode, nil
}

// runTPtrace is the OS-locked goroutine that owns all ptrace() calls.  When its goroutine exits (normally, via panic recovery, or via ctx cancellation), the locked OS thread terminates, triggering PTRACE_O_EXITKILL on all remaining guests -- see runtime.LockOSThread's documented behavior. Never calls os.Exit/syscall.Exit: this is library code and must not terminate a process that may be running unrelated work (e.g. other Simulations in the same test binary).
func (s *supervisor) runTPtrace(ctx context.Context, binary string, args []string, startErrCh chan<- error) {
	defer close(s.runnerDone)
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

	cmd := exec.Command(binary, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = s.sim.Environ
	if cmd.Env == nil {
		cmd.Env = []string{} // nil means empty, not "inherit supervisor environment"
	}
	if err := cmd.Start(); err != nil {
		startErrCh <- err
		return
	}
	hostPID := cmd.Process.Pid
	cmd = nil //nolint:ineffassign

	vpid, err := s.sim.RootPIDNS.AllocPID()
	if err != nil {
		slog.Error("PID allocation", "err", err)
		syscall.Kill(hostPID, syscall.SIGKILL) //nolint:errcheck
		startErrCh <- err
		return
	}

	initRlimits := &simulation.SharedRlimits{}
	initRlimits.Init(s.preRaiseRlimits)
	initCreds := &simulation.SharedCreds{
		VirtualRUID:  s.sim.VirtualUID,
		VirtualEUID:  s.sim.VirtualUID,
		VirtualSUID:  s.sim.VirtualUID,
		VirtualRGID:  s.sim.VirtualGID,
		VirtualEGID:  s.sim.VirtualGID,
		VirtualSGID:  s.sim.VirtualGID,
		VirtualFsUID: s.sim.VirtualUID,
		VirtualFsGID: s.sim.VirtualGID,
	}
	proc := simulation.NewProcess(hostPID, hostPID, vpid, s.sim.RootPIDNS, initRlimits, initCreds)
	s.sim.AddProcess(hostPID, proc)

	eventCh := make(chan ptraceEvent, 1024)
	doneC := make(chan struct{})
	s.dispatchCh.Store(hostPID, eventCh)
	s.doneCh.Store(hostPID, doneC)

	go s.waitCollect()
	go s.runBPid(ctx, hostPID, proc)
	go s.watchdog(ctx)

	close(startErrCh)

	for {
		select {
		case ev := <-s.waitCh:
			s.dispatchStop(ev)
		case req := <-s.ptraceReqCh:
			s.execPtraceReq(req)
		case <-s.done:
			return
		case <-ctx.Done():
			return
		}
	}
}

// execPtraceReq runs one ptrace request.  Must only be called from T_ptrace.
func (s *supervisor) execPtraceReq(req ptraceReq) {
	var err error
	if req.dataPtr != nil {
		// Convert to uintptr in call expression (Go Rule 4).
		_, _, e := unix.Syscall6(unix.SYS_PTRACE, req.op, uintptr(req.pid),
			req.addr, uintptr(req.dataPtr), 0, 0)
		if e != 0 {
			err = e
		}
	} else {
		err = rawPtrace(req.op, req.pid, req.addr, req.dataVal)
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

func (s *supervisor) sendPtraceReq(req ptraceReq) error {
	s.ptraceReqCh <- req
	return <-req.resultCh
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
func (s *supervisor) ptraceGetRegs(pid int) (*syscall.PtraceRegs, error) {
	regs := new(syscall.PtraceRegs)
	err := s.sendPtraceReq(ptraceReq{
		op: unix.PTRACE_GETREGS, pid: pid, dataPtr: unsafe.Pointer(regs),
		resultCh: make(chan error, 1),
	})
	return regs, err
}

func (s *supervisor) ptraceSetRegs(pid int, regs *syscall.PtraceRegs) error {
	return s.sendPtraceReq(ptraceReq{
		op: unix.PTRACE_SETREGS, pid: pid, dataPtr: unsafe.Pointer(regs),
		resultCh: make(chan error, 1),
	})
}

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

func (s *supervisor) waitCollect() {
	for {
		var wstatus syscall.WaitStatus
		var ru syscall.Rusage
		pid, err := syscall.Wait4(-1, &wstatus, syscall.WALL, &ru)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return
		}
		s.waitCh <- stop{pid, wstatus, ru}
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
		s.threadPIDs.Delete(hostPID)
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

	if !thread.BootstrapComplete {
		s.handleBootstrap(hostPID, proc, thread, wstatus)
		return
	}

	switch {
	case wstatus.Exited():
		s.handleWIFEXITED(hostPID, proc, thread, wstatus, ev.rusage)
	case wstatus.Signaled():
		s.handleWIFSIGNALED(hostPID, proc, thread, wstatus)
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
		thread.BootstrapComplete = true
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck

	default:
		slog.Warn("unexpected bootstrap stop", "pid", hostPID, "sig", sig)
		thread.BootstrapComplete = true
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck
	}
}

func (s *supervisor) handleWIFEXITED(hostPID int, proc *simulation.Process, thread *simulation.TracedThread, wstatus syscall.WaitStatus, rusage syscall.Rusage) {
	// CLONE_THREAD sibling exit: just mark done; no ProcessCount change, no SIGCHLD
	if _, isThread := s.threadPIDs.LoadAndDelete(hostPID); isThread {
		thread.SetExitRequested()
		return
	}

	exitCode := wstatus.ExitStatus()

	// deliver pdeathsig to children before removing this process
	if ps := proc.Pdeathsig(); ps != 0 {
		for _, child := range proc.Children() {
			syscall.Kill(child.HostTGID(), ps) //nolint:errcheck
		}
	}

	// synthesize SIGCHLD to the parent
	// - Phase 1 limitation: si_pid reflects the supervisor's hostPID, not the virtual child PID
	// - Phase 6 adds PTRACE_SETSIGINFO-based si_pid rewriting
	if parentTGID := proc.ParentHostTGID(); parentTGID != 0 {
		syscall.Kill(parentTGID, syscall.SIGCHLD) //nolint:errcheck
	}

	s.sim.RemoveProcess(hostPID, proc, rusage)
	if s.sim.ProcessCount() == 0 {
		thread.SetExitRequested()
		s.doneOnce.Do(func() {
			s.exitCode = exitCode
			close(s.done)
		})
	}
}

func (s *supervisor) handleWIFSIGNALED(hostPID int, proc *simulation.Process, thread *simulation.TracedThread, wstatus syscall.WaitStatus) {
	if _, isThread := s.threadPIDs.LoadAndDelete(hostPID); isThread {
		thread.SetExitRequested()
		return
	}
	sig := wstatus.Signal()
	s.sim.RemoveProcess(hostPID, proc, syscall.Rusage{})
	if s.sim.ProcessCount() == 0 {
		thread.SetExitRequested()
		s.doneOnce.Do(func() {
			s.exitCode = 128 + int(sig)
			close(s.done)
		})
	}
}

func (s *supervisor) handlePtraceEvent(ctx context.Context, hostPID int, proc *simulation.Process, thread *simulation.TracedThread, wstatus syscall.WaitStatus, event int) {
	switch event {
	case unix.PTRACE_EVENT_FORK, unix.PTRACE_EVENT_CLONE, unix.PTRACE_EVENT_VFORK:
		s.handleForkClone(ctx, hostPID, proc, thread, event)

	case unix.PTRACE_EVENT_EXEC:
		regs, err := s.ptraceGetRegs(hostPID)
		if err == nil {
			s.zeroAuxvSysinfoEhdr(hostPID, regs)
		}
		// NB: AwaitingPassthroughExit is deliberately NOT cleared: the execve's exit stop still arrives and must pair with its entry, or every later stop on this thread is entry/exit-swapped
		thread.HasPendingRaxRewrite = false
		proc.SetHasExeced(true)
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck

	case unix.PTRACE_EVENT_EXIT:
		s.ptraceCont(hostPID, 0) //nolint:errcheck

	case unix.PTRACE_EVENT_VFORK_DONE:
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck

	default:
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck
	}
}

func (s *supervisor) handleForkClone(ctx context.Context, parentHostPID int, proc *simulation.Process, thread *simulation.TracedThread, event int) {
	childHostPIDRaw, err := s.ptraceGetEventMsg(parentHostPID)
	if err != nil {
		slog.Error("PTRACE_GETEVENTMSG", "pid", parentHostPID, "err", err)
		s.ptraceSyscall(parentHostPID, 0) //nolint:errcheck
		return
	}
	childHostPID := int(childHostPIDRaw)

	// for PTRACE_EVENT_CLONE: check whether this is a new thread (CLONE_THREAD) or a new process -- threads share the parent's virtualPID and do NOT consume a PID counter slot or appear in the virtual PID namespace
	if event == unix.PTRACE_EVENT_CLONE {
		if regs, regErr := s.ptraceGetRegs(parentHostPID); regErr == nil {
			if regs.Rdi&unix.CLONE_THREAD != 0 {
				s.handleNewThread(ctx, parentHostPID, childHostPID, proc)
				return
			}
		}
	}

	vpid, err := s.sim.RootPIDNS.AllocPID()
	if err != nil {
		slog.Error("PID exhausted at fork", "err", err)
		s.ptraceSyscall(parentHostPID, 0) //nolint:errcheck
		return
	}

	childProc := simulation.NewChildProcess(childHostPID, proc, vpid)
	s.sim.AddProcess(childHostPID, childProc)

	s.pendingForkVirtualPID.Store(parentHostPID, vpid)

	childEventCh := make(chan ptraceEvent, 1024)
	childDoneC := make(chan struct{})
	s.dispatchCh.Store(childHostPID, childEventCh)
	s.doneCh.Store(childHostPID, childDoneC)

	go s.runBPid(ctx, childHostPID, childProc)

	// resume parent with PTRACE_SYSCALL to get the fork syscall-exit stop where we rewrite RAX to the virtual child PID
	s.ptraceSyscall(parentHostPID, 0) //nolint:errcheck
}

// handleNewThread handles PTRACE_EVENT_CLONE with CLONE_THREAD set.  The new thread shares the parent's virtualPID and is tracked separately so its ptrace events are dispatched, but it does not consume a virtual PID slot and its exit does not affect ProcessCount or trigger SIGCHLD.
func (s *supervisor) handleNewThread(ctx context.Context, parentHostPID, childHostPID int, leader *simulation.Process) {
	threadProc := simulation.NewThreadEntry(childHostPID, leader)

	childEventCh := make(chan ptraceEvent, 1024)
	childDoneC := make(chan struct{})
	s.dispatchCh.Store(childHostPID, childEventCh)
	s.doneCh.Store(childHostPID, childDoneC)
	s.threadPIDs.Store(childHostPID, struct{}{})

	go s.runBPid(ctx, childHostPID, threadProc)
	s.ptraceSyscall(parentHostPID, 0) //nolint:errcheck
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
	regs, err := s.ptraceGetRegs(hostPID)
	if err != nil {
		// process may have exited before we could read registers (benign race)
		slog.Debug("PTRACE_GETREGS at entry", "pid", hostPID, "err", err)
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck
		return
	}

	nr := uintptr(regs.Orig_rax)
	args := [6]uintptr{
		uintptr(regs.Rdi), uintptr(regs.Rsi), uintptr(regs.Rdx),
		uintptr(regs.R10), uintptr(regs.R8), uintptr(regs.R9),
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

	if sctx.Passthrough {
		s.logUnknownSyscall(proc, nr, args)
	}

	// write back any register changes (ORIG_RAX redirect, etc)
	if err := s.ptraceSetRegs(hostPID, regs); err != nil {
		slog.Error("PTRACE_SETREGS at entry", "pid", hostPID, "err", err)
	}
	thread.AwaitingPassthroughExit = true
	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
}

func (s *supervisor) handleSyscallExit(hostPID int, proc *simulation.Process, thread *simulation.TracedThread) {
	// rewrite fork/clone RAX from host child PID to virtual child PID
	if vpidAny, ok := s.pendingForkVirtualPID.LoadAndDelete(hostPID); ok {
		regs, err := s.ptraceGetRegs(hostPID)
		if err == nil && int64(regs.Rax) > 0 {
			regs.Rax = uint64(vpidAny.(simulation.VirtualPID))
			s.ptraceSetRegs(hostPID, regs) //nolint:errcheck
		}
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck
		return
	}

	// apply pending supervisor-computed return value (intercepted syscalls)
	if thread.HasPendingRaxRewrite {
		thread.HasPendingRaxRewrite = false
		regs, err := s.ptraceGetRegs(hostPID)
		if err == nil {
			// write any pending guest memory (prctl PR_GET_PDEATHSIG, getrlimit, etc) -- if the write fails, the guest must see EFAULT, not the cached success value from a write that never landed
			if thread.PendingWriteData != nil {
				if werr := s.writeMem(hostPID, thread.PendingWriteAddr, thread.PendingWriteData); werr != nil {
					slog.Debug("writeMem at syscall exit", "pid", hostPID, "err", werr)
					thread.PendingRax = negErrno(syscall.EFAULT)
				}
				thread.PendingWriteData = nil
			}
			regs.Rax = thread.PendingRax
			s.ptraceSetRegs(hostPID, regs) //nolint:errcheck
		}
	}

	s.ptraceSyscall(hostPID, 0) //nolint:errcheck
}

func (s *supervisor) handlePlainSIGTRAP(hostPID int, proc *simulation.Process, thread *simulation.TracedThread) {
	info, err := s.ptraceGetSiginfo(hostPID)
	if err != nil {
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck
		return
	}
	switch info.Code {
	case 1 /*TRAP_BRKPT*/, 0 /*SI_USER*/, 2 /*TRAP_TRACE*/ :
		s.ptraceSyscall(hostPID, int(syscall.SIGTRAP)) //nolint:errcheck
	default:
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck
	}
}

func (s *supervisor) handleSignalDelivery(hostPID int, proc *simulation.Process, thread *simulation.TracedThread, sig int) {
	handler := proc.SigHandler(sig)
	if handler == simulation.SigIgn {
		s.ptraceSyscall(hostPID, 0) //nolint:errcheck
	} else {
		s.ptraceSyscall(hostPID, sig) //nolint:errcheck
	}
}

func (s *supervisor) logUnknownSyscall(proc *simulation.Process, nr uintptr, args [6]uintptr) {
	switch s.sim.UnknownSyscall {
	case simulation.UnknownSyscallPassthroughLog, simulation.UnknownSyscallEnosysLog:
		slog.Warn("unknown syscall", "nr", nr, "pid", proc.VirtualPID(), "args", args)
	}
}

// ---- Syscall dispatcher ---------------------------------------------------
//
// for intercepted syscalls, the pattern is:
// 1. execute any supervisor-side effects (translate PIDs, store state)
// 2. redirect ORIG_RAX to SYS_GETPID (harmless) when the real syscall must NOT execute (kill, clone with namespace flags, etc)
// 3. set thread.HasPendingRaxRewrite = true and thread.PendingRax = result so handleSyscallExit overwrites RAX at the exit stop
// 4. for truly unknown syscalls: ctx.Passthrough = true (logged by caller)
//
// Phase 1 never uses PTRACE_SYSEMU after the bootstrap resume, so all intercepted syscalls incur two stops (entry + exit).

func (s *supervisor) dispatchSyscall(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
	switch ctx.Nr {
	case unix.SYS_GETPID:
		s.intercept(ctx.Thread, regs, uint64(ctx.Process.VirtualPID()))

	case unix.SYS_GETPPID:
		s.intercept(ctx.Thread, regs, uint64(ctx.Process.VirtualPPID()))

	case unix.SYS_GETTID:
		s.intercept(ctx.Thread, regs, uint64(ctx.Process.VirtualTID()))

	case unix.SYS_SET_TID_ADDRESS:
		// Passthrough (let kernel register clear_child_tid), then rewrite RAX to virtualTID at exit -- we reuse HasPendingRaxRewrite for this
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = uint64(ctx.Process.VirtualTID())

	case unix.SYS_PRCTL:
		s.handlePrctl(ctx, regs)

	case unix.SYS_KILL:
		s.handleKill(ctx, regs)

	case unix.SYS_TGKILL:
		s.handleTgkill(ctx, regs)

	case unix.SYS_TKILL:
		s.handleTkill(ctx, regs)

	case unix.SYS_CLONE:
		s.handleClone(ctx, regs)

	case unix.SYS_CLONE3:
		s.redirectHarmless(regs)
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = negErrno(syscall.ENOSYS)

	case unix.SYS_GETRLIMIT:
		s.handleGetrlimit(ctx, regs)

	case unix.SYS_SETRLIMIT:
		s.handleSetrlimit(ctx)

	case unix.SYS_PRLIMIT64:
		s.handlePrlimit64(ctx, regs)

	case unix.SYS_SCHED_GETAFFINITY, unix.SYS_SCHED_SETAFFINITY:
		s.handleSchedAffinity(ctx, regs)

	default:
		if seccomp.Allowed(ctx.Nr, ctx.Args) {
			break // explicitly classified as passthrough: not subject to the unknown-syscall policy
		}
		ctx.Passthrough = true
		switch s.sim.UnknownSyscall {
		case simulation.UnknownSyscallEnosys, simulation.UnknownSyscallEnosysLog:
			s.redirectHarmless(regs)
			ctx.Thread.HasPendingRaxRewrite = true
			ctx.Thread.PendingRax = negErrno(syscall.ENOSYS)
			ctx.Passthrough = false
		}
	}
}

// intercept sets up exit-stop RAX rewrite to val; redirects ORIG_RAX to getpid.
func (s *supervisor) intercept(thread *simulation.TracedThread, regs *syscall.PtraceRegs, val uint64) {
	s.redirectHarmless(regs)
	thread.HasPendingRaxRewrite = true
	thread.PendingRax = val
}

// redirectHarmless rewrites ORIG_RAX (and RAX) to SYS_GETPID so the kernel executes a harmless no-op instead of the actual syscall.
func (s *supervisor) redirectHarmless(regs *syscall.PtraceRegs) {
	regs.Orig_rax = unix.SYS_GETPID
	regs.Rax = unix.SYS_GETPID
}

// negErrno converts a syscall.Errno to the Linux RAX representation (-errno).
func negErrno(e syscall.Errno) uint64 { return uint64(-int64(e)) }

// ---- Syscall handlers -----------------------------------------------------

func (s *supervisor) handlePrctl(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
	const (
		prSetPdeathsig = 1
		prGetPdeathsig = 2
		prSetDumpable  = 4
		prGetDumpable  = 5
	)
	switch int(ctx.Args[0]) {
	case prSetPdeathsig:
		ctx.Process.SetPdeathsig(syscall.Signal(ctx.Args[1]))
		// Passthrough: let kernel also store it (harmless for Phase 1).
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = 0 // success

	case prGetPdeathsig:
		sig := int32(ctx.Process.Pdeathsig())
		buf := make([]byte, 4)
		binary.LittleEndian.PutUint32(buf, uint32(sig))
		s.redirectHarmless(regs)
		ctx.Thread.PendingWriteAddr = ctx.Args[1]
		ctx.Thread.PendingWriteData = buf
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = 0

	case prSetDumpable:
		ctx.Process.SetDumpable(int(ctx.Args[1]))
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = 0

	case prGetDumpable:
		s.redirectHarmless(regs)
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = uint64(ctx.Process.Dumpable())

	default:
		// Unknown prctl: passthrough.
	}
}

func (s *supervisor) handleKill(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
	vpid := simulation.VirtualPID(int32(ctx.Args[0]))
	sig := syscall.Signal(ctx.Args[1])

	s.redirectHarmless(regs)
	ctx.Thread.HasPendingRaxRewrite = true

	if sig == 0 {
		_, ok := ctx.Sim.RootPIDNS.Lookup(vpid)
		if ok {
			ctx.Thread.PendingRax = 0
		} else {
			ctx.Thread.PendingRax = negErrno(syscall.ESRCH)
		}
		return
	}
	if vpid == 0 {
		// kill(0): signal own process group -- passthrough ok
		ctx.Thread.HasPendingRaxRewrite = false
		regs.Orig_rax = unix.SYS_KILL
		regs.Rax = unix.SYS_KILL
		return
	}
	target, ok := ctx.Sim.RootPIDNS.Lookup(vpid)
	if !ok {
		ctx.Thread.PendingRax = negErrno(syscall.ESRCH)
		return
	}
	if err := syscall.Kill(target.HostTGID(), sig); err != nil {
		ctx.Thread.PendingRax = negErrno(err.(syscall.Errno))
	} else {
		ctx.Thread.PendingRax = 0
	}
}

func (s *supervisor) handleTgkill(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
	vTGID := simulation.VirtualPID(int32(ctx.Args[0]))
	vTID := simulation.VirtualPID(int32(ctx.Args[1]))
	sig := syscall.Signal(ctx.Args[2])

	s.redirectHarmless(regs)
	ctx.Thread.HasPendingRaxRewrite = true

	if vTGID <= 0 || vTID <= 0 {
		ctx.Thread.PendingRax = negErrno(syscall.EINVAL)
		return
	}
	leader, ok := ctx.Sim.RootPIDNS.Lookup(vTGID)
	if !ok {
		ctx.Thread.PendingRax = negErrno(syscall.ESRCH)
		return
	}
	if sig == 0 {
		ctx.Thread.PendingRax = 0
		return
	}
	target := leader
	if vTID != vTGID {
		if t := ctx.Sim.LookupByVirtualTID(vTID); t != nil {
			target = t
		}
	}
	if err := unix.Tgkill(target.HostTGID(), target.HostPID(), sig); err != nil {
		ctx.Thread.PendingRax = negErrno(err.(syscall.Errno))
	} else {
		ctx.Thread.PendingRax = 0
	}
}

func (s *supervisor) handleTkill(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
	vTID := simulation.VirtualPID(int32(ctx.Args[0]))
	sig := syscall.Signal(ctx.Args[1])

	s.redirectHarmless(regs)
	ctx.Thread.HasPendingRaxRewrite = true

	target := ctx.Sim.LookupByVirtualTID(vTID)
	if target == nil {
		ctx.Thread.PendingRax = negErrno(syscall.ESRCH)
		return
	}
	if sig == 0 {
		ctx.Thread.PendingRax = 0
		return
	}
	if err := unix.Tgkill(target.HostTGID(), target.HostPID(), sig); err != nil {
		ctx.Thread.PendingRax = negErrno(err.(syscall.Errno))
	} else {
		ctx.Thread.PendingRax = 0
	}
}

const allNSFlagsExceptUser = unix.CLONE_NEWPID | unix.CLONE_NEWNS | unix.CLONE_NEWNET |
	unix.CLONE_NEWUTS | unix.CLONE_NEWIPC | unix.CLONE_NEWCGROUP

func (s *supervisor) handleClone(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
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
	// no namespace flags: passthrough (PTRACE_EVENT_CLONE will handle child setup)
}

func (s *supervisor) handleGetrlimit(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
	resource := int(ctx.Args[0])
	if resource < 0 || resource >= 16 {
		s.redirectHarmless(regs)
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = negErrno(syscall.EINVAL)
		return
	}
	rl := ctx.Process.GetRlimit(resource)
	buf := make([]byte, 16)
	binary.LittleEndian.PutUint64(buf[0:8], rl.Cur)
	binary.LittleEndian.PutUint64(buf[8:16], rl.Max)
	s.redirectHarmless(regs)
	ctx.Thread.PendingWriteAddr = ctx.Args[1]
	ctx.Thread.PendingWriteData = buf
	ctx.Thread.HasPendingRaxRewrite = true
	ctx.Thread.PendingRax = 0
}

func (s *supervisor) handleSetrlimit(ctx *simulation.SyscallCtx) {
	resource := int(ctx.Args[0])
	if resource < 0 || resource >= 16 {
		return // passthrough; kernel validates
	}
	var buf [16]byte
	if err := ctx.ReadMem(ctx.Args[1], buf[:]); err != nil {
		return // passthrough; kernel will return EFAULT
	}
	rl := unix.Rlimit{
		Cur: binary.LittleEndian.Uint64(buf[0:8]),
		Max: binary.LittleEndian.Uint64(buf[8:16]),
	}
	ctx.Process.SetRlimit(resource, rl)
	// passthrough to kernel for real enforcement
}

func (s *supervisor) handlePrlimit64(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
	vpid := simulation.VirtualPID(int32(ctx.Args[0]))
	resource := int(ctx.Args[1])
	newLimPtr := ctx.Args[2]
	oldLimPtr := ctx.Args[3]

	if resource < 0 || resource >= 16 {
		return // kernel will return EINVAL
	}

	var target *simulation.Process
	if vpid == 0 {
		target = ctx.Process
	} else {
		t, ok := ctx.Sim.RootPIDNS.Lookup(vpid)
		if !ok {
			s.redirectHarmless(regs)
			ctx.Thread.HasPendingRaxRewrite = true
			ctx.Thread.PendingRax = negErrno(syscall.ESRCH)
			return
		}
		target = t
		// translate the pid argument now so a pure-set call (newLimPtr set,
		// oldLimPtr==0, which falls through to unmodified passthrough below
		// with no redirectHarmless) doesn't leak the raw virtual PID into
		// the real prlimit64 syscall.
		regs.Rdi = uint64(target.HostPID())
	}

	var pendingBuf []byte
	if oldLimPtr != 0 {
		rl := target.GetRlimit(resource)
		buf := make([]byte, 16)
		binary.LittleEndian.PutUint64(buf[0:8], rl.Cur)
		binary.LittleEndian.PutUint64(buf[8:16], rl.Max)
		pendingBuf = buf
	}
	if newLimPtr != 0 {
		var buf [16]byte
		if err := ctx.ReadMem(newLimPtr, buf[:]); err == nil {
			rl := unix.Rlimit{
				Cur: binary.LittleEndian.Uint64(buf[0:8]),
				Max: binary.LittleEndian.Uint64(buf[8:16]),
			}
			target.SetRlimit(resource, rl)
			if resource != unix.RLIMIT_NPROC {
				unix.Prlimit(target.HostPID(), resource, &rl, nil) //nolint:errcheck
			}
		}
	}

	if pendingBuf != nil {
		s.redirectHarmless(regs)
		ctx.Thread.PendingWriteAddr = oldLimPtr
		ctx.Thread.PendingWriteData = pendingBuf
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = 0
	}
}

func (s *supervisor) handleSchedAffinity(ctx *simulation.SyscallCtx, regs *syscall.PtraceRegs) {
	vpid := simulation.VirtualPID(int32(ctx.Args[0]))
	if vpid == 0 {
		return // pid=0: calling thread, passthrough
	}
	target, ok := ctx.Sim.RootPIDNS.Lookup(vpid)
	if !ok {
		s.redirectHarmless(regs)
		ctx.Thread.HasPendingRaxRewrite = true
		ctx.Thread.PendingRax = negErrno(syscall.ESRCH)
		return
	}
	// rewrite RDI (pid argument) to the host PID and let kernel execute
	regs.Rdi = uint64(target.HostPID())
}
