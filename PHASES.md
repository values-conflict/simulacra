# Implementation Phases

This document tracks simulacra's implementation roadmap — what is delivered in each phase,
in what order, and why that order was chosen. It is a living document during implementation:
phases get marked complete, notes get compressed, and deferred work gets re-evaluated.

Post-implementation it serves as architectural history: why this sequencing, what constraints
drove it, what was deliberately deferred. That context is not recoverable from the code alone.

See [DESIGN.md](DESIGN.md) for the architecture and design rationale. See
[Testing Strategy](DESIGN.md#testing-strategy) for the test tier model used across phases.

---


### Phase 0: Skeleton

- `go mod init github.com/values-conflict/simulacra`
- Binary structure: `main.go` checks `len(os.Args) > 1 && os.Args[1] == shimFlag`, branches to `shimMain()` (the len guard prevents index panic on bare invocation)
- `shimFlag` constant defined with full Matrix reference comment
- `Simulation` struct sketched with enough fields that daemon mode is not foreclosed (see
  The Simulation Abstraction section)
- Module structure: `pkg/runtime` (the public library API: `New()`, functional options,
  `RunResult`, `KernelBackend` interface — this is what test code imports as `runtime.New(...)`),
  `pkg/simulation`, `pkg/vfs`, `pkg/vfs/inode`, `pkg/vfs/upper`, `pkg/proc`, `pkg/pid`,
  `pkg/net`, `pkg/net/netlink`, `pkg/net/filter`,
  `pkg/net/link` (PacketLink interface + build-tag-selected implementations):
    `pkg/net/link/afpacket` (linux), `pkg/net/link/translate` (!linux Phase 5),
    `pkg/net/link/bpf` (freebsd||darwin, post-Phase 8), `pkg/net/link/wintun` (windows, post-Phase 8),
  `pkg/cgroup`, `pkg/ptrace`, `pkg/loader`, `pkg/trap`, `pkg/trap/posix`,
  `pkg/module`, `pkg/kernel`, `pkg/seccomp`, `pkg/time`, `pkg/plugin`, `pkg/gap`
- **Go version requirement:** `go 1.25` minimum. Declare in `go.mod`.
  `slog` requires Go 1.21; `os.Root` (type) requires Go 1.24; `os.Root` write methods
  (Symlink, Link, Rename, Chmod, Chown, Lchown, Chtimes, MkdirAll, RemoveAll, Readlink)
  require Go 1.25. Use 1.25 as the floor to get the full DirBackend API.
- **Minimum host kernel version:**
  - Phase 1 (pure ptrace): Linux 3.8+ (required for `PTRACE_O_EXITKILL`; `PTRACE_SYSEMU` itself
    is older, available since ~2.6.14 on x86; ARM64 requires Linux 5.3+ for PTRACE_SYSEMU)
  - Phase 2+ (full feature set): Linux **5.9+** — required for `SECCOMP_IOCTL_NOTIF_ADDFD`
    (fd injection). Also requires: 5.0+ for `SECCOMP_FILTER_FLAG_NEW_LISTENER`; 5.5+ for
    `SECCOMP_USER_NOTIF_FLAG_CONTINUE`. The practical Phase 2 minimum is 5.9 (union of all).
    **Additional per-feature floor: `SECCOMP_ADDFD_FLAG_SEND=0x2` requires 5.14+** — on 5.9–5.13
    hosts, use the two-step ADDFD+NOTIF_SEND path instead (implement try-and-fallback). See the
    Security Model section for the full FLAG_SEND version gate.
  The supervisor detects feature availability via `ENOSYS`/`EINVAL` from seccomp ioctls and
  falls back to the pure-ptrace path when running on older kernels.
- CI steps (inline in yaml; see CI/CD section for philosophy):
  - `fmt`: `gofmt -s -w . && git diff --exit-code` — rewrites files then fails with a readable diff if anything changed; `-s` simplifies redundant constructs. Run `gofmt -s -w .` locally to fix in place (skip the git check).
  - `vet`: `go vet ./...`
  - `lint`: `go tool staticcheck ./...` (pinned via `go tool` in `go.mod`)
  - `test`: `go test ./...`
  - `licenses`: `go tool go-licenses check ./...` (Apache 2.0 compliance; pinned via `go tool`)
  - `vuln`: `go tool govulncheck ./...` (vulnerability scan — informational only, NOT a hard failure until dependency set stabilises; promote to hard failure at Phase 2)
- Coverage reporting wired into CI from day one: `go build -cover`, GOCOVERDIR collection,
  `go tool covdata percent` as a CI step. Failing to improve coverage on a PR is a warning,
  not a block, until Phase 2 when the first real logic lands.
- `posix_trap` CI job wired up from day one (initially empty, runs `go test -tags posix_trap ./...`)
  so the job exists and passes before any implementation lands

**No implementation yet. Skeleton only.**

---

### Phase 1: Basic ptrace interception

**Goal:** `simulacra run echo hello` works.

**Implementation:**
- **`prctl(PR_SET_PDEATHSIG)` / `prctl(PR_GET_PDEATHSIG)` must be intercepted from Phase 1.**
  If passed through to the real kernel in Phase 1, the guest registers pdeathsig with the
  supervisor's T_ptrace OS thread as its real parent — causing non-deterministic signal delivery
  to the guest if T_ptrace's goroutine exits. Intercept and store in `Process.pdeathsig` from
  Phase 1 onward. The Phase 3 section describes the full implementation; Phase 1 implementers
  must include this to avoid runc/containerd pdeathsig misdelivery. See Phase 3 pdeathsig note.
- Fork guest process with ptrace enabled.
  **Go implementation:** do NOT use raw `syscall.RawSyscall(SYS_FORK, ...)` — this is unsafe
  in the Go runtime and may deadlock. Use `os/exec.Cmd` with `SysProcAttr.Ptrace = true`:
  ```go
  // Phase 1: exec the GUEST BINARY directly (NOT os.Args[0] with --there-is-no-spoon).
  // The --there-is-no-spoon shim is only active in Phase 2+. In Phase 1, exec the guest directly:
  cmd := exec.Command(guestBinary, guestArgs...)  // e.g. "/bin/echo", "hello"
  cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
  cmd.Start()  // kernel executes fork+exec; child calls PTRACE_TRACEME before exec
  ```
  `SysProcAttr.Ptrace = true` causes the kernel to automatically call `PTRACE_TRACEME` in
  the forked child between fork and exec. The child stops at exec with SIGTRAP.
  **CRITICAL: `cmd.Start()` MUST be called from the T_ptrace goroutine** (the goroutine that
  has called `runtime.LockOSThread()`). `SysProcAttr.Ptrace=true` makes the OS thread running
  `cmd.Start()` the ptrace tracer. If called from a different goroutine than T_ptrace, the
  kernel assigns a different OS thread as the tracer, and all subsequent ptrace calls from
  T_ptrace will get ESRCH (not the tracer). T_ptrace must call cmd.Start() itself, not delegate
  it to another goroutine.
  **Phase 1 vs Phase 2:** In Phase 1, exec guestBinary directly (no shim re-exec). The
  `--there-is-no-spoon` code path exists in the binary but is NOT used in Phase 1. In Phase 2,
  exec `os.Args[0]` with `--there-is-no-spoon` to activate shimMain() for seccomp handshake.
  **Supervisor startup: set umask to 0 (`unix.Umask(0)`)** as the very first action. This is
  required because VFSMount.Create computes the effective mode as `mode & ~virtualUmask` and passes
  that pre-masked value to the real syscall. If the supervisor's inherited umask is non-zero (e.g.,
  022), the real kernel would re-apply it, double-masking the mode. Example: guest with virtualUmask=0
  calls `creat(path, 0666)`; VFSMount computes 0666 (no masking); supervisor calls real open with
  0666; real kernel applies supervisor's 022 → file gets 0644 instead of 0666. Setting umask=0
  prevents this. The supervisor never creates files for its own use that need masking — all file
  creation is on behalf of the guest and is fully controlled by VFSMount.

  **Supervisor startup: raise RLIMIT_NOFILE soft limit to the hard limit** (capped at a large
  value like 1048576) as one of the first actions. Note: non-root cannot raise the HARD limit
  to RLIM_INFINITY — the implementation raises the SOFT limit to `min(hard_limit, 1048576)`. Forking a guest with N open fds creates N supervisor-side
  dup'd fds in the VirtualFD table. With 1000 guest fds and 100 forks, the supervisor would hold
  100,000 fds. The default system RLIMIT_NOFILE (typically 1024) would be exhausted, causing
  unix.Dup() to fail and leaving forked children with partially-populated VirtualFD tables.
  **IMPORTANT: non-root cannot raise the hard limit** — only root can raise RLIMIT_NOFILE.Hard above
  the current maximum. Use Getrlimit first to read the current hard limit, then raise Cur to the
  hard limit (or 1048576, whichever is lower):
  ```go
  var rl unix.Rlimit
  unix.Getrlimit(syscall.RLIMIT_NOFILE, &rl)
  target := uint64(1048576)
  if rl.Max < target { target = rl.Max }  // cannot exceed hard limit as non-root
  if rl.Cur > target { target = rl.Cur }  // never LOWER the current limit (could break existing fds)
  unix.Setrlimit(syscall.RLIMIT_NOFILE, &unix.Rlimit{Cur: target, Max: rl.Max})
  ```
  If the hard limit is very low (e.g., 1024), log a warning but continue — correctness degrades
  only if the supervisor opens more fds than the limit allows.
  **Phase 2 MUST NOT use `SysProcAttr.Ptrace = true`** when launching the shim: `Ptrace=true`
  causes the kernel to auto-call PTRACE_TRACEME between fork and exec, stopping the child at
  SIGTRAP-from-execve BEFORE shimMain() can run (seccomp install, sendmsg, PTRACE_TRACEME).
  In Phase 2: `cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: false}` (or omit the field);
  the shim calls PTRACE_TRACEME manually at step 6.5 after completing the seccomp handshake.
- `PTRACE_TRACEME` + `execve` in child (handled automatically by SysProcAttr.Ptrace=true in Phase 1 only)
- Supervisor event loop architecture — **three-goroutine model:**
  The "all ptrace() calls must come from the SAME OS thread" constraint and the "wait4(-1)
  collects events for all children" reality are reconciled with this pattern:
  ```
  Goroutine T_ptrace (locked to T_ptrace = the ORIGINAL FORKING thread):
      for {
          select {
          case s := <-waitCh:        // wait4 result from waitCollect
              // **BLOCKING send to dispatchCh (capacity 1024)** — dispatchCh overflow to pendingStops
              // was removed (ordering inversion bug). dispatchCh is sized 1024 to avoid fill.
              // If dispatchCh fills (B_pid completely stalled), T_ptrace blocks here. This blocks
              // ptraceReqCh too — but at dispatchCh capacity 1024, this is a sign of a bug in
              // B_pid (stuck), not a normal operating condition.
              // NOTE: dispatchCh and doneCh are sync.Map — cannot use [pid] index syntax.
              // Must Load first, type-assert, then use in select:
              eventChAny, ok1 := dispatchCh.Load(s.pid)
              doneChAny, ok2 := doneCh.Load(s.pid)
              if !ok1 || !ok2 {
                  // Channel not yet created (newly-forked child; B_parent hasn't processed PTRACE_EVENT_FORK yet)
                  // **MUST buffer in pendingStops — NOT silently drop.** This is the entire purpose of pendingStops.
                  psCh, _ := pendingStops.LoadOrStore(s.pid, make(chan ptraceEvent, 256))
                  // BLOCKING send — no default case. Dropping ptrace events would corrupt
                  // the per-thread state machine (e.g., missing a syscall-exit stop leaves
                  // awaitingPassthroughExit=true forever). The comment above says "NOT silently drop."
                  // If this blocks, it means B_parent is very slow processing PTRACE_EVENT_FORK —
                  // the dispatchCh capacity 1024 prevents this in practice, but if it does block,
                  // blocking here is safer than corrupting the tracee's state.
                  psCh.(chan ptraceEvent) <- s  // blocking; no default
                  // REMOVED: default: log.Warn("pendingStops overflow... event dropped")
                  // Dropping events is unsafe; see note above.
              } else {
              eventCh := eventChAny.(chan ptraceEvent)
              doneC := doneChAny.(chan struct{})
              select {
              case eventCh <- s:
              case <-doneC:  // pid exited; discard event
              // **NO overflow-to-pendingStops fallback here.** Using pendingStops for overflow
              // would cause ordering inversion: pendingStops items are NEWER than dispatchCh items,
              // but B_pid drains pendingStops FIRST (correct for pre-birth events only). An overflow
              // fallback would make B_pid process newer events before older ones, corrupting the
              // per-thread ptrace state machine (fork/clone/vfork sequences, awaitingPassthroughExit).
              // **Fix:** dispatchCh is sized at 1024 events per pid — large enough to never fill
              // under normal operation. If it fills, that indicates B_pid is completely stalled
              // (a bug in the supervisor, not a normal guest behavior). The implementation choice
              // is a BLOCKING send (no `default:` case): T_ptrace blocks until B_pid drains.
              // This blocks ptraceReqCh too, but since 1024 capacity is far above normal operation,
              // blocking only occurs when B_pid is already broken — the deadlock is a secondary
              // symptom of the primary B_pid bug, not an independent failure mode. Do NOT add a
              // `default:` overflow path to pendingStops (ordering inversion bug, see comment above)
              // and do NOT add a fatal-log-then-continue path (that would silently drop events).
              // Blocking is the correct choice: if dispatchCh fills, the system is already broken.
              }}
          case req := <-ptraceReqCh: // ptrace request from B_pid
              req.resultCh <- ptrace(req.op, req.pid, req.addr, req.data)
          }
      }

  Goroutine waitCollect (NOT locked, any OS thread):
      // `stop` and `ptraceEvent` struct types (used by waitCh and dispatchCh respectively):
      // Both must carry rusage so B_pid can accumulate RUSAGE_CHILDREN on WIFEXITED:
      //   type stop struct { pid int; wstatus syscall.WaitStatus; rusage syscall.Rusage }
      //   type ptraceEvent struct { pid int; wstatus syscall.WaitStatus; rusage syscall.Rusage }
      // T_ptrace converts stop→ptraceEvent when sending to dispatchCh (same fields, same values).
      // The `stop` struct also carries rusage so T_ptrace can forward it to B_pid via dispatchCh.
      // **MUST capture rusage** — stop struct needs rusage for RUSAGE_CHILDREN accumulation:
      for {
          var ru syscall.Rusage  // collect on WIFEXITED/WIFSIGNALED
          pid, wstatus, err := wait4(-1, WALL, &ru)  // 3rd arg is *Rusage
          if err == syscall.EINTR { continue }  // **MUST retry on EINTR** — signals to supervisor
          // (SIGCHLD from non-traced children, Go runtime signals) interrupt wait4 with EINTR.
          // Sending pid=-1 to waitCh would corrupt T_ptrace's dispatch (no channel for pid -1).
          if err != nil { return }  // ECHILD (all tracees exited) or fatal error
          waitCh <- stop{pid, wstatus, ru}       // include rusage in stop struct
      }

  Goroutine B_pid (NOT locked to any OS thread, one per guest thread):
      for {
          // DRAIN pendingStops FIRST (pre-birth events buffered before channels were created):
          // **Order preservation:** pendingStops holds events that arrived for this pid BEFORE
          // its dispatchCh/doneCh channels were created (i.e., before B_parent processed
          // PTRACE_EVENT_FORK). These are chronologically EARLIER than any dispatchCh events.
          // Draining pendingStops first gives the correct FIFO order. This is the ONLY use case
          // for pendingStops — it is NOT used as a dispatchCh overflow buffer (which would invert
          // ordering: overflow items are NEWER than dispatchCh items).
          if ch, ok := pendingStops.LoadAndDelete(pid); ok {
              psCh := ch.(chan ptraceEvent)
              // **MUST use labeled break** — plain `break` inside `select` only exits
              // the select, not the for loop, creating an infinite busy-spin.
          DRAIN:
              for {
                  select {
                  case s := <-psCh: handle(s)
                  default: break DRAIN  // labeled break exits the for loop
                  }
              }
          }
          // Dispatch via sync.Map (NOT plain map indexing — dispatchCh is sync.Map):
          eventChAny, _ := dispatchCh.Load(pid)   // returns any; type-assert before use
          eventCh := eventChAny.(chan ptraceEvent)
          doneChAny, _ := doneCh.Load(pid)
          donedone := doneChAny.(chan struct{})
          var s ptraceEvent
          select {
          case s = <-eventCh:
          case <-donedone: return
          }
          op, addr, data := handlePtraceEvent(pid, s.wstatus) // compute ptrace args
          req := ptraceReq{op, pid, addr, data, make(chan error, 1)}
          ptraceReqCh <- req; <-req.resultCh // execute via T_ptrace
      }
  ```
  **CRITICAL — tracer-thread constraint:** Linux `ptrace_check_attach` enforces
  `child->parent == current` at the per-TID (NOT per-TGID) level. The initial guest's tracer
  is T_ptrace (the OS thread that called fork()). Automatically-attached children via
  PTRACE_O_TRACEFORK also inherit T_ptrace as their tracer. Therefore ALL ptrace() syscalls
  for ALL guest threads must be issued from T_ptrace, not from per-pid goroutines on other OS
  threads (which would get ESRCH). The previous "one locked goroutine per guest thread"
  design is WRONG for multi-process guests: a B_pid goroutine on T_B_child cannot ptrace a
  child whose parent is T_ptrace.
  **B_pid goroutines must NOT call ptrace() directly.** They send ptrace REQUEST messages
  to T_ptrace via ptraceReqCh (a buffered channel; **capacity = 1024**, matching dispatchCh;
  this is sufficient since each B_pid goroutine sends at most one request at a time, and
  1024 guest threads is far above typical workloads; use the same constant as dispatchCh).
  T_ptrace executes the ptrace call and sends the result back via req.resultCh. This keeps all
  ptrace calls on one OS thread while parallelizing event-handling logic across B_pid goroutines.
  **dispatchCh MUST be buffered** (capacity 1024 — NOT 16; see T_ptrace blocking send rationale).
  With the no-overflow design (no fallback to pendingStops), a smaller buffer risks T_ptrace
  blocking while B_pid is briefly busy, potentially stalling ALL other guest event dispatch.
  dispatchCh is pre-created BEFORE resuming after a fork event: at PTRACE_EVENT_FORK/CLONE/VFORK,
  B_parent sends PTRACE_GETEVENTMSG request to T_ptrace (via ptraceReqCh) to get the child's
  host PID, pre-creates dispatchCh[childPid] (buffered) AND doneCh[childPid], spawns a new B_child
  goroutine, then sends the **PTRACE_SYSCALL** resume.
  **pendingStops drain — B_CHILD, NOT B_parent:** B_child drains pendingStops[childPid] itself at
  the START of its event loop (via LoadAndDelete, before reading dispatchCh). B_parent does NOT
  drain pendingStops — if B_parent drained but didn't forward the events anywhere, they'd be lost.
  B_parent's role is only to pre-create channels and spawn B_child. B_child then processes
  pre-birth events from pendingStops inline in its first loop iteration before reading dispatchCh.
  This ordering (B_child drains pendingStops, then dispatchCh) is described in B_pid's loop body.
  **Phase 1 AND Phase 2 initial guest PID special case:** the initial guest PID (created by
  cmd.Start() in both phases) is NOT created via PTRACE_EVENT_FORK. Its dispatchCh and doneCh
  must be explicitly created by the supervisor BEFORE entering the wait4 loop (before any ptrace
  stops arrive). In Phase 1: create immediately after cmd.Start() returns and BEFORE calling
  wait4 for the first time. In Phase 2: create before step 9.5. Failure to pre-create causes
  T_ptrace to buffer the initial SIGTRAP/PTRACE_EVENT_EXEC in pendingStops[initialPID]
  indefinitely — B_pid is never spawned and startup hangs.
  **Phase 1 initial B_pid:** unlike later children (where B_parent spawns B_child at
  PTRACE_EVENT_FORK), the initial B_pid goroutine is spawned directly at supervisor startup,
  AFTER pre-creating dispatchCh[initialPID] and doneCh[initialPID] and assigning virtualPID=1.
  B_pid then waits on dispatchCh[initialPID] for the first ptrace event (SIGTRAP from
  PTRACE_TRACEME / PTRACE_EVENT_EXEC). Resume the initial process with PTRACE_SYSEMU (NOT
  PTRACE_SYSCALL — using PTRACE_SYSCALL here would arm a passthrough exit stop that is never
  expected, misclassifying the next syscall-entry stop as an exit stop and corrupting dispatch).
  **Bootstrap stop dispatch carve-out:** both the initial B_pid goroutine AND newly-spawned
  B_child goroutines have a bootstrap first-stop that must NOT be routed through the general
  dispatch algorithm.
  - **Initial process (Phase 1):** first stop is SIGTRAP from execve. bootstrapComplete=false;
    short-circuit to bootstrap handler: call PTRACE_SETOPTIONS, resume with PTRACE_SYSEMU.
  - **Initial process (Phase 2, step 9.5):** first stop is plain SIGTRAP from execve. Same handling.
  - **Forked/cloned child (B_child):** first stop is an auto-SIGSTOP injected by the kernel
    when `PTRACE_O_TRACECLONE/FORK/VFORK` fires (`WIFSTOPPED, WSTOPSIG=SIGSTOP, wstatus>>16==0`).
    The general dispatch Step 0 would forward this as a real SIGSTOP, stopping the child
    permanently. **Instead, the bootstrap carve-out intercepts it: discard the SIGSTOP (signal=0)
    and resume with PTRACE_SYSEMU to arm the child's first syscall interception.**
  Implementer: at the START of the B_pid event loop, before any dispatch, check
  `tracedThread.bootstrapComplete == false`. If false: determine whether the first stop is
  SIGTRAP (initial process) or SIGSTOP (forked child via PTRACE_O_TRACECLONE):
    - WSTOPSIG == SIGTRAP: initial process → **FIRST: perform all post-exec actions at this stop
        (same as Phase 2 step 9.5 — this is the only window where the new binary is mapped but
        no guest code has run yet)**:
        - Walk the auxv on the guest's stack and zero `AT_SYSINFO_EHDR` unconditionally
          (see Phase 2 step 9.5 for the algorithm). Without this, `glibc`/`musl` use the vDSO for
          `clock_gettime`, bypassing the supervisor's interception and defeating time virtualization.
          This MUST happen at Phase 1's bootstrap SIGTRAP, not deferred.
        - Apply any virtual SUID transitions (look up binary's InodeMeta mode bits, apply setuid/setgid).
          **Phase 1 caveat:** Residual is a Phase 2 deliverable. In Phase 1, skip the SUID
          transition lookup (no Residual exists yet). SUID transitions are effectively disabled
          in Phase 1 — `simulacra run echo hello` uses non-SUID binaries so this is acceptable.
        - Remove cloexec VirtualFDs, clean up sibling threads (same as PTRACE_EVENT_EXEC actions).
          **Phase 1 caveat:** for the initial single-process guest (no sibling threads), both
          operations are no-ops — the initial VirtualFD table has only 0/1/2 (none cloexec),
          and there are no sibling threads to clean up.
        **THEN:** call PTRACE_SETOPTIONS, then resume:
        **Phase 1:** `ptrace(PTRACE_SYSEMU, ...)` to arm the first syscall interception
        **Phase 2:** `ptrace(PTRACE_CONT, ...)` — seccomp USER_NOTIF handles syscall interception;
        using PTRACE_SYSEMU in Phase 2 conflicts with the seccomp filter (see line ~761)
    - WSTOPSIG == SIGSTOP (AND wstatus>>16 == 0): forked child → resume:
        **Phase 1:** PTRACE_SYSEMU (arm child's first syscall); **Phase 2:** PTRACE_CONT
  Then set `tracedThread.bootstrapComplete = true` and enter the normal event loop.
  **Add `bootstrapComplete bool` to `tracedThread` struct** (zero value `false` is the correct
  initial state — every new B_pid goroutine starts in bootstrap mode before seeing its first stop).
  PTRACE_EVENT_VFORK requires the same channel pre-creation as FORK/CLONE.
  This ordering ensures child stops arriving before channel creation can still be queued.
  **First stop of a newly-forked child:** with PTRACE_O_TRACEFORK/CLONE set, the kernel sends
  an automatic SIGSTOP to the new child immediately after fork (before any child code runs).
  This appears as WIFSTOPPED with WSTOPSIG=SIGSTOP on the child's PID (NOT a syscall stop, NOT
  a ptrace-event stop). B_child must recognize this SIGSTOP as the expected first stop and
  resume with **Phase 1: PTRACE_SYSEMU** (to arm the child's first syscall interception) or
  **Phase 2: PTRACE_CONT** (seccomp USER_NOTIF handles interception — using PTRACE_SYSEMU in
  Phase 2 conflicts with the seccomp filter, same as the initial process case). Discard the
  SIGSTOP in both phases: signal=0. Do NOT forward this SIGSTOP to the child process — it is
  kernel-internal. (Same Phase 1/2 distinction as the initial-process SIGTRAP case above.)
  The SIGSTOP wstatus: WIFSTOPPED=true, WSTOPSIG=SIGSTOP, wstatus>>16==0 (not a ptrace event).
  **Non-guest child exits (plugin subprocesses):** goroutine A may receive wait4 events for
  plugin subprocess PIDs not in dispatchCh. It must check for nil channel and handle the
  exit directly (log + remove from plugin registry) rather than blocking forever on nil channel
  send (in Go, sending to a nil channel blocks indefinitely — it does NOT panic).
  **CRITICAL: do NOT call `cmd.Wait()` on plugin `exec.Cmd` instances, AND do NOT call
  `cmd.Wait()` on the initial guest's `exec.Cmd` either.** The supervisor's `wait4(-1, WALL)`
  loop already consumed ALL exit events (including the initial guest's). Calling `cmd.Wait()`
  after the event is reaped returns `ECHILD` and may corrupt cleanup logic. After `cmd.Start()`,
  discard the `*exec.Cmd` reference (keep only `cmd.Process.Pid`) — do NOT retain it for a
  later `cmd.Wait()`. Go's GC finalizer for `*os.Process` may also trigger `Release()` which
  is safe on Linux, but retaining the `*exec.Cmd` in scope risks an accidental `cmd.Wait()`
  call. For the initial guest: record `cmd.Process.Pid` as the guest's initial hostPID and
  then drop the `cmd` variable. Plugin processes must be registered by PID in the plugin
  registry so goroutine A can identify them; initial guest PID is similarly tracked via
  `Simulation.Processes`.
  **wait4 PID routing for non-dispatchCh events (complete routing table):**
  - PID in `dispatchCh`: route to B_pid goroutine (normal guest process)
  - PID in `Simulation.Processes` BUT not in `dispatchCh`: this is a BUG — a tracked guest
    whose dispatchCh was prematurely deleted. Log at ERROR level; do NOT silently reap.
    This can happen with double-fork daemonization inside the simulation (guest forks twice,
    first fork exits, grandchild is reparented to supervisor subreaper). The grandchild IS
    tracked (pendingStops or dispatchCh was created). If missing from dispatchCh, investigate.
  - PID in plugin registry (not in Simulation.Processes): handle as plugin exit (log + cleanup)
  - PID in neither: unknown child, likely subreaper-reparented orphan. Log at DEBUG, reap silently.
  Setting return values via PTRACE_SETREGS (x86-64):
  ```go
  var regs syscall.PtraceRegs
  ptrace(PTRACE_GETREGS, pid, 0, &regs)
  // CRITICAL: for PTRACE_SYSEMU (skipped execution) set only rax.
  // For PTRACE_SYSCALL passthrough: write rax at EXIT only; never touch orig_rax.
  // For syscall injection (PTRACE_SYSCALL): write BOTH orig_rax AND rax to target syscall number.
  // WARNING on injection: after PTRACE_SYSCALL with overwritten registers, the ORIGINAL syscall
  // the guest was about to execute is PERMANENTLY LOST. On x86-64, at a syscall-entry stop
  // RIP already points PAST the `syscall` instruction (2 bytes forward). Simply restoring
  // registers and calling PTRACE_SYSEMU does NOT replay the original syscall — execution
  // resumes at the instruction AFTER the syscall, skipping it. To replay: rewind RIP by 2
  // bytes (regs.Rip -= 2) before calling PTRACE_SYSEMU after restoring registers.
  // **Preferred:** use the lazy-injection approach (pendingRlimit queue) which injects at a
  // FUTURE natural stop instead of mid-syscall. RIP rewind IS still required at that stop
  // (to replay the displaced original syscall after the injected setrlimit returns), but
  // avoids the extra complexity of interrupting an in-progress syscall mid-execution.
  regs.Rax = returnValue   // success: positive value; error: negative errno (e.g. -syscall.EPERM)
  ptrace(PTRACE_SETREGS, pid, 0, &regs)
  ```
  PTRACE_GETREGS must always precede PTRACE_SETREGS to preserve all other register values.
  **ERESTART_* values apply ONLY to PTRACE_SYSCALL passthrough exit stops.** Supervisor-emulated
  syscalls (PTRACE_SYSEMU path) must never return any ERESTART code — always write the final
  return value (0, -errno, or positive result) in a single stop.
  If a passthrough syscall returns one of these kernel-internal codes,
  the supervisor must handle them correctly per-case (do NOT use a range check; value -515 is
  ENOIOCTLCMD which must NOT be treated as a restart code):
  - `ERESTARTSYS = -512`: **do NOT use PTRACE_GETSIGINFO at this syscall-exit stop** — at a
    PTRACE_SYSCALL syscall-exit stop (SIGTRAP|0x80), PTRACE_GETSIGINFO returns the synthetic
    SIGTRAP info (si_code = 0x80), NOT the pending signal that caused ERESTARTSYS. The pending
    signal is in the thread's signal queue but is not attached to this stop.
    **Correct algorithm:** leave RAX = ERESTARTSYS (do NOT write EINTR here), clear
    `awaitingPassthroughExit`, and resume with `PTRACE_SYSCALL(0)` (signal=0). The kernel will:
    **Unified stop sequence for tgkill-interrupted blocking syscall (complete example for
    implementers):** tgkill(leader_tid, SIGTERM) to a leader blocked in read() with SA_RESTART:
    (1) ERESTARTSYS exit stop fires on leader's TID (SIGTRAP|0x80, ORIG_RAX=read,
        awaitingPassthroughExit=true). The WORKER thread receives ZERO stops — tgkill targets only
        the leader; PTRACE_GETSIGINFO at this stop returns SI_SIGTRAP data, NOT the SIGTERM siginfo.
    (2) Supervisor handles ERESTARTSYS: leave RAX=ERESTARTSYS, clear awaitingPassthroughExit, resume
        PTRACE_SYSCALL(0). (NOT PTRACE_SYSEMU — that would arm a SYSEMU stop instead of signal delivery.)
    (3) Signal-delivery stop fires on leader's TID (WSTOPSIG=SIGTERM, NOT SIGTRAP). At this stop
        PTRACE_GETSIGINFO works: returns si_code=SI_TKILL, si_pid=supervisor's hostPID and
        si_uid=supervisor's real UID (BOTH must be rewritten via PTRACE_SETSIGINFO before
        resuming — programs using SA_SIGINFO authenticate sender identity via si_pid AND si_uid).
    (4) Supervisor applies PTRACE_SETSIGINFO with virtual si_pid=sender's virtualTGID and
        si_uid=sender's virtualRUID, resumes PTRACE_SYSCALL(SIGTERM).
    (5) Kernel delivers SIGTERM to signal handler; SA_RESTART → kernel will auto-rewind and restart.
    The kernel will:
    - Deliver the pending signal → generates a signal-delivery ptrace stop
    - At signal-delivery: SA_RESTART set → kernel auto-rewinds RIP, builds restart frame;
      SA_RESTART not set → kernel writes -EINTR to RAX, builds normal signal frame;
      SIG_IGN/default-ignore → kernel discards signal, restarts syscall; entry stop fires.
    After PTRACE_SYSCALL(0), the next stop will be EITHER a signal-delivery stop (WSTOPSIG =
    the actual signal number, NOT SIGTRAP) OR a syscall-entry stop (for the restarted syscall
    after SIG_IGN). At the signal-delivery stop: use PTRACE_GETSIGINFO (WORKS here, not at
    exit stop) → get siginfo → resume with PTRACE_SYSCALL(signo) for normal delivery.
    **PTRACE_SETSIGINFO at deferred signal-delivery stop:** if the signal was originally
    delivered via the supervisor's virtual tgkill/tkill path (inter-guest signal delivery),
    PTRACE_SETSIGINFO must also be called at this deferred signal-delivery stop to overwrite
    si_pid and si_uid with the virtual sender's virtualTGID and virtualRUID. The tgkill handler
    described elsewhere sets pendingSIGCHLDSynthesis or enqueues a kill() — but when the
    delivery is deferred via ERESTARTSYS, the signal-delivery stop fires here. At that stop, the
    supervisor must still apply any pending si_pid/si_uid rewrite (check if the signal number
    matches a deferred virtual tgkill and apply PTRACE_SETSIGINFO before resuming with
    PTRACE_SYSCALL(signo)).
    The supervisor does NOT need to manually check SA_RESTART at the exit stop — the kernel
    handles restart/EINTR semantics automatically at signal frame building time.
    **CRITICAL: set `awaitingPassthroughExit = false` BEFORE resuming with PTRACE_SYSCALL(0).**
    **CRITICAL: set `awaitingPassthroughExit = false` BEFORE resuming with PTRACE_SYSCALL(signo).**
    If the flag remains true, the next stop (signal delivery stop or restarted syscall entry) is
    misclassified as another passthrough exit stop, causing wrong dispatch.
  - `ERESTARTNOINTR = -513`: **do NOT call PTRACE_GETSIGINFO at this syscall-exit stop** (same
    reason as ERESTARTSYS — returns synthetic SIGTRAP info, not the pending signal).
    **Do NOT manually rewind RIP** — same kernel-automatic-rewind behavior as ERESTARTSYS.
    **CRITICAL: set `awaitingPassthroughExit = false` BEFORE resuming with PTRACE_SYSCALL(0).**
    Leave RAX = ERESTARTNOINTR, do NOT touch RIP, resume with `PTRACE_SYSCALL(0)` (signal=0).
    The kernel delivers the pending signal → signal-delivery stop fires → handle there.
    The kernel rewinds RIP and restarts the syscall unconditionally regardless of SA_RESTART;
    the supervisor does not need to identify the signal to decide on restart.
    (Note: pause() and sigsuspend() use ERESTARTNOHAND, not ERESTARTNOINTR.)
  - `ERESTARTNOHAND = -514`: **do NOT call PTRACE_GETSIGINFO at this syscall-exit stop** (same
    reason — returns synthetic SIGTRAP, not the pending signal). Two valid approaches:
    **Approach A (PEEKSIGINFO/SigPnd — at exit stop):** use `PTRACE_PEEKSIGINFO` (Linux 3.12+) or
    read `/proc/PID/status` SigPnd bitmask to identify the pending signal. Then check disposition
    and take the appropriate action (EINTR or rewind+PTRACE_SYSEMU) ALL at the syscall-exit stop.
    **Approach B (PTRACE_SYSCALL(0) — defer to signal-delivery stop):** resume with PTRACE_SYSCALL(0);
    wait for signal-delivery stop; check disposition there; let the kernel handle restart/EINTR.
    **CRITICAL: do NOT mix these approaches.** The "rewind RIP by 2 bytes + PTRACE_SYSEMU" instructions
    below apply ONLY to Approach A (performed at the syscall-exit stop). With Approach B, you are at
    a signal-delivery stop (not the syscall-exit stop) and the kernel has already managed the RIP;
    do NOT manually rewind RIP from a signal-delivery stop — it will corrupt the instruction pointer.
    Then check the signal's disposition in virtual sigHandlers:
    - If a handler fires: **set `awaitingPassthroughExit = false`**, write -EINTR to RAX (do NOT rewind RIP), resume `PTRACE_SYSCALL(signo)`
    - If no handler fires **(Approach A only — at syscall-exit stop):** **set
      `awaitingPassthroughExit = false`** (CRITICAL: the flag was set at entry; if not cleared here,
      the next PTRACE_SYSEMU stop — the re-entered pause/sigsuspend entry — is misclassified as
      the expected passthrough exit, corrupting dispatch for every pause()/sigsuspend() call that
      completes after a SIG_IGN signal). Rewind RIP by 2 bytes, resume **`PTRACE_SYSEMU(0)`**
      (NOT PTRACE_SYSCALL). Do NOT set `awaitingPassthroughExit=true`. The replayed syscall arrives as a PTRACE_SYSEMU
      entry stop and goes through normal dispatch (passthrough syscalls like pause()/sigsuspend()
      will be passed through via PTRACE_SYSCALL + awaitingPassthroughExit in the normal path).
      **CRITICAL: do NOT use PTRACE_SYSCALL(0)+awaitingPassthroughExit for the RIP-rewind path.**
      PTRACE_SYSCALL from a syscall-exit stop with rewound RIP generates a syscall-ENTRY stop as
      the next stop (the thread returns to userspace at the rewound RIP and immediately re-executes
      the syscall instruction). With awaitingPassthroughExit=true, this entry stop would be
      misclassified as the expected exit stop, clearing the flag prematurely and causing the actual
      exit stop to be misclassified as a new syscall entry — silently corrupting syscall dispatch.
      The PTRACE_SYSEMU approach avoids this: the entry stop is dispatched normally (flag not set).
    Used by pause(), sigsuspend(), etc. — "no restart if a handler fires, but DO restart
    if no handler runs." This differs from ERESTARTSYS (which also checks SA_RESTART).
    **Determining "no handler fires":** check virtual sigHandlers for the signal.
    - If a custom handler is installed (handler != SigDFL && handler != SigIgn): handler fires → EINTR.
    - If SigIgn: no handler fires → rewind+replay.
    - If SigDFL: depends on the signal's default action. Use this table:
      Ignore (no handler fires → replay): SIGCHLD, SIGURG, SIGWINCH
        (genuine ignore-default signals on x86-64)
        **NOT SIGCONT (when delivered to a RUNNING process)** — SIGCONT delivered to a process
        that is already running (not in a group-stop) counts as "a signal was delivered" under
        POSIX → return EINTR. pause()/sigsuspend() must return EINTR on such SIGCONT.
        **Exception: SIGCONT ending a group-stop** — when SIGCONT resumes a process from
        SIGTSTP/SIGTTIN group-stop, the ERESTARTNOHAND logic fires differently (lines below):
        if no handler fires on SIGCONT (SIG_DFL=continue), the syscall RESTARTS; if a handler
        fires, EINTR. See the Stop signal section below for the complete group-stop path.
        **Detection: how to distinguish "SIGCONT ending a group-stop" from "SIGCONT to running process"**
        at the ERESTARTSYS/ERESTARTNOHAND exit stop: the supervisor must track whether the process
        was in a group-stop immediately before the SIGCONT was delivered. At the WIFSTOPPED stop
        that preceded the restart (the stop signal delivery stop for SIGSTOP/SIGTSTP/SIGTTIN),
        record `tracedThread.inGroupStop = true`. When SIGCONT arrives (as a signal-delivery stop)
        while `inGroupStop = true`, clear the flag — this SIGCONT is ending a group-stop.
        If `inGroupStop == false` when SIGCONT arrives, the process was running; treat as EINTR.
        For runc container pause/unpause: runc sends SIGSTOP (setting inGroupStop=true), then
        SIGCONT later — the resumed syscall should restart, not return EINTR.
        **NOT SIGRTMIN..SIGRTMAX** — ALL real-time signals have default action Terminate on Linux.
        RT signals with SIG_DFL belong in the Terminate/EINTR category below, not here.
        **NOT SIGPWR** — SIGPWR default action is Terminate on x86-64; treat as below.
      Terminate or core (counts as "handler fires" → EINTR): SIGTERM, SIGINT, SIGQUIT, SIGILL,
        SIGABRT, SIGFPE, SIGSEGV, SIGBUS, SIGSYS, SIGPIPE, SIGALRM, SIGHUP, SIGUSR1, SIGUSR2,
        SIGVTALRM, SIGXCPU, SIGXFSZ, SIGPROF, SIGPWR, and ALL SIGRTMIN..SIGRTMAX
        (ALL real-time signals have default=terminate on Linux — none are default=ignore)
      Stop (SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU with default=stop): **DO NOT replay manually.**
      **CRITICAL: clear `awaitingPassthroughExit = false` BEFORE calling `PTRACE_SYSCALL(signo)`.**
      Without this, when the process resumes from T_STOPPED (via SIGCONT), the kernel's
      ERESTARTNOHAND restart logic fires a new syscall-entry stop — which would be misclassified
      as an exit stop (awaitingPassthroughExit=true) and swallowed, corrupting all subsequent
      syscall dispatch for that thread. The clearing must happen before the stop-signal delivery.
      Deliver the stop signal with `PTRACE_SYSCALL(signo)` (Approach A) or let the kernel
      handle it (Approach B). The process stops (T_STOPPED). When SIGCONT arrives later,
      the kernel's ERESTARTNOHAND restart logic fires: if a handler fires on SIGCONT → EINTR;
      if no handler fires → the syscall is replayed (new entry stop, awaitingPassthroughExit=false,
      normal dispatch). Manual RIP rewind is WRONG for stop signals
      because the process must actually stop before replaying — if you rewind+PTRACE_SYSEMU,
      the process never stops and the SIGTSTP/SIGTTIN semantics are violated.
  - `ERESTART_RESTARTBLOCK = -516`: cause the GUEST THREAD to execute restart_syscall
    (syscall 219 on x86-64). The restart_block is per-thread kernel state; the supervisor
    cannot emulate restart_syscall itself. Instead: rewrite **`rax = 219`** (NOT orig_rax —
    at re-execution of the `syscall` instruction, the CPU reads `rax`, not `orig_rax`; the
    kernel overwrites orig_rax from rax at each new `syscall` instruction, so setting
    only orig_rax is ineffective), **set `awaitingPassthroughExit = false`** (CRITICAL: the flag
    was set at the original syscall's entry stop; if not cleared here, the next PTRACE_SYSEMU
    stop — the restart_syscall entry stop — is misclassified as the expected passthrough exit
    stop, silently swallowing the restart and corrupting dispatch), rewind RIP by 2 bytes, and
    resume with **`PTRACE_SYSEMU(0)`** in Phase 1 (NOT PTRACE_SYSCALL). **Phase 2: use
    `PTRACE_CONT(0)` instead of PTRACE_SYSEMU(0)** — Phase 2 never uses PTRACE_SYSEMU; the
    restart_syscall (219) is SCMP_ACT_ALLOW in the BPF filter so it executes directly when the
    guest re-runs the syscall instruction. Do NOT set `awaitingPassthroughExit` here (the flag
    has already been cleared above). **(Phase 1 only:)** the PTRACE_SYSEMU entry stop fires for
    restart_syscall (219); since restart_syscall is excluded from the emulation set (line below),
    the supervisor passes it through via the normal passthrough path: PTRACE_SYSCALL +
    awaitingPassthroughExit=true. The resulting syscall-exit stop is consumed by
    awaitingPassthroughExit, then PTRACE_SYSEMU. **(Phase 2:)** restart_syscall (219) is
    SCMP_ACT_ALLOW so it executes directly — no PTRACE_SYSEMU entry stop fires.
    **CRITICAL: do NOT use PTRACE_SYSCALL+awaitingPassthroughExit from the exit stop directly.**
    Resuming from a syscall-exit stop with PTRACE_SYSCALL + RIP rewind generates a syscall-ENTRY
    stop (not exit) as the first stop, misclassifying the entry stop as the expected exit stop.
    **CRITICAL:** `restart_syscall` (syscall 219 on x86-64) MUST be excluded from the
    interception set and always passed through via PTRACE_SYSCALL. It depends on kernel-private
    per-thread `restart_block` state that the supervisor cannot read or emulate.
    **Phase 2 BPF filter:** `restart_syscall` (syscall 219) MUST be classified as `SCMP_ACT_ALLOW`
    in the BPF filter (NOT USER_NOTIF). Without this, Phase 2 ERESTART_RESTARTBLOCK handling is
    broken — the re-executed syscall 219 would hit USER_NOTIF instead of passing through to the kernel.
    Same applies to rt_sigreturn (syscall 15) which is already specified as excluded from the set.
    **Phase 2 scoping note:** `ERESTART_RESTARTBLOCK` can only be observed by the supervisor in
    Phase 2 at intermediate PTRACE_SYSCALL exit stops within the fork/clone state machine (where
    the supervisor explicitly arms PTRACE_SYSCALL for the passthrough clone syscall). For
    USER_NOTIF-intercepted syscalls using FLAG_CONTINUE, the kernel returns ERESTART_RESTARTBLOCK
    directly to the guest with no supervisor exit-stop notification — the guest's C library and
    kernel handle the restart transparently. For SCMP_ACT_ALLOW-path syscalls, similarly no
    supervisor intervention. The "rewrite rax=219, rewind RIP, PTRACE_CONT(0)" Phase 2 procedure
    applies ONLY to these intermediate PTRACE_SYSCALL stops, not to a general Phase 2 supervisor
    loop. An implementer should not create a dedicated Phase 2 ERESTART_RESTARTBLOCK handler
    outside the fork/clone state machine — it would never be triggered.
    **CRITICAL:** `futex` (syscall 202), `futex_waitv` (syscall 449, Linux 5.16+), `futex_wake`
    (**syscall 454**, Linux 6.7+, **uncertain — needs orchestrator verification**: these numbers
    were proposed but verify against target kernel source before using), `futex_wait`
    (**syscall 455**, Linux 6.7+, same uncertainty), and `futex_requeue` (**syscall 456**, Linux 6.7+,
    same uncertainty — added in the same patch series as futex_wake/futex_wait; used by glibc's
    `pthread_cond_broadcast` as a single-syscall FUTEX_CMP_REQUEUE replacement) MUST NOT
    be in the interception set. The `CLONE_CHILD_CLEARTID` mechanism (used by pthread_join)
    relies on the real kernel writing 0 to `*child_tidptr` and issuing a FUTEX_WAKE on that
    address directly. Intercepting `futex(FUTEX_WAIT)` or `futex_waitv` and attempting
    VirtualTID substitution would break pthread_join in Phase 6+ (when virtualTID != hostTID).
    The futex address in the guest points to the virtualTID that the supervisor wrote there;
    the kernel's FUTEX_WAKE fires on that same address — no interception needed or desired.
    All five (`futex`, `futex_waitv`, `futex_wake`, `futex_wait`, `futex_requeue`) must be
    classified `SCMP_ACT_ALLOW` in the BPF filter (or left out of the USER_NOTIF classification
    list) for the same reason. Modern glibc ≥2.35 on Linux 5.16+ hosts may use `futex_waitv`
    in preference to `futex` for condition variable and mutex operations; `futex_wake`/
    `futex_wait` (Linux 6.7+) are their successors; `futex_requeue` (Linux 6.7+) is used by
    glibc's `pthread_cond_broadcast` — omitting any from the exclusion list would break all
    pthreads code.
  Never pass these raw values to the guest; never unconditionally convert all to EINTR.
- `runtime.LockOSThread()` on supervisor goroutine (critical — see Core Architecture)
- PTRACE_SETOPTIONS with the FULL set (matches the shim sequence step 6):
  `PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL |`
  `PTRACE_O_TRACEVFORK | PTRACE_O_TRACEEXIT | PTRACE_O_TRACEVFORKDONE | PTRACE_O_TRACESYSGOOD`
  **CRITICAL: PTRACE_O_TRACESYSGOOD is required** — without it, the SIGTRAP disambiguation
  algorithm (`WSTOPSIG(wstatus) == SIGTRAP|0x80` for syscall stops) never succeeds. Without
  PTRACE_O_TRACEVFORK, vfork events never fire. Without PTRACE_O_TRACEVFORKDONE, the vfork
  parent-unblock event is never generated. All 8 flags must be set.
- Virtual PID table: bidirectional host↔virtual PID mapping, nested `PIDNamespace` struct
- **Virtual PID assignment timing:** a new virtual PID is assigned in `PTRACE_O_TRACEFORK`/
  `PTRACE_O_TRACECLONE` stop (after the fork syscall, before the child executes). At this
  stop the child host PID is known; we allocate the next virtual PID in the namespace and
  insert the bidirectional mapping. `fork()` generates `PTRACE_EVENT_FORK`; `vfork()`
  generates `PTRACE_EVENT_VFORK` — **vfork special:** parent is kernel-blocked until child
  execves/exits; add `PTRACE_O_TRACEVFORKDONE` to SETOPTIONS to receive the done event
  (`PTRACE_EVENT_VFORK_DONE`) when the child's exec completes and the parent truly unblocks.
  For the vfork child's VirtualFD table: dup() host fds, SAME as fork. vfork uses
  `clone(CLONE_VM | CLONE_VFORK | SIGCHLD)` WITHOUT `CLONE_FILES`, so the kernel COPIES the
  fd table (it does NOT share it). The virtual fd table must also be copied with dup(). The
  parent is merely suspended until the child execs/exits — this does not change fd semantics.
  **VirtualFD table initialization timing:** create the child's VirtualFD table (dup all parent
  fds) at `PTRACE_EVENT_VFORK` time (same as fork/clone at PTRACE_EVENT_FORK/CLONE), BEFORE the
  child B_pid goroutine is spawned. The child may make syscalls (via its initial SIGSTOP and
  subsequent B_child handling) before exec; the VirtualFD table must be ready. Do NOT defer
  initialization to PTRACE_EVENT_VFORK_DONE — by then the child has already exec'd.
  **At every clone() (syscall 56) syscall-entry stop, the supervisor must:**
  1. Read flags (RDI), parent_tidptr (RDX), child_tidptr (R10 = arg4 on x86-64 standard order;
     tls = R8 = arg5; x86-64 does NOT use CONFIG_CLONE_BACKWARDS) from registers via PTRACE_GETREGS.
     **MUST save these at entry stop:** `tracedThread.pendingCloneFlags = regs.RDI`.
     **Conditionally save** tidptr addresses ONLY when the corresponding flag is set:
     - If `flags & CLONE_PARENT_SETTID != 0`: `tracedThread.pendingParentTidPtr = uintptr(regs.RDX)`
       (RDX = arg3 = parent_tidptr; kernel writes virtualTID here at PTRACE_EVENT_CLONE)
     - If `flags & CLONE_PIDFD != 0` AND `flags & CLONE_PARENT_SETTID == 0`:
       `tracedThread.pendingPidfdPtr = uintptr(regs.RDX)` (RDX = arg3 = same parent_tidptr field;
       CLONE_PIDFD uses RDX as its output pointer for the pidfd, separate from CLONE_PARENT_SETTID).
       **CLONE_PIDFD writes to RDX, NOT R10.** If both CLONE_PIDFD and CLONE_PARENT_SETTID are
       set simultaneously, **return EINVAL** in Phase 2+ (full CLONE_PIDFD support) — the Linux
       kernel explicitly rejects this combination (`kernel/fork.c`). **Phase 1 exception:** in
       Phase 1, CLONE_PIDFD is stripped from the flags before clone executes (see Phase 1
       CLONE_PIDFD handling). In Phase 1, when CLONE_PIDFD and CLONE_PARENT_SETTID are BOTH set,
       strip CLONE_PIDFD and allow the clone to proceed with CLONE_PARENT_SETTID semantics — do
       NOT return EINVAL in Phase 1 for this combination (the kernel would reject it, but the
       supervisor intercepts before execution). The EINVAL applies only when Phase 2+ actually
       passes CLONE_PIDFD to the real kernel. **Do NOT write -1 to *RDX** when both flags are
       set: CLONE_PARENT_SETTID owns *RDX (the supervisor writes virtualTID there at
       PTRACE_EVENT_CLONE). Writing -1 at the syscall-exit stop would OVERWRITE the virtualTID.
       Only write -1 to *RDX for CLONE_PIDFD without CLONE_PARENT_SETTID.
     - If `flags & CLONE_CHILD_SETTID != 0`: `tracedThread.pendingChildTidPtr = uintptr(regs.R10)`
       (R10 = arg4 = child_tidptr — x86-64 uses the standard (non-backwards) clone ABI:
       `clone(flags, newsp, parent_tidptr, child_tidptr, tls)` → arg4=R10=child_tidptr, arg5=R8=tls.
       CONFIG_CLONE_BACKWARDS only applies to x86-32 and other non-x86-64 architectures;
       x86-64 does NOT have this backwards ordering. Do NOT use R8 for child_tidptr on x86-64.)
     - Otherwise: leave all fields at their zero values (0 = "not set" sentinel)
     Do NOT unconditionally save RDX and R10 — those registers may contain unrelated values
     when the flags are absent, and writing them to the tidptr fields causes spurious
     process_vm_writev calls to garbage addresses at PTRACE_EVENT_CLONE time.
     After PTRACE_SETREGS (if stripping namespace flags), the original register values are gone;
     this save is the only opportunity to capture them before the state machine needs them at
     PTRACE_EVENT_CLONE time.
  2. Then branch:
  - Flags with `CLONE_NEW*` bits set → handle as namespace-creating clone (see above or Phase 6)
  - Flags without any `CLONE_NEW*` bits → pass through to real kernel (PTRACE_SYSCALL)
  **`clone3` (syscall 435) always returns ENOSYS**, regardless of namespace flags. This forces
  glibc/musl to fall back to `clone()`, which the supervisor handles above. Do NOT apply the
  flags-inspection branching to clone3. The always-ENOSYS policy for clone3 eliminates the need
  to read `clone_args` structs in Phase 1. **CRITICAL: clone3 ENOSYS is a pure synthesis —
  do NOT set `awaitingPassthroughExit=true` for clone3. There is no syscall-exit stop to
  await; the supervisor responds via USER_NOTIF (Phase 2) or PTRACE_SYSEMU synthesis (Phase 1)
  without FLAG_CONTINUE. Setting `awaitingPassthroughExit=true` would leave it permanently
  set, causing the next USER_NOTIF/ptrace stop for that thread to be misclassified as the
  phantom clone3 exit.**
  **clone3 permanence policy (Phase 1-5):** returns ENOSYS in Phases 1 through 5 to force
  glibc's ENOSYS fallback to clone(). **Phase 6+ overrides this policy:** clone3 emulation is
  implemented in Phase 6 (see Phase 6 implementation list) to support runc 1.2+
  CLONE_INTO_CGROUP atomic placement. (Alpine Linux / musl does not use clone3 at all;
  Alpine support does not require clone3 emulation.) The "permanence" here means Phase 1-5 only — Phase 6+ actively implements it.
  clone3 supports CLONE_INTO_CGROUP (atomically place child into a specific cgroup)
  which has no clone() equivalent. Known limitation for Phase 1-5: container runtimes using clone3 with
  CLONE_INTO_CGROUP will fall back to a separate clone()+cgroup-write sequence, or fail if they
  don't have a fallback. **Alpine Linux (musl libc) is NOT affected:** musl 1.2.5 does not use
  clone3 at all (verified against upstream musl 1.2.5 source — no clone3 references anywhere in
  src/thread/). Alpine containers fork and create threads via classic clone() and work correctly
  under the always-ENOSYS policy. glibc-based images also handle ENOSYS gracefully via fallback.
  **IMPORTANT: verify runc version compatibility.** runc 1.2+ (October 2024) may have removed
  the clone() fallback in favor of exclusive clone3() use for `runc init` with CLONE_INTO_CGROUP.
  If the target dockerd ships runc ≥ 1.2, the always-ENOSYS policy for clone3 would cause
  container creation to fail with ENOSYS. In that case, Phase 6 requires implementing clone3
  emulation (translate clone_args to clone() call + handle CLONE_INTO_CGROUP via cgroup.procs write).
  Check the moby source's vendored runc version and Moby's current seccomp profile for clone3
  before committing to the always-ENOSYS approach for Phase 6.
  **Uncertain — needs orchestrator verification** of current runc/Moby clone3 status.
  **Phase 6 BPF reclassification:** when Phase 6 implements clone3 emulation, the BPF filter
  must be updated: `clone3` still uses `SECCOMP_RET_USER_NOTIF` (unchanged from Phase 2), but
  the USER_NOTIF handler switches from "always return ENOSYS" to "emulate via clone() + process_vm_readv
  to read clone_args.flags." The BPF filter itself does NOT need to change; only the handler logic
  changes. **Do NOT reclassify to SCMP_ACT_ALLOW for Phase 6** — clone3 must always go through
  the supervisor so it can inspect clone_args.flags via process_vm_readv (BPF cannot inspect
  pointer contents; the supervisor must dereference the guest pointer).
  **Phase 2 BPF filter classification:** `clone3` MUST be classified as `SECCOMP_RET_USER_NOTIF`
  (numeric value `0x7fc00000`; this is the raw BPF return value for the USER_NOTIF action.
  In Go: `golang.org/x/sys/unix` may not export this name directly — use the raw constant
  `uint32(0x7fc00000)` or check if your Go version exports `unix.SECCOMP_RET_USER_NOTIF`.
  Equivalent to libseccomp `SCMP_ACT_NOTIFY`. Do NOT confuse with `SECCOMP_RET_TRACE = 0x7ff00000`
  or `SECCOMP_RET_ALLOW = 0x7fff0000`.)
  in the Phase 2 BPF filter, NOT `SCMP_ACT_ALLOW`. With `seccomp=unconfined` (no outer Docker
  seccomp), an ALLOW-classified clone3 would reach the kernel and succeed — creating a real
  thread/process that bypasses the intended ENOSYS. Only USER_NOTIF ensures the supervisor
  intercepts clone3 and returns ENOSYS in all deployment modes including seccomp=unconfined.
  **Under vanilla `docker run` (Moby default seccomp):** the outer Docker seccomp ERRNO(ENOSYS)
  for clone3 has lower numeric value (0x00050000) than USER_NOTIF (0x7fc00000), so the outer
  seccomp wins and clone3 never reaches the supervisor's USER_NOTIF handler. The ENOSYS is
  returned by the outer seccomp, not the supervisor. The USER_NOTIF classification for clone3
  is effectively dead code in vanilla docker run (benign — outcome is identical). It matters
  only for `seccomp=unconfined` deployments where no outer seccomp exists.

  
  **`vfork()` (syscall 58) requires a SEPARATE handler** — it is NOT a `clone()` variant from
  the PTRACE_SYSEMU perspective (it has its own syscall number and no flags argument). Handle
  vfork as PTRACE_SYSCALL passthrough (same as non-namespace clone); it generates
  `PTRACE_EVENT_VFORK`. The branching logic above handles clone/clone3 but NOT syscall 58.

  `clone()` without namespace flags generates `PTRACE_EVENT_CLONE` after the kernel creates
  the child. For this to happen, the supervisor must resume with `PTRACE_SYSCALL` (not
  PTRACE_SYSEMU) at the syscall-entry stop, letting the kernel execute the clone.
  **Phase 2 entry point:** In Phase 2, fork/clone arrive via USER_NOTIF (not a PTRACE_SYSEMU
  entry stop). The supervisor responds with `SECCOMP_USER_NOTIF_FLAG_CONTINUE` (FLAG_CONTINUE)
  so the kernel actually executes the syscall and fires PTRACE_EVENT_FORK/CLONE. The state
  machine "entry stop → PTRACE_SYSCALL" in Phase 1 becomes "USER_NOTIF → NOTIF_SEND(FLAG_CONTINUE)"
  in Phase 2 — the intermediate PTRACE_SYSCALL steps (from PTRACE_EVENT_* through syscall-exit)
  remain unchanged (see Phase 2+ difference note below for only the FINAL PTRACE_SYSEMU→PTRACE_CONT).
  **CRITICAL — Phase 2 fork/vfork failure (kernel returns -EAGAIN or -ENOMEM):** A failed fork
  in Phase 2 does NOT generate PTRACE_EVENT_FORK and does NOT generate a syscall-exit stop (since
  the fork path used USER_NOTIF + FLAG_CONTINUE, not PTRACE_SYSCALL). If `awaitingPassthroughExit`
  was set during the USER_NOTIF handling, it MUST be cleared at PTRACE_EVENT_FORK/VFORK time (not
  at USER_NOTIF time). **Do NOT set `awaitingPassthroughExit=true` during the USER_NOTIF handler for
  fork/vfork in Phase 2.** Instead, set it at PTRACE_EVENT_FORK/VFORK time — this way, a failed fork
  (no PTRACE_EVENT_FORK) leaves the flag false, and the next syscall dispatch proceeds correctly.
  On successful fork: PTRACE_EVENT_FORK fires → set `awaitingPassthroughExit=true` → PTRACE_SYSCALL
  → syscall-exit stop clears it. The fork-failure (no event, no exit stop) is then handled correctly.
  **fork() (syscall 57) uses the SAME 3-stop parent state machine as non-namespace clone():**
  **CRITICAL: fork() (SYSCALL_DEFINE0) takes NO user-space arguments.** Do NOT read RDI as
  clone_flags — fork() has no flags argument and RDI contains whatever the previous context left
  there. The clone_flags for fork() are fixed by the kernel as `SIGCHLD`. Skip the
  `pendingCloneFlags`, `pendingParentTidPtr`, `pendingChildTidPtr`, and CLONE_SETTID/CLEARTID
  register-reading logic that applies to clone() — none of these flags can be set for fork().
  ```
  entry stop             → **set awaitingPassthroughExit=true** → ptrace(PTRACE_SYSCALL) → ...
  PTRACE_EVENT_FORK stop → handle: alloc VirtualPID; (flag already true from entry)
                         → ptrace(PTRACE_SYSCALL) → ...
  syscall-exit stop      → consume: clear awaitingPassthroughExit; RAX contains child hostPID
                           **Rewrite RAX to child's VirtualPID in parent's PID namespace — only if
                           `int64(RAX) >= 0` (success). Interpret RAX as SIGNED int64 (not uint64):
                           a failed fork returns a negative errno like -EAGAIN, stored as a large
                           uint64 (0xFFFFFFFFFFFFFFF5). Testing `regs.Rax >= 0` on uint64 is ALWAYS
                           true; you must test `int64(regs.Rax) >= 0`. Alternatively: test
                           `regs.Rax <= 0xFFFFFFFFFFFFF000` (Linux MAX_ERRNO threshold). If RAX
                           represents a negative errno (fork failed, e.g., -EAGAIN from
                           RLIMIT_NPROC), do NOT rewrite — return the errno as-is. A failed fork()
                           never generates PTRACE_EVENT_FORK, so there is no child and no virtualPID
                           to write; overwriting RAX would replace the errno with a garbage value.**
                           (kernel places hostPID in RAX on success; parent must see virtualPID)
                         → ptrace(PTRACE_SYSEMU)
  ```
  Do NOT resume with PTRACE_SYSEMU after PTRACE_EVENT_FORK — the same syscall-exit stop
  must be consumed (same ORIG_RAX/RAX mismatch bug applies if skipped).
  **Full parent state machine for non-namespace clone (MUST follow this exact order):**
  ```
  entry stop  → **set awaitingPassthroughExit=true** (BEFORE calling PTRACE_SYSCALL) → ptrace(PTRACE_SYSCALL) → ...
               **CRITICAL: set flag at ENTRY, not at PTRACE_EVENT_CLONE.** If clone fails
               (e.g., -ENOMEM), PTRACE_EVENT_CLONE never fires and the syscall-exit stop
               arrives directly. Without the flag set at entry, the failed-clone exit stop is
               misclassified as a new syscall entry (ORIG_RAX=56=clone, RAX=-ENOMEM → wrong dispatch).
  PTRACE_EVENT_CLONE stop → handle: alloc VirtualPID; (awaitingPassthroughExit already true)
                          → if CLONE_PARENT_SETTID: process_vm_writev(parentHostPID,
                               *tracedThread.pendingParentTidPtr ← virtualTID)
                          → if CLONE_CHILD_SETTID: process_vm_writev(childHostPID,
                               *tracedThread.pendingChildTidPtr ← virtualTID)
                          → if CLONE_THREAD was set: **append child Process to leader.threads**
                            (look up the leader via `Simulation.Processes[callerProcess.hostTGID]`,
                            then `leader.threads = append(leader.threads, childProcess)`).
                            This is CRITICAL: capset propagation, noNewPrivs propagation, setsid
                            propagation, and SIGCHLD-after-leader-exit all iterate `leader.threads`.
                            Without appending here, all of those operations silently no-op for the
                            new thread. **DO NOT add CLONE_THREAD children to `callerProcess.children`**
                            — threads are NOT waitable by their process-group parent via wait4(),
                            SIGCHLD must NOT fire when individual threads exit (only when the entire
                            thread group exits), and orphan reparenting does NOT apply to threads.
                            Adding CLONE_THREAD children to `children` corrupts wait4(), SIGCHLD, and
                            orphan handling. ONLY non-CLONE_THREAD clones are added to `children`.
                          → set child Process.parent:
                            - **If `CLONE_THREAD` flag is set** (new thread in same process group):
                              `child.parent = callerProcess.parent` (same as the calling thread's
                              parent — all threads in a thread group share the same real_parent in
                              Linux, which is the thread group leader's parent). NOT `callerProcess`.
                              `getppid()` from any thread in the group returns the leader's parent's
                              virtualPID. Do NOT use `callerProcess` for CLONE_THREAD clones.
                            - **Normally (non-CLONE_THREAD):** `child.parent = callerProcess` (caller becomes parent).
                              **Add child to `callerProcess.children` slice:** `callerProcess.children = append(callerProcess.children, childProcess)`.
                              This enables wait4(), SIGCHLD synthesis, and orphan-detection for normal forks.
                            - **If `CLONE_PARENT` flag is set (`flags & CLONE_PARENT != 0`)**:
                              `child.parent = callerProcess.parent` (child becomes a SIBLING of
                              the caller, NOT a child). Linux `CLONE_PARENT` makes the new
                              process's parent the same as the calling process's parent.
                              `getppid()` in the child must return the caller's parent's
                              VirtualPID, not the caller's. The caller's children list is NOT
                              updated; instead the caller's parent's children list gains the
                              new child. Daemonization patterns (double-fork with CLONE_PARENT)
                              and some container init helpers use this flag. **Uncertain — needs
                              orchestrator verification** of whether runc/containerd use this in
                              standard container creation; may be P3 for typical OCI workloads.
                          (do this BEFORE resuming with PTRACE_SYSCALL;
                           **timing note:** at PTRACE_EVENT_CLONE, the parent is stopped but the
                           child's PTRACE stop (SIGSTOP from PTRACE_O_TRACECLONE) has NOT yet
                           been observed — however, PTRACE_O_TRACECLONE guarantees the kernel
                           injects a SIGSTOP into the child before any child user code runs, so
                           the child cannot have read *child_tidptr yet; process_vm_writev is safe)
              → ptrace(PTRACE_SYSCALL) → ...
  syscall-exit stop → consume: clear awaitingPassthroughExit; RAX contains child hostPID or errno
              **Rewrite RAX ONLY if int64(RAX) >= 0 (clone succeeded).** If RAX is negative (e.g.,
              -EAGAIN from RLIMIT_NPROC, -ENOMEM, -EINVAL), do NOT rewrite — return the errno
              as-is. A failed clone() never generates PTRACE_EVENT_CLONE, so no virtualPID was
              allocated; overwriting RAX would replace the errno with garbage. (Same rule as fork.)
              **On success:** rewrite RAX to child's VirtualTID (for CLONE_THREAD) or VirtualPID
              (for non-CLONE_THREAD) in parent's PID namespace (all phases). For CLONE_THREAD
              clones (pthread_create), the caller expects the new THREAD's TID in RAX (not TGID);
              write the new thread's virtualTID. For non-CLONE_THREAD (fork/clone), write the new
              process's virtualPID. These are equal for non-CLONE_THREAD (virtualTID = virtualPID
              for single-threaded processes), but differ for CLONE_THREAD where virtualTID is a
              new counter allocation distinct from any virtualPID/TGID.
              → ptrace(PTRACE_SYSEMU) → (resume normal SYSEMU interception)
  ```
  **CRITICAL:** After PTRACE_EVENT_CLONE, do NOT immediately resume with PTRACE_SYSEMU —
  the kernel still produces a syscall-exit stop on the PARENT (clone's return value = child PID
  in RAX). Skipping it causes the next PTRACE_SYSEMU to fire at the stale exit stop, which is
  misread as a syscall-entry stop (ORIG_RAX/RAX mismatch → wrong syscall number dispatched).
  Use the `awaitingPassthroughExit` flag (same as other PTRACE_SYSCALL passthroughs).
  **Phase 2+ difference:** In Phase 2, seccomp-unotify handles syscall interception — for
  standard (non-namespace) fork/clone, do NOT use PTRACE_SYSEMU. Replace only the FINAL
  `→ ptrace(PTRACE_SYSEMU)` in each state machine with `→ ptrace(PTRACE_CONT)`.
  **Exception (hybrid mode):** namespace-creating clone() (CLONE_NEW* flags) requires PTRACE_SYSEMU
  in Phase 2 because PTRACE_SETREGS cannot be used during USER_NOTIF. In hybrid mode, clone()
  with CLONE_NEW* is classified as SCMP_ACT_ALLOW in the BPF filter so PTRACE_SYSEMU catches it
  BEFORE seccomp — it NEVER hits USER_NOTIF. See the Phase 2 namespace clone section below. **The intermediate `→ ptrace(PTRACE_SYSCALL)` steps
  MUST remain as PTRACE_SYSCALL in Phase 2** — they are needed to capture the syscall-exit stop
  **Phase 2 entry step mapping:** in Phase 2, the "entry stop → set awaitingPassthroughExit=true
  → PTRACE_SYSCALL" Phase 1 first step becomes "USER_NOTIF → set awaitingPassthroughExit=true
  → NOTIF_SEND(FLAG_CONTINUE)". Set awaitingPassthroughExit=true BEFORE calling NOTIF_SEND, then
  FLAG_CONTINUE lets the kernel execute fork/clone, generating PTRACE_EVENT_FORK/CLONE. The
  intermediate PTRACE_SYSCALL step (at PTRACE_EVENT_FORK/CLONE) proceeds as in Phase 1.
  of the fork/clone syscall (at which RAX is rewritten to virtualPID). PTRACE_CONT instead of
  PTRACE_SYSCALL at those intermediate steps would skip the syscall-exit stop, leaving the parent
  with the real hostPID in RAX instead of virtualPID.
  **Phase 2 concern:** using PTRACE_SYSCALL from a ptrace-event stop (PTRACE_EVENT_CLONE) fires
  the syscall-exit stop of the ONGOING fork/clone syscall — NOT a new syscall's entry stop.
  This is safe: after the exit stop is handled and the supervisor resumes with PTRACE_CONT, the
  next syscall arming reverts to USER_NOTIF only (no PTRACE_SYSEMU conflict). The intermediate
  PTRACE_SYSCALL does NOT cause double-handling because it fires at the fork/clone exit boundary,
  not at a new syscall's entry.
  **vfork() state machine (DIFFERENT from clone — 3 extra stops, not 2, when child execs):**
  Because `PTRACE_O_TRACEVFORKDONE` is set in SETOPTIONS (see step 6), vfork generates an
  EXTRA `PTRACE_EVENT_VFORK_DONE` stop on the parent after the child **successfully** execs or
  exits (fires on **BOTH successful exec AND _exit** — the kernel calls mm_release() in both
  cases). **CRITICAL: a FAILED execve (e.g. ENOENT) does NOT fire PTRACE_EVENT_VFORK_DONE.**
  When the vfork child calls execve and it fails, mm_release() is NOT called (the child retains
  its mm), so the parent stays blocked. The supervisor will see a syscall-exit stop on the child
  with RAX=-ENOENT (the failed execve) while awaitingPassthroughExit is still true from the
  vfork entry — the supervisor must handle this as a normal child execve-exit stop without
  generating VFORK_DONE. The parent unblocks only when the child subsequently calls _exit()
  (which does call mm_release() → PTRACE_EVENT_VFORK_DONE).
  ```
  entry stop              → **set awaitingPassthroughExit=true** → ptrace(PTRACE_SYSCALL) → ...
  PTRACE_EVENT_VFORK stop → handle: alloc VirtualPID; (flag already true from entry)
                          → ptrace(PTRACE_SYSCALL) → ...
  PTRACE_EVENT_VFORK_DONE → handle: parent unblocked (child execed OR exited via _exit)
                          → ptrace(PTRACE_SYSCALL) → ...
  syscall-exit stop       → consume: rewrite RAX to child's VirtualPID in parent's PID
                            namespace ONLY if int64(RAX) >= 0 (vfork succeeded). On failure
                            (-EAGAIN, -ENOMEM, etc.), leave RAX unchanged — a failed vfork
                            never generates PTRACE_EVENT_VFORK, so no virtualPID was allocated.
                          → ptrace(PTRACE_SYSEMU)
  ```
  **vfork child calls `_exit()` without exec:** PTRACE_EVENT_VFORK_DONE IS generated (same
  as the exec case). The Linux kernel fires it from `mm_release()` which is called on BOTH exec
  AND exit when the child used CLONE_VM (vfork). Per `ptrace(2)` man page: "the parent will stop
  after the child has called exec(2) or exited." The 4-stop path (entry → PTRACE_EVENT_VFORK →
  PTRACE_EVENT_VFORK_DONE → syscall-exit) applies universally — there is NO special 3-stop case.
  The `awaitingPassthroughExit` flag handles VFORK_DONE in both cases identically: don't clear the
  flag at VFORK_DONE, resume PTRACE_SYSCALL, wait for syscall-exit stop to clear the flag.
  Do NOT resume with PTRACE_SYSEMU after PTRACE_EVENT_VFORK or PTRACE_EVENT_VFORK_DONE —
  two more stops follow each (in the exec case). Use `awaitingPassthroughExit` to track that a syscall-exit is
  still pending when PTRACE_EVENT_VFORK_DONE arrives.
  **Phase 2 vfork state machine:** **`vfork` (syscall 58) MUST be classified as
  `SECCOMP_RET_USER_NOTIF` in the Phase 2 BPF filter — NOT `SCMP_ACT_ALLOW`.** If classified
  as ALLOW, the kernel executes vfork without a USER_NOTIF, `awaitingPassthroughExit` is never
  set, and the parent's RAX is never rewritten to the child's virtualPID.
  In Phase 2, replace the ENTRY "entry stop → PTRACE_SYSCALL"
  with "USER_NOTIF → NOTIF_SEND(FLAG_CONTINUE) [do NOT set awaitingPassthroughExit here]".
  **CRITICAL: do NOT set `awaitingPassthroughExit=true` at the USER_NOTIF step.** For Phase 2,
  a FAILED vfork (kernel returns -EAGAIN) produces no PTRACE_EVENT_VFORK and no syscall-exit stop
  after FLAG_CONTINUE — if awaitingPassthroughExit is set at USER_NOTIF, it stays true forever
  and the next USER_NOTIF from this thread is misclassified as an exit stop. Instead, set it at
  PTRACE_EVENT_VFORK time (only on success). The intermediate PTRACE_SYSCALL steps remain
  unchanged. Only the FINAL `→ PTRACE_SYSEMU` becomes `→ PTRACE_CONT`:
  ```
  USER_NOTIF → NOTIF_SEND(FLAG_CONTINUE) → ...  [awaitingPassthroughExit NOT set here]
  PTRACE_EVENT_VFORK stop → handle: alloc VirtualPID; set awaitingPassthroughExit=true HERE
                           → ptrace(PTRACE_SYSCALL) → ...
  PTRACE_EVENT_VFORK_DONE → handle: parent unblocked; don't clear flag
                           → ptrace(PTRACE_SYSCALL) → ...
  syscall-exit stop → consume: clear awaitingPassthroughExit; rewrite RAX to virtualPID
                    → ptrace(PTRACE_CONT)  ← Phase 2 replaces PTRACE_SYSEMU
  ```
  For a FAILED vfork in Phase 2 (no PTRACE_EVENT_VFORK fires): awaitingPassthroughExit
  was never set → next USER_NOTIF processes normally.
  **CRITICAL — vfork child's execve FAILS (e.g. ENOENT):** a FAILED execve does NOT call
  `mm_release()` — the child's address space is NOT replaced; PTRACE_EVENT_VFORK_DONE does NOT
  fire. The parent remains kernel-blocked. The child's execve generates only a normal
  syscall-exit stop (ORIG_RAX=59, RAX=-ENOENT). The child then continues executing; eventually
  it calls `_exit()`, at which point `mm_release()` IS called and PTRACE_EVENT_VFORK_DONE fires
  on the parent, unblocking it. There is exactly ONE PTRACE_EVENT_VFORK_DONE per vfork,
  regardless of how many execve attempts the child makes.
  **Parent state during child's failed execve:** after PTRACE_EVENT_VFORK, the parent's
  `awaitingPassthroughExit=true` remains set and the parent stays blocked waiting for
  PTRACE_EVENT_VFORK_DONE. The child's failed-execve syscall-exit stop is dispatched ONLY to
  the child's B_pid goroutine (not to the parent's). The parent's B_pid goroutine ignores child
  events — it is blocked waiting for its own PTRACE_EVENT_VFORK_DONE via `wait4`. No special
  handling in the parent's B_pid goroutine is needed for child execve failures; the parent simply
  waits until PTRACE_EVENT_VFORK_DONE arrives from the child's eventual `_exit()`.
  **Child's syscalls after failed exec:** the child's failed execve generates a syscall-exit stop
  on the child. The child's B_pid goroutine handles it normally (awaitingPassthroughExit on
  the CHILD, if set by the child's execve entry stop). At the failed-execve syscall-exit stop:
  **leave RAX = -ENOENT (or the actual POSIX errno) as returned by the kernel; do NOT rewrite RAX.**
  Unlike fork/clone where RAX is always rewritten to virtualPID, execve's failure return value
  must be passed through unchanged to the child, which continues executing and sees ENOENT from
  its execve() call. Also clear `pendingExecPath`, `pendingExecDirfd`, and `pendingExecFlags`
  on the child's tracedThread — the failed execve leaves these fields stale. Between the failed
  exec and the eventual _exit, the child may make other syscalls — all dispatched normally to the
  child's B_pid.
  **awaitingPassthroughExit and PTRACE_EVENT_VFORK_DONE interaction:** PTRACE_EVENT_VFORK_DONE
  is a ptrace-event stop (wstatus >> 16 != 0), NOT a syscall-exit stop (WSTOPSIG != SIGTRAP|0x80).
  When B_pid receives PTRACE_EVENT_VFORK_DONE while awaitingPassthroughExit=true, it should
  NOT clear the flag — the syscall-exit stop is STILL pending after VFORK_DONE. Handle VFORK_DONE
  (record child-exec-complete), resume with PTRACE_SYSCALL, THEN wait for the syscall-exit stop
  (which WILL have WSTOPSIG == SIGTRAP|0x80), clear the flag, and resume with PTRACE_SYSEMU.
  A single bool awaitingPassthroughExit is sufficient for clone/fork (1 extra stop) and vfork
  (2 extra stops) because the flag stays set until the actual syscall-exit stop is received,
  regardless of intervening event stops.
  Without PTRACE_SYSCALL passthrough for clone, no child process is ever created.
  **`execve()` (syscall 59) state machine — DIFFERENT from fork/clone (NO syscall-exit stop):**
  execve CANNOT be emulated via PTRACE_SYSEMU (the supervisor cannot load the new binary
  itself). Must use PTRACE_SYSCALL to let the kernel execute it. With PTRACE_O_TRACEEXEC set,
  the PTRACE_EVENT_EXEC stop REPLACES the normal syscall-exit stop — no separate exit stop fires:
  ```
  entry stop (Phase 1 only) → **SAVE the path argument** AND **set awaitingPassthroughExit=true**
                         (for VFS mode lookup at PTRACE_EVENT_EXEC AND for failed execve detection):
                         - execve (syscall 59): path is in RDI (first arg)
                         - execveat (syscall 322): dirfd is RDI, path is RSI (second arg)
                         Read the path string from guest memory via process_vm_readv; for execveat,
                         also save dirfd from RDI (to resolve relative paths against it).
                         Store as tracedThread.pendingExecPath (and pendingExecDirfd for execveat,
                         and pendingExecFlags=R8 for execveat; pendingExecFlags=0 for execve).
                         **awaitingPassthroughExit=true is required** so the failed-execve detection
                         at the syscall-exit stop can fire (it checks this flag).
  **Phase 2 path saving:** In Phase 2, execve hits USER_NOTIF (no PTRACE_SYSEMU entry stop).
  `seccomp_notif.data.args[N]` mirrors the syscall ABI: args[0]=RDI, args[1]=RSI, etc.
  - execve (syscall 59): path is args[0] (RDI)
  - execveat (syscall 322): dirfd is args[0] (RDI), path is args[1] (RSI)
  Save path from the correct args index and (for execveat) dirfd from args[0] into
  tracedThread.pendingExecPath and pendingExecDirfd BEFORE responding with CONTINUE.
  **execveat with AT_EMPTY_PATH** (fexecve pattern): when `flags & AT_EMPTY_PATH` and path is ""
  (empty string), the exec operates on the FILE referred to by dirfd directly (not a directory
  lookup). In this case: (1) look up `fdEntry[virtualDirfd].virtualPath` AT EXEC ENTRY TIME
  (while the fd is still in the table); (2) save that resolved path as `pendingExecPath`. Do NOT
  save only the dirfd integer and defer the path lookup to PTRACE_EVENT_EXEC — the dirfd is
  O_CLOEXEC in the `fexecve()` pattern (glibc opens the binary with `open(O_RDONLY|O_CLOEXEC)`),
  so step (2) of the PTRACE_EVENT_EXEC handler (cloexec cleanup) removes it from the VirtualFD
  table BEFORE step (3)'s SUID lookup can find it. Saving the virtualPath at entry avoids this
  ordering hazard. `fexecve()` in glibc uses exactly this AT_EMPTY_PATH pattern on Linux 3.19+.
  **fdKindMemfd dirfd special case:** when the dirfd refers to a `fdKindMemfd` VirtualFD,
  the supervisor holds the real memfd fd, but the virtualDirfd integer is NOT in the guest's
  kernel fd table — passing `execveat(virtualDirfd, "", ...)` to the kernel returns EBADF.
  runc 1.1+ uses exactly this pattern (`runc init` copies itself into a memfd and calls
  `execveat(memfd_vfd, "", argv, envp, AT_EMPTY_PATH)` for the container init binary). Fix:
  at execveat entry, if `fdEntry[virtualDirfd].kind == fdKindMemfd`, rewrite the syscall to
  use the supervisor's real hostFD path: rewrite dirfd register (RDI for execveat on x86-64)
  to the integer `AT_FDCWD (-100)` and rewrite the path register (RSI) to a GUEST-MEMORY
  POINTER containing the string `/proc/<supervisor_pid>/fd/<hostFD>\0`. **Critical — RSI holds
  a pointer, not a string:** the supervisor must write the path string into guest memory via
  `process_vm_writev` and set RSI to the guest-side address. Use the x86-64 red zone (128 bytes
  below RSP, guaranteed not clobbered while the thread is ptrace-stopped): compute
  `path_addr = regs.Rsp - 128`, write the NUL-terminated path string there via `process_vm_writev`,
  then set RSI = path_addr. The path is at most ~40 bytes (`/proc/NNNNNN/fd/MMMMMM\0`), well
  within the 128-byte red zone. Set AT_EMPTY_PATH=false (clear the 0x1000 bit in the flags register
  R8) so the kernel treats RSI as a regular path, not an fd-backed empty path.
  Alternatively (Phase 2+), use `SECCOMP_IOCTL_NOTIF_ADDFD` to inject the hostFD into the
  guest's kernel fd table at a chosen fd number, then rewrite dirfd to that injected number.
  The `/proc/<supervisor_pid>/fd/<hostFD>` rewrite is simpler and works in Phase 1+.
  Save the resolved path (via `readlink(/proc/<supervisor_pid>/fd/<hostFD>)` → `/memfd:<name>`)
  as `pendingExecPath` for the PTRACE_EVENT_EXEC handler to use in step (3) SUID lookup
  (memfds never have setuid bits, but the path must be non-empty for the lookup to complete).
                       → ptrace(PTRACE_SYSCALL) → ...
  PTRACE_EVENT_EXEC    → handle (using the path saved at entry stop):
                           (1) auxv AT_SYSINFO_EHDR zeroing (unconditional; RSP walk required)
                           (2) remove cloexec VirtualFDs from the fd table
                           (3) apply virtual SUID transitions from the new binary's mode bits
                             (look up the SAVED path in the VFS to get InodeMeta.Mode, check setuid/setgid bits).
                             **CRITICAL: check the mount's `NoSUID` flag first.** If the mount
                             containing the executed binary has `NoSUID=true`, do NOT apply any
                             SUID/SGID transitions — the kernel suppresses them for MS_NOSUID mounts.
                             runc mounts `/proc`, `/sys`, `/dev/pts`, and many bind mounts with MS_NOSUID;
                             a SUID binary on such a mount must NOT escalate virtual credentials.
                           (4) stale sibling thread cleanup (if multi-threaded exec)
                           (5) **reset signal dispositions in sharedSigHandlers**: POSIX/Linux requires
                             that all custom handlers (handler != SigDFL && handler != SigIgn) be reset
                             to SigDFL on successful execve. SigIgn dispositions ARE PRESERVED (the
                             handler field stays SigIgn). However, **ALL `sa_flags` are cleared to 0
                             for every entry**, including entries that retain SigIgn — this is what
                             the Linux kernel's `flush_signal_handlers()` does (`sig->action[i].sa.sa_flags = 0`
                             unconditionally). This means SA_NOCLDWAIT, SA_NOCLDSTOP, SA_RESTART,
                             SA_SIGINFO, and all other flags are zeroed at execve, even for SIG_IGN
                             sigaction entries. Walk sharedSigHandlers: (a) reset custom handlers to
                             SigDFL, (b) clear sa_flags to 0 for every entry including SigIgn.
                             Failing to do this causes the new process image to inherit signal handlers
                             from the pre-exec image, breaking SA_RESTART checks, SIGTERM-immunity
                             logic, and SA_SIGINFO handler decisions. Also: a SIGCHLD SIG_IGN entry
                             that had SA_NOCLDWAIT (zombie suppression) before exec would incorrectly
                             continue suppressing zombies after exec if sa_flags is not cleared.
                           (6) **reset `Process.pdeathsig = 0` only if a SUID/SGID transition
                             occurred** (i.e., the new binary has SUID/SGID bits and virtual
                             credential elevation happened). Linux resets PR_SET_PDEATHSIG only
                             for `secureexec` (SUID/SGID) transitions (`fs/exec.c:setup_new_exec`);
                             ordinary execve preserves pdeathsig. Container runtimes and Go's
                             `SysProcAttr.Pdeathsig` rely on pdeathsig surviving non-SUID execve.
                             Do NOT unconditionally reset on every execve.
                            (7) **set `awaitingPassthroughExit = false`** — CRITICAL: the flag
                             was set at the entry stop to detect failed execve. At PTRACE_EVENT_EXEC,
                             the execve SUCCEEDED and the exit stop will NOT fire (PTRACE_EVENT_EXEC
                             replaces it). If the flag is not cleared here, the new binary's FIRST
                             syscall-entry stop (after resume) will be misclassified as the expected
                             exit stop, corrupting dispatch for the entire post-exec lifetime.
                            (8) **clear `pendingCloexecFds = nil` and `pendingCloexecReinjection = false`**
                             — if a `close_range(CLOSE_RANGE_CLOEXEC)` injection loop was in progress
                             when execve fired, step (2) above has already closed those fds via
                             PTRACE_SYSCALL injection. The stale `pendingCloexecFds` list must be
                             cleared; without this, the new binary's first entry stop will trigger a
                             re-injection attempt on fds that no longer exist, producing EBADF injections
                             that corrupt the new process's register state.
                            (9) **do NOT clear `Process.guestBPFIntendedAction`** — the Linux kernel's
                             seccomp filter chain survives execve (filters are not removed on exec;
                             `prctl(PR_SET_NO_NEW_PRIVS)` and filter inheritance rules apply, but the
                             chain persists). Because the rewritten BPF filter chain (with ERRNO/KILL
                             rules rewritten to ALLOW) survives exec, the supervisor's
                             `guestBPFIntendedAction` map must also survive: it records the original
                             intended actions for those rewritten rules. An implementer who clears this
                             map at execve would silently stop enforcing the guest's ERRNO and KILL
                             policy for intercepted syscalls after the exec, allowing syscalls that
                             the guest's filter intended to deny. Do NOT clear or reset this map here.
                       → ptrace(PTRACE_SYSEMU)  ← NO syscall-exit stop follows; resume directly
  ```
  After PTRACE_EVENT_EXEC, the new binary's first syscall generates the next SYSEMU stop.
  **Note:** `PTRACE_GETEVENTMSG` at PTRACE_EVENT_EXEC returns the OLD TID before exec — used
  to detect non-leader-thread exec (execer's hostPID != their hostTGID). **Protocol for
  non-leader-thread exec:** call `PTRACE_GETEVENTMSG` FIRST (before any post-exec actions);
  the returned OLD TID identifies the thread that called execve. The wait4 PID (which B_pid
  received the PTRACE_EVENT_EXEC stop for) is the NEW surviving identity (= original TGID,
  since Linux's de_thread() reassigns the execing thread to the leader's TID). If OLD_TID !=
  TGID (non-leader exec): (a) remove the OLD_TID's Process entry from Simulation.Processes;
  (b) copy the non-leader's Process state (creds, fsState, sigHandlers, fds) to the TGID entry;
  (c) remove ALL other thread entries with hostTGID == original TGID (de_thread() killed them);
  (d) update TGID entry's virtualTIDs. Without calling PTRACE_GETEVENTMSG first, the OLD TID is
  unavailable by the time cleanup runs and the stale thread entries cannot be identified.
  **Failed execve path (Phase 1):** If execve FAILS (e.g., ENOENT, EACCES), the kernel does NOT
  generate PTRACE_EVENT_EXEC — instead it generates a NORMAL syscall-exit stop with negative errno
  in RAX. At the syscall-exit stop, if `awaitingPassthroughExit=true` AND ORIG_RAX matches
  execve/execveat AND the stop is a syscall-exit stop (not a ptrace-event stop), check RAX:
  if RAX < 0 (failed), clear pendingExecPath, clear awaitingPassthroughExit, resume with PTRACE_SYSEMU.
  The guest process is still alive with original registers; execve failure is transparent.
  **Failed execve path (Phase 2):** In Phase 2, execve hits USER_NOTIF. The supervisor responds with
  SECCOMP_USER_NOTIF_FLAG_CONTINUE. If execve FAILS, no USER_NOTIF fires for the failure — the
  kernel returns -errno directly to the guest without any ptrace stop. pendingExecPath must be
  cleared at PTRACE_EVENT_EXEC time (success) OR when the NEXT USER_NOTIF from the same thread
  arrives (which implies execve failed since PTRACE_EVENT_EXEC never fired). To detect failure:
  if a new USER_NOTIF arrives for any syscall on a thread that has a pending pendingExecPath,
  clear it (the execve failed) and handle the new syscall normally. PTRACE_EVENT_EXEC STILL FIRES
  in Phase 2 even after USER_NOTIF+CONTINUE — `PTRACE_O_TRACEEXEC` is independent of seccomp;
  the four post-exec steps (auxv zeroing, cloexec cleanup, SUID transitions, sibling cleanup) run
  at the PTRACE_EVENT_EXEC stop in both phases.
  **[Phase 6 implementation] `clone()` with namespace flags** (`CLONE_NEWPID`, `CLONE_NEWNS`, etc.):
  In Phase 1, namespace-creating clones return ENOSYS (see "Clone handling in Phase 1" above).
  The full Phase 6 implementation:
  0. **At the clone() syscall-entry stop, BEFORE PTRACE_SETREGS:** save the original `flags` (rdi)
     in `tracedThread.pendingCloneFlags`. This is required because after stripping namespace bits
     via PTRACE_SETREGS, the original flags are gone from registers by PTRACE_EVENT_CLONE time.
     At PTRACE_EVENT_CLONE, read `tracedThread.pendingCloneFlags` to determine which virtual
     namespaces to create. Clear after use.
  1. Strip the namespace flags from the `flags` argument via PTRACE_SETREGS, so the real kernel
     creates a normal child without namespaces.
  2. Resume with PTRACE_SYSCALL so the kernel creates a REAL child process.
  **Phase 2 entry mapping for namespace clone:** in Phase 2, the "entry stop" is a USER_NOTIF
  (not a ptrace entry stop). **CRITICAL: PTRACE_SETREGS does NOT work on a thread blocked in
  USER_NOTIF.** During USER_NOTIF sleep, the task is in `TASK_KILLABLE` state, NOT in
  `TASK_TRACED`. `ptrace_check_attach()` checks `task_is_stopped_or_traced()` which tests for
  `TASK_STOPPED | __TASK_TRACED` — `TASK_KILLABLE` fails this check. PTRACE_SETREGS (and all
  ptrace ops requiring TASK_TRACED) return ESRCH while the task is in USER_NOTIF sleep.
  Therefore, namespace flags CANNOT be stripped from clone() via PTRACE_SETREGS at USER_NOTIF.
  **Correct Phase 2 approach for namespace clone (requires hybrid mode):**
  Phase 2 namespace clone requires the hybrid PTRACE_SYSEMU/USER_NOTIF mode (option (a) in the
  Phase 2 limitations section). In hybrid mode, the BPF filter classifies clone() with CLONE_NEW*
  flags as `SCMP_ACT_ALLOW` (not USER_NOTIF) — PTRACE_SYSEMU intercepts it BEFORE seccomp, so it
  NEVER reaches USER_NOTIF. **BPF argument-inspection implementation:** seccomp BPF inspects
  `seccomp_data.args[0]` (the clone_flags argument) to route selectively. BPF pseudocode:
  `if syscall == 56 (clone) AND args[0] & CLONE_NEW_MASK != 0 → SCMP_ACT_ALLOW; else → USER_NOTIF`
  where `CLONE_NEW_MASK` = all CLONE_NEW* bits (CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWUTS|CLONE_NEWIPC|
  CLONE_NEWNET|CLONE_NEWCGROUP|CLONE_NEWTIME|CLONE_NEWUSER).
  **cBPF 32-bit implementation note:** cBPF operates on 32-bit values only. `seccomp_data.args[0]`
  is 64 bits. Load ONLY the low 32-bit half via `BPF_LD|BPF_W|BPF_ABS` at offset
  `offsetof(struct seccomp_data, args[0])` (= 16). All CLONE_NEW* flag bits fit in the low 32
  bits (highest is CLONE_NEWNET = 0x40000000; complete mask: CLONE_NEWTIME(0x80) |
  CLONE_NEWNS(0x00020000) | CLONE_NEWCGROUP(0x02000000) | CLONE_NEWUTS(0x04000000) |
  CLONE_NEWIPC(0x08000000) | CLONE_NEWUSER(0x10000000) | CLONE_NEWPID(0x20000000) |
  CLONE_NEWNET(0x40000000) = 0x7E020080); the high 32 bits are always zero for clone_flags.
  AND the loaded 32-bit value against `CLONE_NEW_MASK` (0x7E020080, 32-bit).
  Without argument-based classification, hybrid mode cannot selectively route namespace-creating
  clones to PTRACE_SYSEMU.
  At the **PTRACE_SYSEMU entry stop** for clone() with CLONE_NEW* flags:
  (0) Read flags from RDI; save to `tracedThread.pendingCloneFlags`.
  (1) Call PTRACE_SETREGS to strip CLONE_NEW* bits from RDI (task IS in TASK_TRACED at a
      PTRACE_SYSEMU entry stop — PTRACE_SETREGS succeeds here, unlike USER_NOTIF).
  (2) Resume with PTRACE_SYSCALL to execute the stripped clone (kernel creates a real child
      without any namespace flags; virtual namespace state is tracked in supervisor data structures).
  **Phase 2 vanilla limitation (without hybrid mode):** namespace-creating clone in Phase 2
  requires `--security-opt seccomp=unconfined` OR the hybrid PTRACE_SYSEMU mode. Phase 6
  (container-in-container with real namespaces) only works in Phase 1 or Phase 2 with one of
  these configurations. Standard docker containers (Phase 3-5 target) do not require Phase 6
  namespace clone, so this limitation does not block the Phase 3-5 milestone.
  Steps 3-5 (PTRACE_EVENT_CLONE, virtualPID allocation, namespace simulation) proceed identically
  to Phase 1. Never use full supervisor-side fork() emulation for Phase 2+ namespace clones —
  a real backing thread is required for ptrace to observe and trace the child.
  3. At the resulting PTRACE_EVENT_CLONE stop, record the new child's hostPID.
  4. Assign the child a VirtualPID in a new virtual PID namespace (tracking namespace state
     entirely in the supervisor's data structures, not in the real kernel).
  5. Simulate any CLONE_NEWNS, CLONE_NEWNET, CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWCGROUP etc.
     as virtual namespace objects — create new namespace instances and set
     `childProcess.<nsType>NS` to point to them. Creation semantics vary by type (see below).
     This applies to ALL namespace flags, not just CLONE_NEWNS and CLONE_NEWNET:
     - `CLONE_NEWUTS`: create new UTSNamespace (hostname/domainname = "", parent = current utsNS); set child.utsNS
     - `CLONE_NEWIPC`: create new IPCNamespace (deep copy of parent.ipcNS); set child.ipcNS
     - `CLONE_NEWCGROUP`: create new CgroupNamespace; set child.cgroupNS
     - `CLONE_NEWPID`: new PIDNamespace with nextPID=1; child's virtualPIDs[newNS] = 1; also
       allocate virtualPIDs in all ancestor namespaces
     - `CLONE_NEWNS`: shallow-copy parent's MountNamespace (same FSInstance references, same
       mount table), set child.mountNS to the new copy. Same semantics as unshare(CLONE_NEWNS):
       devfsState DevFS MUST NOT be deep-copied (it is shared, per the /dev spec). The new mount
       namespace starts with the same propagation state as the parent (PropPrivate by default).
     - `CLONE_NEWNET`: create a new empty NetworkNamespace (no interfaces except lo in DOWN state);
       set child.netNS. The loopback interface `lo` must be created in DOWN state per Linux
       semantics — every new netns starts with exactly one lo interface. Phase 5 networking
       further populates this namespace.
     These are handled the same way `unshare(CLONE_NEWUTS)` etc. creates new namespaces —
     just triggered by clone flags rather than unshare syscall.
  PTRACE_SYSEMU CANNOT be used here — without a real kernel clone, no backing thread exists.
  Each event generates exactly one ptrace stop — stops are never batched — so concurrent
  forks are processed sequentially through the wait4() loop. No concurrent PID allocation.
  The virtual PID is recorded in the Simulation BEFORE the supervisor calls PTRACE_SYSEMU
  to resume the child, so any subsequent query by the parent for the child's PID (via
  wait4, kill, etc.) sees the correct virtual mapping immediately.
  The child sees its virtual PID when it first calls `getpid()`.
  **`CLONE_PIDFD` (Linux 5.2+):** when `clone(flags | CLONE_PIDFD, ...)` is called, the kernel
  writes a pidfd into `*parent_tidptr` upon return. runc, containerd, and modern Go
  (`os.StartProcess`) use this to get a race-free handle to the child. **Must be intercepted:**
  without handling, the parent receives a real kernel pidfd (not in the VirtualFD table);
  subsequent `pidfd_send_signal(pidfd, sig)` fails with EBADF (no fdEntry found).
  **Handling:** at the clone() syscall-entry stop (or USER_NOTIF in Phase 2), if CLONE_PIDFD is
  set: save the `parent_tidptr` address to `tracedThread.pendingParentTidPtr` (overloaded for
  this purpose). At the syscall-EXIT stop (after the kernel created the real child and wrote a
  real pidfd into `*parent_tidptr`): (1) read the real pidfd number from `*parent_tidptr` via
  process_vm_readv; (2) allocate a new VirtualFD of fdKindPidfd in the PARENT's VirtualFD table,
  storing the child's hostPID (same semantics as pidfd_open); (3) overwrite `*parent_tidptr` in
  guest memory with the VirtualFD number via process_vm_writev. **The real pidfd (which now has
  no VirtualFD tracking it) must be closed — but it exists in the GUEST's kernel fd table, NOT
  the supervisor's.** Calling `unix.Close(pidfdNumber)` from the supervisor would close (or
  EBADF) an unrelated supervisor fd at that integer in the supervisor's own fd table. To close
  the guest's real pidfd: **Phase 1:** use the pending-injection queue mechanism (same as
  `pendingRlimit`): enqueue `close(guestRealPidfd)` to fire at the NEXT natural PTRACE_SYSEMU
  entry stop for this thread. Do NOT attempt PTRACE_SYSCALL injection at the clone syscall-exit
  stop — the standard injection protocol (overwrite ORIG_RAX at entry stop) cannot be applied at
  an exit stop. **Phase 2:** there are no PTRACE_SYSEMU entry stops. Instead, enqueue
  `guestRealPidfd` in `tracedThread.pendingGuestClose []int`. At the NEXT USER_NOTIF entry stop
  for this thread (any intercepted syscall), call `ioctl(SECCOMP_IOCTL_NOTIF_ADDFD, notif_id,
  {srcfd: supervisorDevNull, newfd: guestRealPidfd, flags: SECCOMP_ADDFD_FLAG_SETFD})` where
  `supervisorDevNull` is a pre-opened supervisor `/dev/null` fd. This atomically replaces the
  real pidfd slot in the guest's kernel fd table with an inert `/dev/null` fd, before any guest
  code can read or use the raw pidfd number. After the ADDFD call, clear pendingGuestClose.
  (The `/dev/null` fd occupies the guest slot until the guest closes it — a harmless leak that
  the guest will eventually close or that disappears on process exit.) Add
  `pendingGuestClose []int` and a supervisor-level `devNullFd int` to the relevant structs.
  **Phase graduation:** available when clone() is available (Phase 2+). For Phase 1:
  strip CLONE_PIDFD from the flags at the clone entry stop (via PTRACE_SETREGS on RDI);
  let clone proceed normally WITHOUT the CLONE_PIDFD semantics; then write -1 to the
  pidfd output address via process_vm_writev. **CRITICAL:** when CLONE_PIDFD is set, RDX
  IS the pidfd output address regardless of whether CLONE_PARENT_SETTID is also present.
  Always save RDX as tracedThread.pendingPidfdPtr at the entry stop when CLONE_PIDFD
  is set (UNLESS CLONE_PARENT_SETTID is also set, in which case pendingParentTidPtr owns RDX
  per lines above); write -1 to *pendingPidfdPtr at the clone syscall-exit stop. **Exception: when CLONE_PARENT_SETTID
  is ALSO set, do NOT write -1 — CLONE_PARENT_SETTID owns *RDX and the supervisor writes
  virtualTID at PTRACE_EVENT_CLONE; the -1 write at exit would overwrite that virtualTID.** **Implementation: at the clone syscall-exit stop, check `tracedThread.pendingPidfdPtr != 0` to decide whether to write -1 — this is 0 in the dual-flag case (slot used by pendingParentTidPtr), preventing the overwrite. Do NOT check "was CLONE_PIDFD in original flags."** For
  CLONE_PIDFD alone (without CLONE_PARENT_SETTID, as used by Go's os.StartProcess), the -1
  write IS needed. Without the write (when applicable), Go receives garbage at *RDX and may
  fail to fall back to PID-based management.
  Do NOT return ENOSYS for the whole clone() call — just proceed without the pidfd writeback.
  Go's os.StartProcess (which uses CLONE_PIDFD) will receive -1 as the pidfd value and fall
  back to PID-based management.
  **CLONE_PARENT_SETTID / CLONE_CHILD_SETTID / CLONE_CHILD_CLEARTID (Phase 2+, NOT Phase 6+):** when clone()
  is called with these flags, the kernel writes the REAL hostTID to `*parent_tidptr` (at return
  time) and to `*child_tidptr` (in the child, before child code runs). In Phase 6 with different
  virtualTIDs, this creates a divergence: the guest expects virtualTID but sees hostTID.
  Fix: **at PTRACE_EVENT_CLONE** (NOT at the syscall-exit stop), if CLONE_PARENT_SETTID is set,
  overwrite `*parent_tidptr` in the PARENT's guest memory (via process_vm_writev(parentHostPID,...))
  with the child's virtualTID. **Both CLONE_PARENT_SETTID and CLONE_CHILD_SETTID writes happen at
  PTRACE_EVENT_CLONE**, before resuming with PTRACE_SYSCALL — see the state machine above. Using
  the syscall-exit stop would also work but is inconsistent with the state machine spec.
  For CLONE_CHILD_SETTID, overwrite `*child_tidptr` in the child's memory
  at PTRACE_EVENT_CLONE time (**the PARENT is stopped at PTRACE_EVENT_CLONE, NOT the child**;
  use process_vm_writev(childHostPID, ...) to overwrite *child_tidptr in the child's memory,
  using the child's hostPID obtained via PTRACE_GETEVENTMSG at PTRACE_EVENT_CLONE).
  CLONE_CHILD_CLEARTID (used for
  pthread_join futex): the kernel will write 0 to `*child_tidptr` on thread exit and wake the
  futex — this works correctly IF `*child_tidptr` holds the virtualTID (so the waiting thread's
  futex address contains the expected virtualTID). In Phase 1 (single PID namespace),
  virtualTID != hostTID even in Phase 1 (virtualPID(1) != kernel-assigned hostPID).
  **The supervisor rewrites *child_tidptr to virtualTID starting from Phase 2** (when
  non-namespace clone() is first fully supported). In Phase 1, clone() for non-namespace use
  passes through with PTRACE_SYSCALL; the supervisor intercepts at PTRACE_EVENT_CLONE and
  SHOULD also rewrite *child_tidptr even in Phase 1 (Phase 1's goal of `echo hello` doesn't
  need pthreads, but the rewrite is still correct and required when Phase 1 intercepts clone).
  This is NOT deferred to Phase 6.
  Phase 6 only adds the PID-namespace crossing logic (different virtualTID per namespace level).
  In Phase 2-5 (single PID namespace), virtualTID != hostTID even for the first guest process,
  so the rewrite is mandatory from the first clone(). Without it, pthread_join's futex waits on
  the wrong value (hostTID instead of virtualTID) — see CLONE_CHILD_CLEARTID note above.
  **Phase 1 initial process:** The first guest process (e.g. `echo`) starts in the root
  PIDNamespace (parent=nil) and receives VirtualPID(1). Virtual PID 1 has init semantics
  (SIGTERM immunity if no handler installed), but this is irrelevant for `echo` which
  completes before any signal delivery. Virtual PID 1 is the correct assignment — it
  ensures proper PID namespace semantics when nested namespaces are created later.
  The `virtualPIDs` map in `Process` stores entries ONLY for the process's ancestor
  namespaces (the chain from its home namespace up to the root). A process is not visible
  in sibling or child namespaces; querying a namespace where the process is not visible
  returns a "not found" result (treat as ESRCH for kill, ENOENT for /proc access).
- **Process reaping and zombie handling:** when a guest process exits, the supervisor's
  `wait4()` loop sees the exit event. It records the exit status, removes the host↔virtual
  PID mapping, and if the process is a namespace-init (virtual PID 1 in a PID namespace),
  sends SIGKILL to all other processes in that PID namespace (Linux behavior: when a PID
  namespace's init dies, all processes in that PID namespace are killed). Other namespace types
  (mount, network, UTS) are not directly affected — they follow their own reference counting.
  **Concurrency on namespace collapse:** collect the list of host PIDs to SIGKILL while
  holding `PIDNamespace.mu` read lock; then release the lock BEFORE sending signals.
  Never hold the lock during `kill()` — signal delivery may trigger a ptrace stop in another
  goroutine that tries to acquire the same lock, causing deadlock.
  A guest that calls `wait4()` is intercepted and served from the supervisor's **internal
  child-exit queue**, never by calling the real kernel's `wait4()`. The supervisor's central
  wait4 dispatcher already consumed the exit status via `wait4(-1)`; the kernel's per-process
  exit table is drained. A second `wait4(hostPID)` from the supervisor would return ECHILD.
  Instead: when the supervisor's dispatcher sees a child exit, it records the (virtualPID,
  exitStatus, rusage) in a per-Process exit queue. When the guest calls `wait4(virtualPID)`
  or `waitpid(-1, WNOHANG)`, the supervisor translates and serves from this queue.
  **rusage handling:** the `wait4()` syscall has a fourth argument `struct rusage *`. The
  supervisor must collect the real rusage from the kernel's wait4(-1) call (which returns rusage
  for the host child) and store it alongside exitStatus. When serving the guest's wait4(), if
  the guest's rusage pointer is non-NULL, write the collected rusage to that guest address via
  process_vm_writev. The rusage fields (ru_utime, ru_stime, etc.) reflect host-level CPU
  accounting which is reasonable for guest use. For virtual-only children (those that never
  made real kernel calls, e.g., immediately-intercepted processes), zero-initialize the rusage.
  Also intercept `getrusage(RUSAGE_CHILDREN)` — maintain a per-Process accumulated rusage from
  all reaped children AND their descendants (POSIX requires RUSAGE_CHILDREN to include rusage
  from reaped grandchildren, great-grandchildren, etc. — not just direct children). When a
  process is reaped (its exit status served from the queue), add its rusage to the parent's
  accumulated RUSAGE_CHILDREN total AND propagate the grandchild's RUSAGE_CHILDREN accumulation
  up to the grandparent. Use cascading accumulation at reap time.
  `wait4(-1, WNOHANG)` from a guest is satisfied by checking the exit queue for any child
  of the calling process. Children are found by iterating `Simulation.Processes` for entries
  whose `parent == callingProcess`; or by maintaining a `children []*Process` field (with
  the `mu` lock) updated at fork/exit — preferred for O(1) lookup at scale.
- Handle `getpid()`, `getppid()` via virtual PID table
- **Architecture:** Phase 1 targets x86-64 only. The ptrace register layout (`regs.Rax`,
  `regs.Rdi`, `regs.Rsi`, etc.) is x86-64-specific. ARM64 and other architectures are
  supported via the platform abstraction layer (Phase 1 of the non-Linux frontend), but
  Phase 1 of the main ptrace supervisor is x86-64. All `syscall.PtraceRegs` usage is x86-64.
- **Clone handling in Phase 1:** `clone()` calls with namespace flags (CLONE_NEWPID, etc.)
  are intercepted via PTRACE_SYSEMU at syscall ENTRY (before any ptrace fork stop fires —
  the clone never actually executes, so no PTRACE_EVENT_CLONE is generated). Return ENOSYS
  with a gap log entry. The guest binary must not depend on namespace creation to function.
  For `simulacra run echo hello`, echo does not call clone with namespace flags.
  **Exception — `CLONE_NEWUSER`:** return **EINVAL** (not ENOSYS) for `clone(CLONE_NEWUSER, ...)`
  in all phases. The Linux kernel treats CLONE_NEWUSER specially, and runc/rootless container
  runtimes distinguish EINVAL ("not supported for this process") from ENOSYS ("syscall doesn't
  exist") to determine whether to attempt a fallback. EINVAL is the correct Linux response for
  unsupported namespace combinations; ENOSYS would incorrectly suggest the clone() syscall
  itself is absent. Same applies to `unshare(CLONE_NEWUSER)` — return EINVAL not ENOSYS.
  **Namespace graduation from ENOSYS to working — per-type:**
  | Type | Phase graduated | Notes |
  |---|---|---|
  | UTS (`CLONE_NEWUTS`) | Phase 3 | Virtual hostname already tracked per-Simulation |
  | Time: `unshare(CLONE_NEWTIME)` (Linux 5.6, `0x80`) | Phase 3 | No-op: new time namespace inherits parent's offset; per-process independent offsets are NOT implemented |
  | Time: `clone(CLONE_NEWTIME)` | **Permanent correct behavior — do NOT implement** | Returns EINVAL; this is PERMANENT CORRECT BEHAVIOR matching the real kernel (CLONE_NEWTIME=0x80 occupies the exit-signal byte, signal 128 > _NSIG, always EINVAL from real kernel). Do NOT plan to implement success for this — doing so would diverge from the real kernel |
  | PID, Mount, Net, IPC, Cgroup | Phase 6 | All required simultaneously for dockerd |
  **Note:** this table governs **creating** new namespaces via `clone()` or `unshare()`. **Joining**
  an existing namespace via `setns()` has a different graduation — see the `setns()` phase table
  above. Specifically: `setns(fd, CLONE_NEWNS)` (joining an existing mount namespace) graduates
  at Phase 2+; but `clone/unshare(CLONE_NEWNS)` (creating a new mount namespace) graduates at
  Phase 6. Do NOT conflate the two: before Phase 6, return ENOSYS for namespace-creating clone/
  unshare calls, but allow setns() for namespace joining from Phase 2+.
  Phase 1's ENOSYS for namespace creation is intentional and correct for `echo hello`.
- **Virtual UID/GID initialization:** virtual UID and GID (from `--user UID:GID`) are assigned
  at Simulation creation time (`NewSimulation`) and stored in the `Simulation` struct. Every
  guest process created by this Simulation inherits the virtual UID/GID at process creation
  (not at first syscall). Subsequent `setuid()`/`setgid()` calls update the per-process
  virtual credential state. VFS permission checks use the process's CURRENT virtual UID/GID
  (from the Process struct), not the Simulation-level default.
- **close() on injected fds:** when the guest calls `close(fd)` and that fd is in the VFS
  fd table (an injected real fd from the supervisor), simulacra: (1) closes the supervisor's
  corresponding host fd, (2) removes the mapping from the VFS fd table. Failure to do this
  leaks supervisor fds. close() IS in the interception set for this reason.
- **VirtualFD allocation (decided):** scan upward from **0** (NOT from 3), find the first
  VirtualFD not in the process's VirtualFD table, use that. **CRITICAL: permanently skip fd 100
  (IPC_FD) in the allocator scan** — `if nextVFD == IPC_FD { nextVFD++; continue }`. The
  Phase 2 BPF carve-out `args[0] == IPC_FD → SCMP_ACT_ALLOW` bypasses USER_NOTIF for any
  `read()` or `sendmsg()` on fd 100. If the allocator assigns fd 100 to an injected guest fd
  (reachable when the guest has 100 open fds), that fd permanently bypasses interception. O(n)
  in open fd count, acceptable.
  **MUST hold virtualFDTable.mu.Lock() for the ENTIRE scan+insert operation** — not just the
  insert. Under `CLONE_FILES`, multiple B_pid goroutines share the same `*virtualFDTable` and
  may call pipe()/socketpair()/open() concurrently. If the scan is not atomic with the insert,
  two goroutines can both scan and pick the same VirtualFD number → one overwrites the other's
  entry, leaking a supervisor fd. Acquire mu.Lock() before the scan, insert while holding it,
  release after. virtualFDTable.mu is already a sync.RWMutex; use Lock() not RLock() here.
  Do NOT start from 3 — if the guest closed stdin (fd 0) and then opens a file, Linux semantics
  require returning fd 0 (lowest available). Scanning from 3 would incorrectly return fd 3.
  Do NOT read `/proc/hostPID/fd/` — too slow, race-prone. The VirtualFD table is authoritative.
  The VFS fd table is per-Process: `map[VirtualFD]int` (guest VirtualFD → supervisor host fd).
  **Initialization:** fds 0/1/2 (stdin/stdout/stderr) ARE in the VirtualFD table from process
  creation — the supervisor creates them (pipes for stdout/stderr capture, or inherited real
  fds for passthrough) and inserts them at startup. The scan-from-0 allocation is for NEW
  fd allocation; the table is pre-populated with entries for 0, 1, 2 before the guest runs.
  **mmap on fds 0/1/2:** VirtualFD entries backed by supervisor-created pipes (not the guest's
  own kernel fds) will EBADF on mmap() in Phase 1, since the guest's kernel fd table has no
  entry for these VirtualFD numbers. To support mmap on stdio in Phase 1, either (a) use
  passthrough mode (inherited real fds with the same number in both supervisor and guest kernel
  tables), or (b) document EBADF as Phase 1 limitation and defer to Phase 2+ for file-backed mmap.
  Forked children inherit a COPY of the parent's fd table (matching Linux fork() semantics).
  **Pending signal queue at fork:** Linux clears the child's pending signal queue at fork() —
  the child starts with an EMPTY `pendingSignals` slice, regardless of what the parent has
  pending. Do NOT copy `pendingSignals` from parent to child. The parent's `pendingSIGCHLDSynthesis`
  flag is also NOT inherited by the child. Container runtimes and daemons that fork and then
  deliver signals expect the child to start clean.
  **`pdeathsig` at fork:** Linux clears `PR_SET_PDEATHSIG` in the CHILD on fork() (`man 2 prctl`:
  "The parent-death signal setting is cleared in the child of fork(2) and clone(2)"). Set
  `childProcess.pdeathsig = 0` when creating the child Process entry at PTRACE_EVENT_FORK/CLONE.
  Do NOT copy the parent's pdeathsig to the child. Go's `SysProcAttr.Pdeathsig` is set on the
  child via `prctl(PR_SET_PDEATHSIG, ...)` AFTER fork, which IS intercepted correctly.
  **Per-Process fields that MUST be copied from parent to child at PTRACE_EVENT_FORK/CLONE:**
  The following fields are inherited in Linux and must be explicitly copied into the new child
  `Process` struct (the zero-value would be wrong): `noNewPrivs` (NNP flag is inherited at fork
  in Linux; child starts with parent's NNP state), `keepCaps` (Linux inherits keep_capabilities
  across fork), `dumpable` (Linux inherits dumpable state across fork; reset to 0 on SUID/SGID execve (per suid_dumpable sysctl default = 0; NOT 1)),
  `virtualEUID/virtualEGID/virtualRUID/virtualRGID/virtualSUID/virtualSGID` and other virtual
  credential fields (copy from parent), `umask` (inherited at fork — copy from parent's sharedFsState.umask),
  `tracedThread.comm` (Linux `copy_process()` inherits `comm` from parent at fork; forked-but-not-yet-exec'd
  processes must show the parent's comm in `/proc/PID/comm`; reset at execve to the first 15 bytes
  of the new binary's basename),
  `guestBPFIntendedAction` (**DEEP copy required** — seccomp filters are inherited at fork so the supervisor's
  map of the guest's original BPF intended actions must also be inherited; Go maps are reference types, so a
  plain struct copy would give parent and child the same map pointer — concurrent writes from separate B_pid
  goroutines would corrupt each other. Use `maps.Clone(parent.guestBPFIntendedAction)` or a manual loop to
  produce an independent copy for the child. If the parent has no seccomp filters, the map is nil — copy nil).
  **Namespace pointer fork copy (CRITICAL):**
  - `child.pidNS`: if `parent.pidNSForChildren != nil`, set `child.pidNS = parent.pidNSForChildren`
    (child enters the deferred PID namespace created by parent's `unshare(CLONE_NEWPID)`); otherwise
    `child.pidNS = parent.pidNS` (child inherits parent's current PID namespace). This is the
    correct Linux `unshare(CLONE_NEWPID)` + `fork()` semantics: `unshare` sets `pidNSForChildren`
    but the calling process stays in its original namespace; only fork'd children enter the new one.
    **DO NOT** unconditionally copy `parent.pidNS` — that would break every nested-container
    creation that uses the `unshare(CLONE_NEWPID)` → `fork()` pattern (the canonical Linux path
    for multi-threaded processes that cannot use `clone(CLONE_NEWPID)` directly).
  - `child.timeNS`: analogously, if `parent.timeNSForChildren != nil`, set
    `child.timeNS = parent.timeNSForChildren`; otherwise `child.timeNS = parent.timeNS`.
  - `child.timeNSForChildren = nil` (Linux resets this to nil at fork — the child's own
    `pidNSForChildren`/`timeNSForChildren` are nil until the child calls `unshare()`)
  - `child.pidNSForChildren = nil` (same reset — do NOT copy parent.pidNSForChildren to child)
    **Parent's pidNSForChildren is NOT cleared on fork.** On real Linux, `unshare(CLONE_NEWPID)`
    sets the parent's `pid_ns_for_children` and it persists — subsequent forks from the same
    parent ALL enter the same new namespace until the parent calls `unshare(CLONE_NEWPID)` again
    or `setns()`. Do NOT clear `parent.pidNSForChildren` after processing a fork; if you did,
    only the first post-unshare child would enter the new namespace, breaking multi-container
    runtimes that fork several children into the same PID namespace.
  - All other namespace pointers (`mountNS`, `netNS`, `utsNS`, `ipcNS`, `cgroupNS`):
    copy from parent (child starts in parent's namespaces per Linux fork semantics).
  Without this explicit nil-reset of timeNSForChildren and pidNSForChildren, a child's
  `readlink("/proc/self/ns/pid_for_children")` would incorrectly show the parent's
  pidNSForChildren instead of the child's own (nil → same as pidNS).
  Fields that are NOT
  inherited (reset to zero/default): `pdeathsig` (cleared, as noted above), `hasExeced` (reset
  to false), `comm` (inherits from parent via the binary name until exec), `pendingSignals`
  (child starts with empty signal queue).
  **Explicit fork copy — two cases based on fdKind:**
  (A) **Supervisor-held fds** (fdKindNetlink, fdKindFUSE, fdKindTCPIP, fdKindMemfd, fdKindEventfd,
      fdKindTimerfd, fdKindSignalfd, fdKindEpoll, fdKindInotify, fdKindFanotify,
      fdKindNamespace, fdKindSynthetic, **fdKindPTY** — any fd where the SUPERVISOR holds a REAL host fd).
      **fdKindPTY must be in Case A:** the PTY master fd is opened by the supervisor (posix_openpt/openpty)
      and stored as hostFD. At fork, call `unix.Dup(hostFD)` so the child gets its OWN copy of the master
      fd. Without this, parent and child share the same fd; close() by the child closes the parent's master
      too, triggering premature SIGHUP to the foreground process group. This breaks bash job control,
      sshd subprocess spawning, and any fork()-after-PTY-allocation pattern.
      Call `unix.Dup(hostFD)` to allocate a new supervisor-held fd pointing to the same OFD.
      **EXCEPTION: fdKindPidfd is NOT in this Case A list.** `fdKindPidfd.hostFD` stores a
      PID number, not a real fd — `unix.Dup(PID_number)` would duplicate an UNRELATED fd at
      that integer (EBADF or wrong fd), corrupting the new table. For fdKindPidfd: copy the
      fdEntry by value without calling unix.Dup (the child process shares the same pidfd
      semantics via the stored hostPID). The separate note at line ~4709 repeats this warning.
      `unix.Dup` clears FD_CLOEXEC — call `syscall.CloseOnExec(newFD)` afterward if `fdEntry.cloexec=true`.
      The new fd NUMBER points to the SAME OFD (shared file position, flags, socket state),
      matching Linux fork() semantics. Each fd is distinct so close() in the child closes only
      the child's copy.
  (B) **Passthrough fds** (fdKindReal where VirtualFD == guestKernelFD, Phase 1-4 only):
      **DO NOT call `unix.Dup(hostFD)`.** The fd exists ONLY in the guest's real kernel fd table;
      the supervisor has no copy. Calling `unix.Dup` from the supervisor would either fail with
      EBADF (fd not in supervisor's own table) or duplicate an unrelated supervisor fd at that
      integer number — both are wrong. Linux's `fork()` automatically copies the guest's kernel fd
      table, so the passthrough fd already exists in the child's kernel fd table after the fork().
      Just copy the fdEntry struct by value into the child's VirtualFD table (no supervisor-side
      Dup needed). The child's passthrough fd is then a separate guest-kernel-table entry pointing
      to the same OFD, exactly matching Linux fork() semantics for untracked real kernel fds.
  **fdKindPidfd exception:** see `fdKindPidfd: the hostFD field stores a PID number, not a real fd.
  DO NOT call unix.Dup` (as already specified in the unshare(CLONE_FILES) section).
  O_CLOEXEC fds ARE inherited at fork (O_CLOEXEC means close-on-EXEC, not close-on-fork).
  **fdKindEpoll / fdKindSignalfd / fdKindTimerfd / fdKindInotify on fork:** `unix.Dup(hostFD)`
  shares the underlying kernel state (same epoll/signalfd/timerfd instance). This matches Linux
  fork semantics where these fds are shared between parent and child. The supervisor-side "paired
  real epoll" (for fdKindEpoll's blocking wait mechanism) is also shared via the Dup — both
  parent and child's B_pid goroutines use the same pairedRealEpoll fd. This is acceptable: Linux
  epoll is designed for shared access; concurrent epoll_wait calls on the same instance work
  correctly (each returns a subset of ready events). If the child closes or modifies the virtual
  epoll fd, the supervisor must update the shared pairedRealEpoll accordingly. This is the same
  OFD-sharing semantics as regular files on fork.
  **fdKindNetlink / fdKindFUSE / fdKindTCPIP on fork (socket-backed VirtualFDs):**
  `unix.Dup(hostFD)` gives the child a second fd on the SAME socket endpoint, sharing it with
  the parent. This is INCORRECT for fork-without-exec: the parent's and child's I/O requests
  on the same netlink/FUSE/gVisor socket would interleave, with no way for the supervisor
  goroutine to demultiplex them. Correct handling requires creating a NEW socketpair + spawning
  a NEW goroutine for the child's copy. **Known limitation:** Phase 2-5 defers this — in practice,
  fork is almost always followed by exec which closes O_CLOEXEC fds (netlink/FUSE/TCPIP should
  be marked cloexec). For fork-without-exec using these fds, mark as a known defect until
  Phase 6+. If the child execs, the fork-copy becomes irrelevant (closed at exec).
  **On execve:** remove all O_CLOEXEC fds and close their host fds. All others persist.
  **On dup/dup2/dup3/fcntl(F_DUPFD):** these MUST be in the interception set. When a guest
  dups a VirtualFD: call `dup()` on the supervisor's host fd, allocate a new VirtualFD,
  insert the mapping. Without interception, the real kernel returns EBADF (the VirtualFD
  number doesn't exist in the real kernel's fd table for the guest process).
  **dirCursorKey sharing on dup/dup2/dup3/fcntl(F_DUPFD)/fcntl(F_DUPFD_CLOEXEC):** the new
  fdEntry MUST inherit the same `dirCursorKey` as the source fdEntry (not 0 — that would lose
  the shared cursor semantics). Also increment the cursor's refCount (using the retry-loop
  protocol). This rule applies to ALL fd-duplication operations: `dup`, `dup2`, `dup3`,
  `fcntl(F_DUPFD)`, AND `fcntl(F_DUPFD_CLOEXEC)`. glibc's `posix_spawn()` and Go's `os` package
  use `F_DUPFD_CLOEXEC` routinely; omitting dirCursorKey handling for this case leaks directory
  cursors. Without this, dup'd directory fds start their own independent cursor position instead
  of sharing the OFD's cursor, breaking POSIX getdents64 semantics for dup'd directory handles.
  **dup3() cloexec flag:** `dup3(oldfd, newfd, O_CLOEXEC)` MUST set `fdEntry.cloexec = true`
  on the new entry. `dup3(oldfd, newfd, 0)` clears it. `dup()` and `dup2()` always clear
  O_CLOEXEC on the result (POSIX semantics — same as real dup/dup2 which never set FD_CLOEXEC).
  **Initial cloexec flag for supervisor-created fds:** when the supervisor creates fds to inject
  into the guest (pipes for stdout/stderr, netlink socketpairs, eventfds), the fdEntry.cloexec
  must be explicitly initialized: `cloexec = false` for stdin/stdout/stderr (inherited across
  exec), `cloexec = true` for internal supervisor fds that should not survive guest exec.
  The `fcntl(F_GETFD)` interception returns `fdEntry.cloexec` — guests like shells check this.
  **On execve:** remove all VirtualFD entries where the host fd was opened with O_CLOEXEC.
  All other injected fds persist across execve (matching Linux semantics).
  **Max fd limit:** enforce the guest's RLIMIT_NOFILE when allocating a new VirtualFD. If the
  scan reaches the limit, return EMFILE to the guest syscall.
- **FD table inheritance on fork:** forked children inherit a COPY of the VFS fd table with
  NEW (dup'd) host fd numbers pointing to the same underlying OFDs (shared file position).
  O_CLOEXEC fds ARE copied at fork — they are only removed at execve. The guest process's
  real fd table is managed by the kernel; we only track the VIRTUAL fd aliases we've injected.
- **SIGTERM immunity for virtual PID 1:** the supervisor maintains a per-Process `sigHandlers
  map[syscall.Signal]*virtualSigaction` (the full struct, needed for `SA_RESTART` checking).
  When the supervisor would deliver SIGTERM to virtual PID 1: let `h := sigHandlers[SIGTERM]`.
  If `h == nil` (no handler installed) OR `h.handler == SigDFL (0)` OR `h.handler == SigIgn (1)`:
  discard silently (init immunity / explicit ignore). If `h.handler` is a custom handler address:
  deliver via real `kill(hostPID, SIGTERM)`. (Same policy applies to SIGHUP.)
  **sigHandlers synchronization:** `sigHandlers` is now a `*sharedSigHandlers` (protected by
  its own `sync.RWMutex`). For CLONE_SIGHAND threads, multiple B_pid goroutines share the same
  struct and access it concurrently — "no concurrent access" is FALSE for multithreaded guests.
  Always use `sigHandlers.mu.RLock()` to read and `sigHandlers.mu.Lock()` to write.
  Cross-process signal delivery (kill() to a different process) reads the target's sigHandlers
  via the same mutex — no channel hop needed since the mutex provides the necessary protection.
  **SIGHUP:** same immunity rule applies — virtual PID 1 with `sigHandlers[SIGHUP] == nil` or `sigHandlers[SIGHUP].handler == SigDFL`
  discards silently. In real Linux, the kernel sets `SIGNAL_UNKILLABLE` on init, causing
  `sig_task_ignored()` to return true for ALL signals with SIG_DFL disposition (not just SIGTERM).
  Real init daemons (systemd) explicitly install a SIGHUP handler and use it for reload — so in
  practice SIGHUP DOES reach systemd. In simulacra: SigDFL → discard; SigIgn → discard;
  custom handler → deliver. Other signals have normal delivery semantics even for virtual PID 1
  (SIGKILL is always delivered by the kernel and cannot be intercepted; PTRACE_O_EXITKILL is
  unrelated — it sends SIGKILL to the tracee only when the TRACER dies, not for signal delivery).
  **Known limitation (P3):** real Linux `SIGNAL_UNKILLABLE` makes init immune to ALL signals
  with SIG_DFL=Terminate — not just SIGTERM/SIGHUP. simulacra only implements SIGTERM/SIGHUP
  immunity for virtual PID 1. Signals like SIGINT, SIGQUIT, SIGALRM, SIGUSR1, SIGUSR2, SIGPIPE,
  and all RT signals with SIG_DFL would terminate virtual PID 1 unexpectedly if sent without a
  custom handler installed. For systemd-based workloads (which install handlers for all relevant
  signals), this gap is mitigated. For simple container init processes, `docker kill --signal`
  with uncommon signals could incorrectly terminate the simulation.
- **`getppid()` after parent death:** when a guest process's parent exits, the orphan's
  virtual ppid changes to the nearest virtual subreaper ancestor (or VirtualPID(1) if none)
  — matching Linux behavior. The Process struct updates `parent` pointer at the time the
  parent exits. The ppid does NOT stay as the dead parent's PID.
- **Virtual subreaper tracking:** when a guest calls `prctl(PR_SET_CHILD_SUBREAPER, 1)`,
  set `Process.isSubreaper = true`. On orphan reparenting, walk up the virtual ancestor
  chain (via `parent` pointers) to find the nearest ancestor with `isSubreaper == true`;
  if none found, fall back to the namespace init (VirtualPID(1)).
- **Zombie reparenting:** when a guest process exits and its parent has also exited without
  calling wait4(), reparent the zombie to the nearest virtual subreaper (or namespace init).
  The reaper will collect it when it calls `wait4(-1, WNOHANG)` or similar.
  **CRITICAL: reparenting must update both `child.parent` AND the children lists:** (1) remove the
  orphan from the dead parent's `children` slice (the dead parent may already be removed from
  `Simulation.Processes`, so iterating from the orphan's current `parent` pointer); (2) append the
  orphan to the subreaper's `children` slice; (3) update `child.parent = subreaper`. All three
  steps must be atomic under `Simulation.mu`. Without updating the subreaper's `children`, any
  implementation that iterates `children` to check for waitable processes (e.g., `wait4(-1, WNOHANG)`
  that checks `len(p.children) == 0` → return ECHILD) would incorrectly return ECHILD for the
  subreaper even though reparented orphans are waiting. systemd and containerd-shim both rely on
  subreaper `wait4(-1)` to reap reparented container descendants.
- **Capabilities in Phase 1:** `capget()`/`capset()` are NOT yet intercepted in Phase 1 —
  they pass through to the real kernel. The guest sees real capabilities (limited). Full
  capability virtualization is Phase 3. If a guest binary requires specific caps in Phase 1,
  it will get EPERM from the real kernel. This is acceptable for `echo hello`.
- **Passthrough mechanism under PTRACE_SYSEMU:** PTRACE_SYSEMU prevents the kernel from
  executing the syscall — it always returns to the supervisor. To pass through a syscall to
  the real kernel, the supervisor must resume with `ptrace(PTRACE_SYSCALL, pid, 0, 0)` at
  the syscall-entry stop instead of PTRACE_SYSEMU. PTRACE_SYSCALL lets the kernel execute
  the syscall and produces a syscall-exit stop. At the exit stop, call PTRACE_SYSEMU again
  to resume and intercept the next syscall. This costs two ptrace stops per passthrough
  syscall (entry + exit) vs one for an intercepted syscall. For Phase 1, this is acceptable.
  ```
  entry stop → passthrough? → ptrace(PTRACE_SYSCALL)  → exit stop → ptrace(PTRACE_SYSEMU)
  entry stop → intercept?   → set rax, ptrace(PTRACE_SYSEMU)
  ```
  PTRACE_CONT must NOT be used for passthrough — the tracer will miss the syscall-exit stop
  and the next syscall-entry stop (no syscall stops are armed until the next signal/event stop).
  **CRITICAL: rt_sigreturn (syscall 15) handling.** rt_sigreturn DOES produce a syscall-exit
  stop, but with `ORIG_RAX = -1` (the signal frame saves -1 as the pre-signal orig_rax, not 15).
  The generic passthrough path MUST NOT set `awaitingPassthroughExit=true` for rt_sigreturn
  (syscall 15 at entry). After the rt_sigreturn exit stop fires (ORIG_RAX=-1, awaitingPassthroughExit=false),
  the dispatcher detects it via `ORIG_RAX == -1` (unsigned: 0xFFFFFFFFFFFFFFFF), resumes with
  PTRACE_SYSEMU(0), and normal SYSEMU operation resumes. See the "rt_sigreturn" handler note
  in the interception set section for full state machine details including the mid-clone interaction.
  **Group-stop during PTRACE_SYSCALL passthrough:** when in `PTRACE_SYSCALL` mode awaiting
  a passthrough syscall's exit stop, a group-stop may arrive instead. Track per-thread state:
  `awaitingPassthroughExit bool` on `tracedThread`. On any stop for a thread in that state:
  if it is a group-stop (WIFSTOPPED and signal is SIGSTOP/SIGTSTP/SIGTTOU/SIGTTIN), resume with
  `PTRACE_SYSCALL(signo)` (NOT PTRACE_CONT) — PTRACE_CONT(0) would both suppress the stop
  signal AND fail to arm the syscall-exit stop. PTRACE_SYSCALL(signo) forwards the stop signal
  AND keeps syscall tracing active so the syscall-exit stop fires after SIGCONT.
  If it is a syscall-exit stop (WSTOPSIG == SIGTRAP|0x80), clear the flag and resume normally.
- **`prctl(PR_SET_CHILD_SUBREAPER, 1)` at supervisor startup:** when a guest process
  double-forks to daemonize (fork→fork→parent exits→grandchild is orphaned), the grandchild
  is reparented to the nearest subreaper ancestor, not to host PID 1. This call is needed for:
  (a) guest `getppid()` — virtual PID 1 (init) must be the virtual parent, not real host PID 1;
  (b) SIGCHLD reaping — the supervisor must receive SIGCHLD for grandchildren that escape.
  Note: ptrace events (WIFEXITED, WIFSIGNALED) from tracees still arrive via wait4(-1, WALL)
  regardless of reparenting — WALL and ptrace parentage are independent of the normal child
  relationship. The subreaper call is NOT needed for ptrace event visibility.
  dockerd, containerd, and systemd all daemonize in this way. Call `prctl(PR_SET_CHILD_SUBREAPER, 1)`
  once at supervisor startup before forking any guest processes.
- **`dispatchCh` goroutine lifecycle:** when a process exits, goroutine A receives TWO events:
  PTRACE_EVENT_EXIT (pre-exit stop — process still exists, can still generate stops) then
  WIFEXITED (final exit — process gone). **At PTRACE_EVENT_EXIT: clear `tracedThread.awaitingPassthroughExit = false` (a thread killed
  mid-passthrough arrives here with the flag still set; leaving it set is harmless in practice
  since no further syscall stops arrive, but correct housekeeping prevents potential mis-dispatch
  if the state machine is extended), perform fd cleanup (close VirtualFDs, deregister from
  epoll sets, etc.) then resume with `ptrace(PTRACE_CONT, pid, 0, 0)`.
  PTRACE_CONT (NOT PTRACE_SYSEMU or PTRACE_SYSCALL) is correct here — the process is exiting
  and must be allowed to complete exit. Without PTRACE_CONT, the process hangs at the
  pre-exit stop and WIFEXITED never arrives.**
  **Close `doneCh[pid]` only on WIFEXITED, not
  PTRACE_EVENT_EXIT** — between the two stops, more ptrace events may arrive for the dying
  process and must still be dispatched to B_pid. On WIFEXITED, T_ptrace must: (1) close
  `doneCh[pid]` (NOT `dispatchCh[pid]` — closing dispatchCh directly would cause T_ptrace's own
  next send to panic), (2) delete the entry. B_pid's loop selects on both `dispatchCh`
  and `doneCh`: `select { case wstatus := <-dispatchCh[pid]: ... case <-doneCh[pid]: return }`.
  T_ptrace sends via: `select { case dispatchCh[pid] <- wstatus: case <-doneCh[pid]: }`.
  **DATA RACE WARNING: `dispatchCh` and `doneCh` are accessed from multiple goroutines
  (T_ptrace reads, B_parent writes entries at fork, T_ptrace deletes at exit) — they MUST be
  `sync.Map` instances (NOT plain Go maps). A plain `map[int]chan X` with concurrent reads and
  writes is a data race that triggers runtime panic under `-race`. Use:**
  ```go
  var dispatchCh sync.Map  // key=hostPID int, value=chan ptraceEvent
  var doneCh     sync.Map  // key=hostPID int, value=chan struct{}
  ```
  **sync.Map usage with select:** sync.Map returns `any` (interface{}); channels must be loaded
  and type-asserted before use in select statements. Pattern for B_pid:
  ```go
  evCh, _ := dispatchCh.Load(pid)    // returns any
  dCh, _  := doneCh.Load(pid)        // returns any
  eventCh := evCh.(chan ptraceEvent)  // type assertion; panics if wrong type (impossible by design)
  doneChan := dCh.(chan struct{})
  select { case wstatus := <-eventCh: ... case <-doneChan: return }
  ```
  To close doneCh[pid]: load the channel, type-assert, close it, then delete the key:
  ```go
  dCh, _ := doneCh.Load(pid)
  close(dCh.(chan struct{}))
  doneCh.Delete(pid); dispatchCh.Delete(pid)
  ```
  **Host PID recycling:** Linux reuses hostPIDs after process exit. To prevent stale channels
  from a previous process being used by a new process with the same hostPID: when T_ptrace
  processes WIFEXITED, it MUST delete the old entries BEFORE any new fork creates new channels
  for a recycled PID. Since T_ptrace is the sole goroutine deleting from dispatchCh/doneCh,
  and B_parent creates new entries only after PTRACE_EVENT_FORK (which fires BEFORE WIFEXITED
  for the parent), and fork + parent-WIFEXITED for the same PID is impossible, PID recycling
  can only occur after a child exits (WIFEXITED) and a new grandchild gets the same hostPID.
  The WIFEXITED delete happens before T_ptrace can process any subsequent fork from that PID
  (since T_ptrace processes events sequentially from waitCh). No additional synchronization needed.
  Never close `dispatchCh` — always use `doneCh` as the stop signal to avoid send-to-closed panics.
- Passthrough all other syscalls to real kernel. **Note on file syscalls in Phase 1:** since
  the VFS layer is not yet implemented, `openat`, `stat`, `read`, `write`, etc. all pass
  through directly to the real kernel. The guest binary and its dependencies are resolved
  from the real host filesystem. This is correct for Phase 1 — the VFS layer (Phase 2)
  intercepts these syscalls and redirects them through the overlay.
- Gap logging: log every unhandled syscall with structured fields (PID, comm, syscall number,
  arguments). Default policy: `passthrough+log`. Configurable to `enosys`.
  Syscall arguments are logged as raw values: integers as decimal, pointer arguments as
  hexadecimal addresses (NOT dereferenced — we do not read guest memory for gap logging,
  only for syscalls we actually handle). Example: `openat(AT_FDCWD, 0x7ffd1234, O_RDONLY)`.
- Cross-Simulation `ptrace`/`process_vm_readv`/`process_vm_writev` isolation:
  when a guest calls any of these, check if the target host PID belongs to THIS Simulation's
  process table. If not: return EPERM. This is not configurable — cross-Simulation ptrace
  cannot work in practice anyway because guest processes only see virtual PIDs (which are
  remapped per-simulation), so there is no reachable host PID for a process in another
  simulation. Intra-Simulation ptrace is normal debugging behavior, not inherently suspicious.
  The PID table lookup is O(1); the check adds no meaningful overhead.

**Unit tests (pkg/pid):**
- Table-driven: insert process, translate host↔virtual PID, resolve in nested namespace
- Namespace creation: child namespace sees PID 1, parent sees outer PID
- Reaping: removing a process cleans up all namespace mappings
- Edge cases: PID 1 signal immunity, init process detection
- Target: 100% coverage of `pkg/pid`

**Integration tests (Tier 2 — Go library tests):**
- `rt.Run("echo", "hello")` → stdout is `"hello\n"`, exit code 0
- `rt.Run("sh", "-c", "echo $$")` → prints virtual PID 1
- PID namespace nesting: `rt.Run(...)` inside a nested namespace sees PID 1
- Collect coverage via standard `go test -coverprofile`

**CI backends:** HostNative only at this phase, PLUS `posix_trap` build tag.

**`posix_trap` implementation (Phase 1, same delivery):**
- `pkg/loader`: minimal ELF parser — read headers, map PT_LOAD segments, set up stack,
  write auxiliary vector. Pure Go, no platform-specific code. Build constraint: `//go:build !linux || posix_trap`
  (also needed for non-Linux deployment; implementing it once covers both uses).
- `pkg/trap/posix`: scan mapped executable segments for `0x0F 0x05` (`syscall` instruction),
  replace with `0x0F 0x0B` (`ud2` — always raises SIGILL). Install `SIGILL` handler via
  raw `sigaction` (not `signal.Notify` — that doesn't provide `ucontext_t`). In same-process
  mode, syscall arguments are in registers readable from `ucontext_t` via `unsafe.Pointer`.
  **CRITICAL: must set `SA_SIGINFO` (0x4) in `sa_flags` when installing the handler.**
  (NOT 0x04000000 which is SA_RESTORER — a common off-by-24-bits typo.
  Linux sa_flags: SA_SIGINFO=4=0x4, SA_RESTART=0x10000000, SA_RESTORER=0x04000000.)
  Without `SA_SIGINFO`, the kernel only passes the signal number to the handler (not the
  ucontext_t pointer as the third argument). The entire register-access mechanism and PC advance
  are impossible without SA_SIGINFO. The raw sigaction struct must have `sa_flags |= SA_SIGINFO`.
  **x86-64 register access in SIGILL handler:**
  `golang.org/x/sys/unix` does NOT export `unix.UContext` or `unix.REG_RAX`. Define a
  custom struct matching the kernel's `ucontext_t` ABI for each architecture:
  ```go
  // Linux x86-64 — matches kernel struct ucontext / mcontext_t / sigcontext
  type ucontext64 struct {
      Flags    uint64
      Link     uintptr     // NOT *ucontext64 — Go GC would see a non-heap C pointer and panic
      Stack    [24]byte    // stack_t: ss_sp(8)+ss_flags(4)+pad(4)+ss_size(8)
      // NO padding here: uc_mcontext starts at byte 40 (8-byte aligned; no 16-byte requirement).
      // uc_flags(8)+uc_link(8)+uc_stack(24) = offset 40. sigcontext needs only 8-byte alignment.
      Mcontext [256]byte   // sigcontext starts at offset 40 from ucontext start
      // REG_RAX index within Mcontext: 13*8 = 104 (i.e. uc.Mcontext[104:112], NOT [144:152])
      // Absolute offset from start of ucontext64: 40 + 104 = 144 (for reference only)
  }
  // Correct Linux x86-64 mcontext_t Gregs[] indices (from <sys/ucontext.h>):
  // REG_R8=0, REG_R9=1, REG_R10=2, REG_R11=3, REG_R12=4, REG_R13=5, REG_R14=6, REG_R15=7
  // REG_RDI=8, REG_RSI=9, REG_RBP=10, REG_RBX=11, REG_RDX=12, REG_RAX=13, REG_RCX=14
  ```
  Cast the SIGILL handler's third argument (`*ucontext_t` in C) via `unsafe.Pointer`:
  `uc := (*ucontext64)(unsafe.Pointer(ucontext_ptr))`. Use build-tagged files per arch/OS.
  ARM64: `Mcontext.Regs[8]` = syscall nr, `Regs[0..5]` = args. Use build tags per arch.
  No separate `MemoryAccess` needed (same process). Dispatch to `PtraceEngine` interface.
  **CRITICAL: posix_trap handler must perform TWO writes before returning:**
  (1) Write the syscall return value into `ucontext_t.Mcontext.Gregs[REG_RAX]`
      (bytes 104–111 within Mcontext array for x86-64). Without this, the guest sees garbage in RAX.
  (2) Advance the PC register (RIP on x86-64) by 2 bytes past the `ud2` instruction:
      `uc.Mcontext[REG_RIP_BYTE_OFFSET : REG_RIP_BYTE_OFFSET+8]` += 2.
      Without the PC advance, signal return re-executes `ud2`, creating an infinite SIGILL loop.
  For x86-64: REG_RAX byte offset = 104, REG_RIP byte offset = 128 (index 16 in Gregs, each 8 bytes).
  Complete Gregs index table (from Linux `<sys/ucontext.h>` for x86-64):
    REG_R8=0, REG_R9=1, REG_R10=2, REG_R11=3, REG_R12=4, REG_R13=5, REG_R14=6, REG_R15=7,
    REG_RDI=8, REG_RSI=9, REG_RBP=10, REG_RBX=11, REG_RDX=12, REG_RAX=13, REG_RCX=14,
    REG_RSP=15, REG_RIP=16, REG_EFL=17, REG_CSGSFS=18, REG_ERR=19, REG_TRAPNO=20,
    REG_OLDMASK=21, REG_CR2=22.
  Byte offsets within Mcontext (= index * 8): RAX=104, RIP=128, RSP=120, RDI=64, RSI=72.
- Build constraint: `//go:build freebsd || solaris || (linux && posix_trap)`
- CI: `go test -tags posix_trap ./...` runs alongside the normal `go test ./...` job.
  Same tests, different `PtraceEngine` implementation. Behavioral divergence = interface bug.

---

### Phase 2: VFS and fakeroot

**Goal:** `simulacra run --user 0:0 ls -la /` shows correct virtual filesystem with correct fake ownership.

**IMPORTANT — clone() CLONE_CHILD_SETTID/CLONE_PARENT_SETTID required from Phase 2:** When
Phase 2 adds clone() support (non-namespace clone via PTRACE_EVENT_CLONE), the supervisor MUST
implement the `*child_tidptr` and `*parent_tidptr` virtualTID overwrite at PTRACE_EVENT_CLONE time.
See the clone() state machine in the Phase 1 section for the exact protocol. Without this,
`pthread_join` deadlocks for all multithreaded guests because `*child_tidptr` contains hostTID
instead of virtualTID. This requirement is stated as "required from Phase 2 onward" in the
CLONE_CHILD_CLEARTID description — an implementer MUST cross-reference that section.

**Implementation:**
- Mount table and overlay implementation
- Resolution order: synthetic > per-namespace virtual mounts > overlay upper > overlay lower > passthrough
  (matches the architecture section; per-namespace mounts created by guest `mount()` calls
  sit above the overlay layers but below synthetic /proc, /sys, /dev)
- Intercept `openat`, `stat`/`statx`, `getdents64`, `getdents` (syscall 78 — older static
  binaries and busybox use the 32-bit-compat version), `readlink`, `unlink`, `rename`, `mkdir`,
  `symlink`, `link`, `truncate`, `fallocate`
- Overlay upper/lower directory management, whiteout entries for deletions (stored in
  `.simulacra-residual.json` as `{"whiteout":true}` — NOT as real `.wh.*` files on disk;
  see Residual section)
- **VFS layer flag design** (canonical reference; see also CLI flag definitions above):
  ```
  --root /path         base filesystem — replaces host / as the bottom layer (default: /)
  --overlay /path      add a filesystem layer (repeatable). Flags are processed left-to-right:
                       the FIRST --overlay is the LOWEST layer (closest to --root); each
                       subsequent --overlay sits ABOVE the previous. The LAST --overlay is
                       the topmost — and implicitly the writable upper layer — unless
                       --in-memory is also present, in which case ALL --overlay layers are
                       read-only lowers and --in-memory provides the writable upper.
  --in-memory          writable upper layer in RAM; all --overlay layers become read-only lowers
  --read-only          bind mounts default to ro instead of rw; tmpfs mounts are still rw;
                       compatible with --in-memory (bind lowers are ro, RAM upper is rw)
  ```
  `--upper` does not exist as a separate flag — the last specified path IS the upper.
  The rule: **upper = `--in-memory` (if present, always topmost regardless of argv position);
  else upper = last `--overlay`; else upper = `--root` (default /)**. `--in-memory` is a
  position-independent override that always wins over declaration order for the topmost dst=/
  layer — see the canonical Layer Ordering section in Foundational Constraints for the full rule.
  This means `simulacra run bash` writes directly to the real host filesystem — no overlay,
  no sandboxing, no surprises. Sandboxing requires an explicit `--overlay` or `--in-memory`.
  Examples:
  ```
  simulacra run bash
    → base=/, upper=/ (passthrough — direct writes to real filesystem)

  simulacra run --root /foo bash
    → base=/foo, upper=/foo (direct writes to /foo)

  simulacra run --in-memory bash
    → base=/, upper=RAM (explicitly ephemeral)

  simulacra run --overlay /tmp/state bash
    → base=/, upper=/tmp/state (writes persisted to /tmp/state)

  simulacra run --overlay /base --overlay /extra --overlay /tmp/writes bash
    → base=/, lowers=[/base, /extra], upper=/tmp/writes

  simulacra run --root /foo --overlay /bar --overlay /baz --in-memory dockerd
    → base=/foo, lowers=[/bar, /baz], upper=RAM

  simulacra run --root /path/to/rootfs --read-only tar -C / -cf - .
    → export the rootfs; any write attempt returns EROFS
  ```
  **Warning:** reordering `--overlay` flags silently changes which layer is writable. Document
  this prominently in CLI help. When `--in-memory` is also specified, the ordering ambiguity
  disappears (all `--overlay` layers are definitively read-only lowers).
  **Flag order independence:** `--in-memory` and `--read-only` are boolean flags evaluated
  after all `--overlay` flags regardless of their position in the argv. `simulacra run --in-memory
  --overlay /a bash` and `simulacra run --overlay /a --in-memory bash` are identical — `/a` is a
  read-only lower in both cases. Only `--overlay` order relative to OTHER `--overlay` flags
  matters (stacking order).
- `--read-only`: bind mounts default to `ro` instead of `rw`; tmpfs mounts are always `rw`;
  explicit `,rw` on any `--mount` still overrides; compatible with `--in-memory` (bind lowers
  are ro by default, in-memory upper is writable); same semantics as Docker `--read-only`
- `UpperBackend` interface abstracting the overlay upper layer storage:
  ```go
  type UpperBackend interface {
      ReadFile(path string) ([]byte, error)
      WriteFile(path string, data []byte, mode os.FileMode) error
      Mkdir(path string, perm os.FileMode) error
      Remove(path string) error
      Rename(oldpath, newpath string) error
      Stat(path string) (os.FileInfo, error)
      ReadDir(path string) ([]os.DirEntry, error)
      // OpenFd materialises the file as a real fd for plugin SCM_RIGHTS passing.
      // Returns an UpperFd interface (NOT *os.File) so MemBackend can return *trackedMemFd
      // with its custom Close() that writes back to the in-memory map.
      // DirBackend: wraps os.Root.OpenFile() result. MemBackend: returns *trackedMemFd.
      OpenFd(path string) (UpperFd, error)
  }

  // UpperFd is the file handle returned by UpperBackend.OpenFd.
  // Both *os.File (DirBackend) and *trackedMemFd (MemBackend) satisfy this interface.
  // Callers use Fd() to get the real kernel fd for SCM_RIGHTS passing.
  // **IMPORTANT:** use UpperFd as the return type (NOT *os.File). *trackedMemFd embeds
  // *os.File but is NOT assignable to *os.File in Go — the interface is required so that
  // *trackedMemFd's custom Close() (which writes back to the in-memory map) is called.
  type UpperFd interface {
      io.ReadWriteCloser
      Fd() uintptr  // real kernel fd number, for SCM_RIGHTS / SECCOMP_IOCTL_NOTIF_ADDFD
  }
  ```
  `OpenFd(path string) (UpperFd, error)` is required for plugin FD-passing (plugins receive
  a real fd, not a byte slice). `DirBackend.OpenFd` returns a real fd opened via `os.Root.OpenFile()` (Go 1.25+).
Using `os.Root` for ALL DirBackend file operations prevents path-escape attacks (e.g. a
symlink in the overlay pointing to `../../etc/shadow`). `os.Root` confines all operations
to the overlay upper directory. This is the primary security benefit of using `os.Root` as
the DirBackend implementation. `MemBackend.OpenFd`
  creates a `memfd_create` (Linux 3.17, `golang.org/x/sys/unix.MemfdCreate` — no CGo),
  copies the in-memory content into it, and returns a `*trackedMemFd`. `trackedMemFd` embeds
  `*os.File` and implements `UpperFd`; its `Close()` reads the final memfd content back and
  updates the in-memory map entry. Plugins call `f.Fd()` to get the real file descriptor
  number for `SCM_RIGHTS` passing. Plugins are transparent to the backing type.
  Two implementations in `pkg/vfs/upper`:
  - `DirBackend`: disk-backed (used when the last `--overlay /path` is the writable upper)
  - `MemBackend`: in-memory (`map[string]*memNode`, ~200-400 lines, pure Go). **OOM behavior:**
    MemBackend writes consume process RAM. No internal quota is enforced — if the guest writes
    more data than available RAM, the Go runtime will exhaust memory and the process will be
    OOM-killed by the OS. This is the same behavior as running out of disk space on DirBackend
    (except the failure mode is OOM instead of ENOSPC). For quota enforcement, run the outer
    container with `--memory` limits. A future enhancement could track MemBackend allocation
    and return ENOSPC before OOM, but this is not in scope for Phase 2.
- `--in-memory` flag: selects `MemBackend` — upper layer lives entirely in process RAM,
  no disk writes, ephemeral (lost on exit). Reads still access the lower filesystem; only
  writes go to RAM. Flag semantics:
  - `--in-memory` alone: real host filesystem is lower layer, RAM is upper
  - `--overlay /path --in-memory`: `/path` is lower layer (read-only), RAM is upper —
    useful for ephemeral modifications on top of a persisted overlay
  - `--in-memory --read-only`: valid — bind mounts are ro by default, RAM upper is writable;
    ephemeral writes with read-only bind layers by default
  `MemBackend` is also the test backend for `pkg/vfs` unit tests — disk-free, fast, hermetic.
  Invaluable from Phase 2 onward regardless of operational use case.
- Inode metadata database (`InodeMeta`: UID, GID, Mode, DevType, DevMajor, DevMinor)
  persisted at `$OVERLAY/.simulacra-residual.json`. Format: **JSON** — human-readable, `jq`-
  queryable (`jq '."/etc/shadow"' .simulacra-residual.json`), diff-able, versioned via a `version`
  key, and accessible from outside the simulation without any special tooling.
  **DirBackend:** Written atomically via temp file + `rename()` in the overlay upper dir.
  **MemBackend:** No disk file; Residual state lives in the in-memory inode table (the whole
  MemBackend is in-process RAM). "Atomic writes" for MemBackend means holding the inode's
  `mu` write lock for the full update — no temp file needed. A corrupt or missing Residual on disk is detected on DirBackend
  load and treated as empty (guest sees real file ownership — recoverable, logged at WARN).
- **VFS permission checking:** The VFS enforces mode bits using the guest process's virtual
  UID/GID (from the Simulation's fakeroot state). When a guest opens a file, the VFS checks
  `(file_mode, file_uid, file_gid)` from the Residual (or real filesystem if no Residual entry)
  against the process's virtual UID/GID. Fakeroot running as virtual UID 0 bypasses permission
  checks (root ignores read/write/execute bits). Non-root virtual UIDs are subject to normal
  permission checking. This means `chmod 000 /etc/shadow && cat /etc/shadow` fails for virtual
  non-root and succeeds for virtual root — matching real Linux behavior.
- **O_CREAT | O_EXCL semantics:** if the VFS resolves the path to ANY existing entry (in any
  layer — upper, lower, or synthetic) **that is NOT a whiteout**, `open(O_CREAT|O_EXCL)`
  returns EEXIST. A whiteout entry means the file was DELETED — so `open(O_CREAT|O_EXCL)` on
  a whiteout'd path succeeds (creates a new file in upper, removing the whiteout). A file in
  a lower layer without a whiteout "exists" even if not yet COW'd to upper.
- **Virtual inode number stability:** `stat().st_ino` must be stable across calls for tools
  like `rsync` and `find -inum`. Virtual inode numbers are derived deterministically:
  - Files in overlay upper or lower layers: use `(device, inode)` pair from `fstat()` as the
    unique key internally, but PRESENT only `ino` in `st_ino` to guests. Inode numbers from
    different layers (different devices) CAN collide; this is accepted as a known limitation
    matching real overlayfs behavior. Guests that detect hardlinks via `st_ino` alone may see
    false positives — this is documented in user-facing errata. Internal hardlink detection
    uses `(dev, ino)` so the supervisor itself is not confused by collisions.
    Stable as long as the underlying real filesystem inode is stable.
  - Files after COW (copied from lower to upper): the upper copy gets a NEW real inode
    number. The inode number changes on first write. This matches real overlayfs behavior.
  - Synthetic VFS entries (/proc, /sys, /dev entries): inode numbers from a reserved range
    allocated SEQUENTIALLY from `0xF000_0000_0000_0000` upward (one per synthetic entry,
    assigned at Simulation startup). A counter per Simulation (`atomic.Uint64` in the
    `Simulation` struct, initialized to 0; add `SyntheticInoBase = 0xF000_0000_0000_0000`)
    tracks the next allocation; thread-safe via atomic increment. Per-Simulation counters
    ensure inode numbers are unique within the Simulation but may collide across Simulations
    (acceptable: each Simulation has a separate VFS namespace).
    Total synthetic entries per Simulation are in the hundreds; overflow is not a concern.
  - Hardlinked files (Phase 2): all names in a hardlink group return the same virtual inode
    number (the inode number of the canonical copy in upper or lower layer).
- **Overlay COW concurrency:** COW (copy-on-write to upper) must be atomic from the guest's
  perspective. Use a temporary file in the upper layer, write the copy, then `rename()` into
  place. If the copy fails (e.g., upper directory full), return `ENOSPC` to the guest syscall.
  **COW concurrency:** key the dedup lock by the **lower-layer `(dev, ino)`** — this is stable
  because lower-layer inodes don't change, and we only COW files from lower layers. The upper
  layer gets a NEW inode after COW, so `(upper, dev, ino)` is not the right key for preventing
  double-COW. Use `var cowInFlight sync.Map` (Go's `sync.Map` is NOT generic even in Go 1.25+;
  use `sync.Map` with `any` values and type-assert to `chan struct{}` on Load/Store; key is
  a `cowKey struct{dev, ino uint64}` comparable struct, which IS valid as a map key)
  where the value is `chan struct{}` that signals COW completion; a racing goroutine waits
  on the channel rather than starting its own COW.
- Intercept `getuid`/`geteuid`/`getgid`/`getegid`/`getgroups` → return virtual UID/GID
- Intercept `setuid`/`setgid`/`setresuid`/`setresgid` → update virtual state, never call through
- Intercept `fstat()` on injected fds: look up the fd in the virtual fd table, get the inode
  number from the real fstat result, overlay Residual entry — same as `stat()` but keyed
  by fd rather than path. Easy to forget after implementing stat() correctly; must be explicit.
- Hardlink tracking (Phase 1 MVP): COW breaks hardlink relationships — copy both files to
  upper as independent inodes. Phase 2 defers full hardlink Residual tracking; this placeholder
  behavior is correct and will be improved in a follow-on pass within Phase 2.
- Abstract Unix socket isolation (`--abstract-sockets`, default: `isolate+log`):
  abstract sockets are a security concern by nature — any use is worth logging.
  Intercept `bind(AF_UNIX, path)` and `connect(AF_UNIX, path)` when `path` starts with `\0`.
  In `isolate+log` mode: replace `\0foo` with `\0sim-<id>-foo` before passing to the real
  kernel, and log every bind/connect with the virtual path and Simulation ID.
  Maintain a per-Simulation mapping so intra-Simulation connects resolve correctly.
  The mangling function is a pure transform of the Simulation ID and the virtual path —
  no external state, deterministic, trivially reversible for logging.
- Intercept `chown()`/`fchown()`/`lchown()` → write to Residual only
- Intercept `chmod()`/`fchmod()` → write mode to Residual only, never call through to real kernel
- Intercept `mknod()`: if supervisor is UID 0 with CAP_MKNOD (common in `docker run` without
  `--user`), create a real device node in overlay upper — real nodes survive kernel-level
  `stat()` checks without requiring VFS interception, and work correctly with fds passed across
  process boundaries. Otherwise: create a regular file in overlay upper, record device
  type/major/minor in Residual, route subsequent `open()` to the device handler.
- Synthetic `/dev`: null, zero, urandom, full, stdin/stdout/stderr symlinks
- Add seccomp-unotify fast path for passthrough syscalls (performance optimization).
  **Terminology clarification:** Phase 2 uses `SECCOMP_RET_USER_NOTIF` (seccomp-unotify),
  NOT `SCMP_ACT_TRACE`. These are different seccomp actions:
  - `SCMP_ACT_TRACE` generates a ptrace `PTRACE_EVENT_SECCOMP` stop (still slow)
  - `SECCOMP_RET_USER_NOTIF` sends to the supervisor's notifier fd (faster, decoupled from ptrace)
  Phase 2 uses `SECCOMP_RET_USER_NOTIF` for intercepted syscalls and `SCMP_ACT_ALLOW` for
  passthrough. References to "SCMP_ACT_TRACE fast path" in earlier sections are misleading;
  the correct term is "seccomp-unotify fast path."
  **Our filter vs guest filter — explicit relationship:**
  1. OUR filter: installed by the `--there-is-no-spoon` shim before execving the guest.
     Classifies syscalls as USER_NOTIF (needs supervisor) or ALLOW (pass through fast).
  2. GUEST filter: when a guest calls `seccomp(SECCOMP_SET_MODE_FILTER, ...)`, we intercept
     it, rewrite it (Phase 3), and let the kernel install it on top of our filter.
     Our filter classifies syscalls as USER_NOTIF or ALLOW (NOT TRACE — SCMP_ACT_TRACE
     adds no performance benefit over PTRACE_SYSEMU and is not the Phase 2 mechanism).
  3. Both filters coexist in the kernel's filter chain. Linux evaluates ALL seccomp filters
     and selects the MOST RESTRICTIVE action (lowest numeric value — **with the critical
     exception that KILL_PROCESS = 0x80000000 has the HIGHEST numeric value but also the
     HIGHEST priority; always use the `seccomp_action_priority()` ladder, not raw numeric
     comparison — see the BPF rewrite table for the complete priority ordering**). For the
     actions relevant to Phase 2 (ERRNO = 0x00050000, USER_NOTIF = 0x7fc00000, ALLOW = 0x7fff0000),
     the numeric ordering happens to match priority order: ERRNO is more restrictive than
     USER_NOTIF, so if the guest filter returns ERRNO for a syscall in our interception set,
     ERRNO wins and we never see it. ALLOW is less restrictive than USER_NOTIF, so USER_NOTIF
     still fires even if the guest filter returns ALLOW. That's why Phase 3 must rewrite only
     guest ERRNO/KILL/TRAP rules for our
     interception set to ALLOW — not ALLOW rules, which already let USER_NOTIF win.
  4. Result: guest sees its own security policy; our interception layer is transparent.
- Add `--there-is-no-spoon` shim re-exec for seccomp-unotify notifier fd handoff
- **`SECCOMP_ADDFD_FLAG_SEND` version gate (required in Phase 2):** any Phase 2 feature that
  combines ADDFD + NOTIF_SEND in a single ioctl must gate on Linux 5.14+. On 5.9–5.13 hosts,
  call `SECCOMP_IOCTL_NOTIF_ADDFD` (without FLAG_SEND) first, then `SECCOMP_IOCTL_NOTIF_SEND`
  separately. Detect 5.9–5.13 via `EINVAL` from ADDFD with FLAG_SEND set and fall back to the
  two-step path. See Security Model section ("Phase version gate for FLAG_SEND") for details.

**Unit tests (pkg/vfs, pkg/vfs/inode):**

VFS path resolution — table-driven, targeting every branch:
```go
// Example table structure — actual cases number 30+
var resolutionTests = []struct {
    name     string
    mounts   []Mount
    path     string
    want     ResolvedEntry
}{
    {"path in overlay upper", ...},
    {"path only in lower", ...},
    {"path in synthetic /proc", ...},
    {"whiteout in upper hides lower", ...},
    {"symlink in upper followed", ...},
    {"symlink crossing mount boundary", ...},
    {"nested mount shadows lower", ...},
    {"synthetic mount highest priority", ...},
    // ... 20+ more
}
```

Residual:
- Create, read, update, delete entries
- stat() response construction with Residual overlay applied
- chown() writes to Residual, never calls through
- mknod() creates regular file + Residual entry, open() routes to device handler
- Hardlink phase 1: COW breaks relationship, both files copied, no Residual link

Target: 100% coverage of `pkg/vfs` and `pkg/vfs/inode`.

**Integration tests (Tier 2 — Go library tests):**
- `rt.Run("stat", "/")` with `WithUser(0,0)` → UID=0, GID=0 in output
- `rt.Run("sh", "-c", "touch /etc/test && stat /etc/test")` → UID=0 in overlay upper
- `rt.Run("ls", "-la", "/dev")` → synthetic null, zero, urandom present
- `compat` package: `rt.Emulated().Stat("/etc/passwd")` vs `rt.Real(HostNative).Stat(...)` → results match
- Coverage via `go test -coverprofile` (no binary exec needed)

**CI backends:** HostNative. Add UML 5.15 at end of phase.

---

### Phase 3: Process environment

**Goal:** `simulacra run --user 0:0 bash` works interactively.

**Outer-seccomp caveat (vanilla `docker run`):** `sethostname`, `mount`, `umount`, `unshare`,
and `setns` are blocked by Moby's default seccomp profile with ERRNO before the supervisor's
USER_NOTIF handler fires. In vanilla `docker run`, these Phase 3 deliverables require EITHER
`--security-opt seccomp=unconfined` OR the hybrid PTRACE_SYSEMU mode (see Constraints section).
Interactive bash itself does not call these syscalls, so the Phase 3 goal is achievable in
vanilla mode — but any bash script that calls `hostname -b foo` or `mount` will fail with
ERRNO from the outer seccomp, not from the supervisor. Document this for Phase 3 operators.

**Implementation:**
- `uname()` interception → virtual kernel version, architecture, hostname
- Virtual kernel version configuration (`--kernel-version 5.15.0`)
- **`clone(CLONE_NEWUTS)` and `unshare(CLONE_NEWUTS)`:** graduate at Phase 3 per graduation table.
  Both paths must be implemented in Phase 3 (the graduation table covers both syscalls):
  - **`unshare(CLONE_NEWUTS)`**: create new UTSNamespace (hostname/domainname = "", parent = Process.utsNS);
    update Process.utsNS to the new copy; all subsequent `gethostname()`/`sethostname()` on this
    thread group use the new namespace.
  - **`clone(CLONE_NEWUTS)` (CLONE_NEWUTS flag set in clone() flags):** at PTRACE_EVENT_CLONE,
    detect CLONE_NEWUTS in pendingCloneFlags; create a new UTSNamespace (empty hostname/domainname, parent pointer set to current utsNS); set
    `childProcess.utsNS` to the new copy (parent retains its original utsNS). This is handled by
    the Phase 6 namespace clone flag-stripping mechanism (strip CLONE_NEWUTS from flags before
    real kernel clone), but for CLONE_NEWUTS specifically, Phase 3 must implement a minimal
    flag-stripping mechanism BEFORE the full Phase 6 clone machinery exists:
    **Phase 3 minimal CLONE_NEWUTS stripping:** at the clone() entry stop, strip CLONE_NEWUTS
    from RDI using PTRACE_SETREGS (set `regs.RDI &^= CLONE_NEWUTS`) before resuming with
    PTRACE_SYSCALL. The kernel then runs a plain clone() without CLONE_NEWUTS; the supervisor
    creates the new UTSNamespace at PTRACE_EVENT_CLONE as described above. This is a Phase 3-only
    simplified version of the Phase 6 generic CLONE_NEW* stripping that only handles CLONE_NEWUTS.
    Phase 3 must also separately handle `unshare(CLONE_NEWUTS)` (direct Process.utsNS update — creates a new UTSNamespace deep-copy and updates Process.utsNS; NOT a VirtualFD table operation).
    **Implementers following only the Phase 3 section must not leave `clone(CLONE_NEWUTS)`
    returning ENOSYS** — the graduation table explicitly graduates it at Phase 3.
  Required for dockerd Phase 6. **NOTE:** the interception set's "ENOSYS for Phases 1-5" note for
  CLONE_NEWUTS is overridden by the graduation table — implement in Phase 3, not Phase 6.
- **`setns(fd, CLONE_NEWUTS)` and `setns(fd, CLONE_NEWTIME)`:** also graduate at Phase 3 (per the
  setns graduation table). Join an existing UTS or time namespace fd: validate the fd type, then
  update `Process.utsNS` (for CLONE_NEWUTS) or `Process.timeNSForChildren` (for CLONE_NEWTIME,
  using the same deferred semantics as `unshare(CLONE_NEWTIME)`). Required for `docker exec`
  which uses `setns` to join a container's UTS namespace. **Implementers must not miss this** —
  the Phase 3 implementation list mentions clone/unshare for NEWUTS but setns is a separate syscall.
- Fake `/lib/modules/$(uname -r)/` served via VFS (modules.dep, modules.alias, stub .ko files)
- Module registry: `finit_module`/`init_module` intercept → check registry → return 0 or ENOENT
- `capget()`/`capset()` → return/accept virtual capability set; never expose real caps
- `prctl()`: `PR_CAP_AMBIENT_*`, `PR_SET_SECUREBITS`, `PR_SET_NO_NEW_PRIVS` tracked in virtual
  process state. **`PR_SET_PDEATHSIG` must also be intercepted starting from Phase 1:**
  in Phase 1, if passed through to the real kernel, the guest process registers pdeathsig with
  the supervisor's T_ptrace OS thread as its real parent — causing non-deterministic SIGTERM/etc.
  to the guest if T_ptrace's goroutine exits (e.g. on panic before syscall.Exit). **Do NOT call
  through to the real kernel** — the kernel delivers pdeathsig to the kernel parent (supervisor
  process), not the virtual parent. Intercept and store the
  requested signal in `Process.pdeathsig` from Phase 1 onward. At virtual parent's
  WIFEXITED, deliver pdeathsig to all children that requested it via `kill(child.hostTGID, pdeathsig)`
  (thread-group targeted, per the pdeathsig delivery note in the Process struct definition —
  NOT tgkill() to the specific setter thread, which risks dropping the signal if that thread has
  pdeathsig blocked). Without this,
  PR_SET_PDEATHSIG-using programs (Go's SysProcAttr.Pdeathsig, container runtimes) never
  receive the signal on virtual parent death.
  **`Process.pdeathsig syscall.Signal` field must be added to the Process struct in Phase 1**
  (see Phase 1 implementation — the field is required from Phase 1 onward for interception
  and storage; the DELIVERY logic is completed here in Phase 3). This note documents the
  full delivery implementation; the field itself is a Phase 1 addition.
- Seccomp BPF rewriting: walk guest's BPF bytecode, downgrade ERRNO rules covering our
  interception set to ALLOW before installing. **CRITICAL — flag stripping (from Security Model
  section):** when the guest calls `seccomp(SECCOMP_SET_MODE_FILTER, flags, bpf)`, strip BOTH
  `SECCOMP_FILTER_FLAG_TSYNC` AND `SECCOMP_FILTER_FLAG_TSYNC_ESRCH` from the `flags` argument
  before allowing the filter to install. Returning EINVAL for TSYNC or TSYNC_ESRCH breaks
  container creation with libseccomp ≥ 2.5 (runc, containerd, modern crun) on Linux 5.7+ hosts.
  See the Security Model section for the full TSYNC stripping and KILL_THREAD rewrite table.
- Signal routing through virtual PID table; SIGTRAP forwarded carefully
- Sessions and process groups: `setsid()`, `setpgid()`, `tcsetpgrp()`; virtual session table
- PTY allocation: virtual `/dev/ptmx`, `/dev/pts/N`. PTY numbers are per-Simulation,
  allocated from a sequential counter starting at 0. PTY numbers are NOT recycled (counter
  only increments) to avoid confusion in a running session. `posix_openpt()` / `open("/dev/ptmx")`
  → allocate next counter value N, create master/slave pair, return master fd. `ptsname()`
  → return "/dev/pts/N". `grantpt()`/`unlockpt()` → no-op (we own the PTY).
  PTYs are cleaned up when the master fd is closed. On master close: send SIGHUP to the
  foreground process group of the slave (matching Linux behavior — programs relying on SIGHUP
  for cleanup receive it correctly). PTY counter is **per-devpts-instance** — each `devpts`
  mount (created via `mount -t devpts -o newinstance ...`) has its own independent sequential
  counter starting at 0, stored on the devpts `FilesystemInstance` (NOT a single per-Simulation
  counter). `posix_openpt()` / `open("/dev/ptmx")` allocates from the devpts instance associated
  with the calling process's current `/dev/pts` mount. **Routing:** when intercepting
  `open("/dev/ptmx")` or `open("/dev/pts/ptmx")`:
  **Step 1:** Resolve the open path via VFS to find the devtmpfs (or devpts) handler serving it.
  **Step 2:** Search the calling process's MountNamespace for a Mount entry with `FSType == "devpts"`
  (the devpts handler is the PTY allocator). **Do NOT use prefix-match on the open path** — `/dev/ptmx`
  is on the devtmpfs at `/dev`, not inside any devpts mount, so prefix-matching `/dev/ptmx` only
  finds the devtmpfs. Instead, scan MountNamespace.mounts for any `FSType=="devpts"` entry. If
  multiple devpts mounts exist, use the one whose Target is the "pts" subdirectory sibling of the
  open path's directory (e.g., for `/dev/ptmx`, prefer the devpts mount at `/dev/pts`).
  **Step 3:** Use that devpts Mount's FilesystemInstance for PTY allocation. If no devpts Mount
  is found in the namespace, return ENOENT. This handles post-pivot_root namespaces where devpts
  may be at any Target path.
  Concurrent `posix_openpt()` calls within
  the same devpts instance must be atomic (use an `atomic.Uint64` on the devpts instance struct).
  A per-Simulation counter would cause PTY number collisions between containers — runc mounts
  `devpts -o newinstance` for every container precisely to get isolated PTY number spaces. The
  virtual `/dev/pts/` directory lists active PTYs for that devpts instance.
- `/proc/self/status`: virtual PID, UID/GID, capability fields
- `/proc/self/mountinfo`: virtual mount table in correct format
- `/proc/self/cgroup`: Phase 3 placeholder branches on `Simulation.CgroupMode`:
  - CgroupV2: return `"0::/\n"` (minimal valid v2 format indicating root cgroup)
  - CgroupV1: return multi-line v1 format using the standard controller list. **CRITICAL: the
    hierarchy ID numbers in `/proc/self/cgroup` MUST match the hierarchy IDs in
    `/proc/self/mountinfo`.** Moby's cgroupv1 detection reads both files and correlates
    controller-name→hierarchy-ID→mount-point across them. Inconsistent numbering causes dockerd
    to conclude that some controllers are unmounted and fail to start.
    **Canonical hierarchy ID table:** define `Simulation.cgroupV1HierarchyIDs map[string]int`
    initialized in `NewSimulation()` with the fixed canonical numbering below. BOTH
    `/proc/self/cgroup` AND the cgroupv1 mount entries in `/proc/self/mountinfo` must read from
    this same table — never hardcode IDs in two separate places where they can drift. Example:
    `cgroupV1HierarchyIDs["name=systemd"] = 1; cgroupV1HierarchyIDs["cpu,cpuacct"] = 2; ...`
    Use a shared canonical counter (e.g., in `Simulation`) that assigns IDs once and uses them in BOTH files:
    ```
    1:name=systemd:/
    2:cpu,cpuacct:/
    3:memory:/
    4:pids:/
    5:blkio:/
    6:devices:/
    7:freezer:/
    8:net_cls,net_prio:/
    9:cpuset:/
    10:hugetlb:/
    11:perf_event:/
    12:rdma:/
    ```
    The mountinfo entries for these subsystems use the same hierarchy IDs (e.g., peer=2 for
    cpu,cpuacct). Do NOT hardcode different numbers in the two files.
  Full implementation (with actual cgroup paths like `0::/docker/abc123`) is Phase 4.
- `/proc/PID/maps` path-rewriting: rewrite host paths in the maps output to virtual paths via
  reverse VFS lookup (e.g., `/tmp/overlay/upper/lib/libc.so.6` → `/lib/libc.so.6`). Required
  before Phase 6; the asan/jemalloc/Go runtime paths exercise this from the first
  dynamically-linked guest binary. See also the `[vdso]` / time virtualization note in the VFS section.
- `gethostname()`/`sethostname()` → virtual UTS namespace, configurable via `--hostname`

**Unit tests (pkg/module, pkg/kernel, pkg/seccomp, pkg/proc):**

Module registry:
- Known+implemented module → returns 0, updates lsmod state
- Known+unimplemented → returns ENOENT, logs
- Unknown → returns ENOENT, logs with higher severity (gap entry)
- Version gating: module with `Since: 5.19` returns ENOENT when `--kernel-version 5.15`

Kernel version comparison:
- `KernelVersion{5,15,0}.AtLeast(KernelVersion{5,14,0})` → true
- `KernelVersion{5,15,0}.Before(KernelVersion{5,16,0})` → true
- Boundary cases, patch version handling

BPF rewriting:
- Input: BPF program with ERRNO rule for syscall 316 (renameat2)
- Output: same program with ERRNO → ALLOW for syscall 316, others unchanged
- Input: BPF program with no rules touching our interception set → output identical to input
- Input: BPF program with TRACE rule → TRACE preserved (we want this)

procfs content generation:
- `/proc/PID/status`: given Process struct → correct Uid, Gid, CapEff lines
- `/proc/self/mountinfo`: given MountNamespace → correct format, correct fstype fields
- Snapshot tests: record expected output once, compare on every run (catches format regressions)

Target: 100% coverage of `pkg/module`, `pkg/kernel`, `pkg/seccomp`, `pkg/proc`.

**Integration tests (Tier 2 — Go library tests):**
- `rt.Run("id")` with `WithUser(0,0)` → `uid=0(root) gid=0(root)`
- `rt.Run("uname", "-r")` with `WithKernelVersion("5.15.0")` → `5.15.0\n`
- `rt.Run("modprobe", "overlay")` → exit 0; `rt.Run("lsmod")` stdout contains `overlay`
- Signal routing: init immunity for virtual PID 1 (`rt.Signal(pid1, syscall.SIGTERM)` → process survives)
- Coverage via `go test -coverprofile`

**CI backends:** HostNative + UML 5.15 + UML 6.6.

---

### Phase 4: Cgroup virtualization

**Goal:** dockerd starts without crashing on cgroup detection.

**Implementation:**
- `statfs("/sys/fs/cgroup")` interception → return magic number for configured cgroup mode
  (`CGROUP2_SUPER_MAGIC` for v2, `TMPFS_MAGIC` for v1)
- `statfs("/sys/fs/cgroup/unified")` → `CGROUP2_SUPER_MAGIC` in hybrid mode (hybrid is a
  fully-supported mode; v2 is the default — see `--cgroup-mode` flag)
- Synthetic `/sys/fs/cgroup/` hierarchy (v1 or v2 per `--cgroup-mode`)
- Virtual cgroup tree: in-memory `CgroupNode` tree, writable file values stored per-node
- `/proc/self/cgroup`: v1 format (`11:memory:/docker/...`) or v2 format (`0::/docker/...`)
- `/proc/self/mountinfo`: fake cgroup subsystem mounts with correct fstype and options fields
- `/proc/net/ip_tables_names`: empty file initially (no legacy iptables rules loaded)
- `lsmod` output and `/sys/module/` populated from module registry
- Resource limit enforcement via lazy `pendingRlimit` queue: Phase 1 uses PTRACE_SYSCALL injection;
  Phase 2+: supervisor calls `unix.Prlimit(hostPID, ...)` directly (see Foundational Constraints
  "Phase 2 setrlimit injection" — PTRACE_SYSCALL injection is incompatible with Phase 2's PTRACE_CONT
  model). Real kernel enforcement via either path. Default
  cgroup mode when `--cgroup-mode` is omitted: **v2** (always, regardless of host cgroup
  version — the guest always gets a clean v2 hierarchy unless v1 is explicitly requested).

**Unit tests (pkg/cgroup, pkg/proc continuation):**

Cgroup tree:
- Create hierarchy: root → docker → container-id → correct paths exist
- Write `memory.limit_in_bytes = 536870912` → read back returns `536870912\n`
- `statfs()` response: v1 → TMPFS_MAGIC (0x01021994), v2 → CGROUP2_SUPER_MAGIC (0x63677270)

Cgroup file content generation — snapshot tests:
- v1 `/sys/fs/cgroup/memory/memory.stat` → correct format with all expected fields
- v2 `/sys/fs/cgroup/cgroup.controllers` → `cpu io memory pids\n`

mountinfo cgroup entries:
- v1 mode → entries for each subsystem (`memory`, `cpu,cpuacct`, `blkio`, etc.) with
  `fstype=cgroup` and correct options
- v2 mode → single entry with `fstype=cgroup2`

Detection sequence test (pure unit test, no real dockerd):
- Simulate the exact sequence Moby's `sysinfo_linux.go` performs:
  1. `statfs("/sys/fs/cgroup")` → our response
  2. Parse `/proc/self/mountinfo` → our response
  3. Open `/sys/fs/cgroup/memory/memory.memsw.limit_in_bytes` → our response
  4. Verify the detection result matches expected mode

Target: 100% coverage of `pkg/cgroup`.

**Integration tests (Tier 2 — Go library tests):**
- `rt.Run("cat", "/sys/fs/cgroup/cgroup.controllers")` with `WithCgroupMode(CgroupV2)` → `cpu io memory pids\n`
- `rt.Run("cat", "/proc/self/cgroup")` with `WithCgroupMode(CgroupV1)` → v1 format lines
- `rt.Run("stat", "-f", "/sys/fs/cgroup")` with `WithCgroupMode(CgroupV1)` → Type: tmpfs
- Full Moby detection sequence test: call `rt.VFS().Statfs("/sys/fs/cgroup")` + open the
  mountinfo + probe subsystem files in order, verify the resulting detection is `CgroupV1`
- Coverage via `go test -coverprofile`

**CI backends:** HostNative + UML 5.15 + UML 6.6.

---

### Phase 5: Networking

**Goal:** `simulacra curl https://example.com` works.

**Prerequisites:**
- **`CAP_NET_RAW` required for AF_PACKET:** Phase 5 uses `socket(AF_PACKET, ...)` which requires
  `CAP_NET_RAW` in the effective capability set. Under `--user 1000:1000` without special setup,
  this fails with EPERM. For `--user 1000:1000` deployments, either (a) run as `--user 0:0` or
  (b) implement TUN/TAP fallback (requires `CAP_NET_ADMIN` which is also absent by default), or
  (c) document Phase 5 as requiring `--user 0:0` or `--cap-add NET_RAW`. The implementation must
  handle the EPERM case explicitly and fall back to virtual-only networking (no external connectivity).
- **`NETLINK_SOCK_DIAG` (protocol 4) required for runc network namespace verification:** runc and
  containerd's `libnetwork` use SOCK_DIAG to verify network namespace isolation. Without it,
  container network setup hangs waiting for NLMSG_DONE. Implement SOCK_DIAG returning a proper
  `NLMSG_DONE` response with: `nlmsg_type=NLMSG_DONE(3)`, `nlmsg_flags=NLM_F_MULTI` (required
  for libmnl-based tools like `ss` to recognize end of multipart stream), `nlmsg_seq=request.nlmsg_seq`,
  `nlmsg_pid=0`, `nlmsg_len=20` (16-byte header + 4-byte int payload = 0). Without `NLM_F_MULTI`, `ss`
  continues blocking indefinitely. (Also in the known-limitations table as P2 Phase 5.)
- **Alpine Linux (musl libc) is compatible** with the always-ENOSYS clone3 policy: musl 1.2.5
  (Alpine 3.23, verified against upstream source) does not use clone3 — thread and process
  creation use the classic clone() syscall. Alpine images (`alpine:latest curl`) can be used for
  Phase 5 validation without any clone3 emulation.

**Implementation:**
- **AF_PACKET packet filtering:** a raw `AF_PACKET` socket on `eth0` receives ALL frames,
  including those destined for the host's own TCP/IP stack. Without filtering, gVisor's link
  endpoint will process frames belonging to the host and may emit RSTs or ARP replies for IPs
  it doesn't own. Use `setsockopt(SO_ATTACH_FILTER)` (cBPF) or `setsockopt(SO_ATTACH_BPF)`
  (eBPF) to filter INCOMING frames: accept only frames addressed to virtual MACs or IPs.
  **Important: `SO_ATTACH_FILTER` only filters incoming frames (host→gVisor). It does NOT
  prevent gVisor from processing copies of outgoing frames.** On Linux, `AF_PACKET SOCK_RAW`
  sockets with `ETH_P_ALL` receive copies of ALL outgoing frames from the host's TCP stack
  (in the `PACKET_OUTGOING` direction). gVisor's fdbased endpoint will process those looped-back
  outgoing frames as incoming, producing duplicate TCP stack processing, RSTs, and ARP conflicts.
  **Fix: call `setsockopt(sock, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof(one))`
  (Linux 5.3+) to suppress outgoing frame copies from the packet socket.** On pre-5.3 kernels,
  use an `SO_ATTACH_FILTER` BPF that checks packet type: `SKF_AD_PKT_TYPE == PACKET_OUTGOING`
  and drops those. Additionally, assign a dedicated MAC address to the virtual stack (distinct
  from eth0's MAC) to prevent the host stack from processing gVisor's frames. Without both
  the outgoing-frame suppression AND the dedicated-MAC approach, networking produces RST storms.
- gVisor netstack (`gvisor.dev/gvisor/pkg/tcpip`) integration. The fdbased link endpoint
  wraps an AF_PACKET socket; use `gvisor.dev/gvisor/pkg/tcpip/link/fdbased` (not `rawfile`
  directly — `rawfile.NewNotificationHandle` is an internal helper, not the public endpoint
  constructor). Verify the current gVisor API before implementing; gVisor internals change
  across versions. Conceptual setup (check current gVisor source for exact API):
  ```go
  // unix.Htons does NOT exist in golang.org/x/sys/unix (verified against v0.39.0+).
  // Use binary.BigEndian to convert to network byte order:
  htons := func(i uint16) uint16 { return (i<<8)&0xff00 | i>>8 }
  // This lambda byte-swaps correctly on little-endian hosts (x86-64). On big-endian hosts
  // (s390x, MIPS), htons must be a NO-OP — this lambda would incorrectly swap. Use:
  // htons := func(i uint16) uint16 { return binary.BigEndian.Uint16([]byte{byte(i >> 8), byte(i)}) }
  // which produces network byte order regardless of host endianness. Alternatively, use
  // encoding/binary directly (the line below already shows this alternative).
  fd, _ := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
  // Attach BPF filter to fd (see AF_PACKET BPF filter note above)
  ep, _ := fdbased.New(&fdbased.Options{FDs: []int{fd}, MTU: 1500})
  s := stack.New(stack.Options{...})
  s.CreateNIC(1, ep)
  ```
- `AF_PACKET` raw socket on real `eth0` as gVisor `fdbased` link endpoint (`fdbased.New`)
- Virtual network namespace (`NetworkNamespace`) struct: interface table, routing table,
  socket registry
- Netlink server goroutine for `NETLINK_ROUTE`:
  - `RTM_GETLINK` → list virtual interfaces
  - `RTM_GETADDR` → list interface addresses
  - `RTM_GETROUTE` → list routing table
  - `RTM_NEWLINK` / `RTM_DELLINK` → create/delete virtual interfaces
- Passthrough mode: `socket(AF_INET/AF_INET6, SOCK_STREAM/SOCK_DGRAM, ...)` for direct guest
  processes → real kernel fd allocated by supervisor (`socket()` in supervisor), injected into
  the guest's fd table via `SECCOMP_IOCTL_NOTIF_ADDFD` (Linux 5.9+, requires Phase 2's
  seccomp-unotify listener fd).
  **How fd injection works:** `SECCOMP_IOCTL_NOTIF_ADDFD` atomically installs the supervisor's
  fd into the guest's kernel fd table during the active USER_NOTIF stop. It returns the
  guest-side fd number. Use this for Phase 5+.
  **Two distinct cases for fd injection:**
  (a) Guest calls `socket()` itself → PTRACE_SYSCALL passthrough lets the kernel allocate the fd
  IN THE GUEST's fd table directly. This works in Phase 1. No SECCOMP_IOCTL_NOTIF_ADDFD needed.
  **Supervisor-side hostFD for passthrough sockets — DEFAULT APPROACH (no pidfd_getfd):**
  In standard `docker run` (default seccomp profile), the supervisor's own `pidfd_getfd()` call
  is blocked by the outer Docker seccomp (Moby's default profile blocks it without CAP_SYS_PTRACE;
  see line 280). Therefore the DEFAULT mechanism is pure PTRACE_SYSCALL passthrough with argument
  rewriting: the supervisor rewrites address arguments in guest memory via process_vm_writev and
  then resumes with PTRACE_SYSCALL, letting the kernel execute the socket operation on the guest's
  own fd. No supervisor-side hostFD copy is needed for this approach.
  **ALTERNATIVE (if CAP_SYS_PTRACE or pidfd_getfd is available):** at the syscall-exit stop,
  read RAX to get the guest's fd number. Call `pidfd_open(guestHostPID, 0)` (Linux 5.3+) at
  fork time and cache in tracedThread.pidfd (close on WIFEXITED). Then use
  `pidfd_getfd(tracedThread.pidfd, guestFD, 0)` (Linux 5.6+) to duplicate into supervisor.
  Store as `{hostFD: supervisorFD, kind: fdKindReal}`. This allows direct supervisor-side
  operations without PTRACE_SYSCALL round-trips (better performance, more flexibility).
  (b) Supervisor creates a fd (e.g., a supervisor-side socket or the netlink socketpair) and
  needs the guest to hold it → requires SECCOMP_IOCTL_NOTIF_ADDFD (Phase 2+, Linux 5.9+).
  Setting `rax` to a supervisor fd number does NOT work (the guest's kernel fd table has no
  entry). Passthrough networking where the SUPERVISOR creates the socket requires Phase 2+;
  passthrough of guest-initiated socket() calls works in Phase 1 via PTRACE_SYSCALL.
- Virtual interface creation: `dummy`, `veth` pairs
- `/sys/class/net/` virtualization: directory entries for each virtual interface
- `ip addr show`, `ip route show`, `ip link add` working inside simulacra

**Unit tests (pkg/net/netlink):**

Netlink message parsing — table-driven, covering every RTM_ type we handle:
- Parse `RTM_GETLINK` request → correct struct fields
- Construct `RTM_NEWLINK` response for a dummy interface → correct wire format
- Parse `RTM_NEWADDR` request with IPv4 address → correct address extraction
- Round-trip: parse then re-serialize → identical bytes

These are pure parsing/serialization tests. No sockets, no kernel, no goroutines.
Target: 100% coverage of `pkg/net/netlink`.

**Integration tests (Tier 2 — Go library tests):**
- `rt.Run("ip", "addr", "show")` → virtual interface visible in output
- `rt.Run("curl", "-s", "https://example.com")` → returns HTML (passthrough networking works)
- `rt.Run("sh", "-c", "ip link add dummy0 type dummy && ip addr show dummy0")` → dummy visible
- `compat` package: netlink RTM_GETLINK response matches HostNative kernel response for same interface config
- Coverage via `go test -coverprofile`

**Non-Linux `PacketLink` (Phase 5, alongside Linux networking):**
- `pkg/net/link/translate`: TCP/UDP socket passthrough for non-Linux platforms.
  Translates Linux `socket(AF_INET/AF_INET6, SOCK_STREAM/SOCK_DGRAM, ...)` directly to host
  `socket()` calls. Covers the common case (software using normal TCP/UDP) without requiring
  BPF drivers or TUN/TAP. Build constraint: `//go:build !linux`
- `pkg/net/link/bpf`: `AF_PACKET` equivalent via `/dev/bpf` for FreeBSD/macOS (raw frame
  access for the gVisor link endpoint). More complex; deferred to post-Phase 8 / side quest.
- `pkg/net/link/wintun`: Windows raw packet access via WinTun. Deferred similarly.
- The `PacketLink` interface is defined and wired up in Phase 5; non-Linux implementations
  fill in as platforms are added.

**CI backends:** HostNative + UML 5.15 + UML 6.6.

**`NETLINK_SOCK_DIAG` (protocol 4)** — required deliverable for Phase 5 (also listed in Phase 5
prerequisites and known-limitations table as P2 Phase 5): implement SOCK_DIAG in the netlink server
to return `NLMSG_DONE` with matching `nlmsg_seq` from the request and `nlmsg_pid=0` (kernel-originated). Without this,
runc/containerd's `libnetwork` calls to verify network namespace isolation hang indefinitely.
This MUST be in the Phase 5 implementation task list, not deferred to Phase 6.

---

### Phase 6: First dockerd run

**Goal:** `simulacra run dockerd` can pull an image and run a container. **Container image support
  caveat:** glibc-based images (Debian, Ubuntu, Fedora, etc.) work under vanilla `docker run`.
  Alpine Linux (musl libc) works without any clone3 emulation — musl 1.2.5 does not use clone3.
  runc 1.2+ requires `clone3` emulation (also Phase 6) for the `CLONE_INTO_CGROUP` atomic
  placement guarantee, which in turn requires either `--security-opt seccomp=unconfined` or a
  custom seccomp profile that allows `clone3` — because under vanilla `docker run`, the outer
  Moby seccomp returns ENOSYS for `clone3` before the supervisor's USER_NOTIF fires. See the
  Phase 6 clone3 emulation section for the full constraint.

**Implementation:**
- Unified iptables/nftables virtual rule engine (one packet filter, two frontends)
- `NETLINK_NETFILTER` handling: table/chain/rule CRUD via netlink server
- Legacy iptables frontend: `socket(AF_INET, SOCK_RAW, IPPROTO_RAW)` → virtual fd;
  `IPT_SO_GET_INFO`, `IPT_SO_GET_ENTRIES`, `IPT_SO_SET_REPLACE` getsockopt/setsockopt
- `/proc/net/ip_tables_names`: populated when legacy rules exist; empty otherwise
- `/dev/net/tun` virtual implementation: `TUNSETIFF` ioctl → named virtual TUN interface
- VXLAN virtual interface type in netlink server
- Nested mount + network + PID namespaces for dockerd's containers (the primary use case).
  **CRITICAL — socket() handler must dispatch by Process.netNS in Phase 6:** when any process
  in the Simulation calls `socket(AF_INET/AF_INET6/AF_UNIX, ...)`, the handler must check
  `Process.netNS` and route to the correct backend: real kernel socket for root-netNS processes
  (Tier 1 passthrough), gVisor/virtual socket for nested-netNS processes (Tier 2 gVisor stack).
  Without this per-netNS dispatch, dockerd's inner containers create real kernel sockets bound
  to the outer container's network namespace instead of the virtual nested namespace, breaking
  all inner-container TCP/UDP connectivity and loopback configuration. Add per-netNS socket
  dispatch to the Phase 6 socket() handler, indexed by Process.netNS pointer.
- Virtual block device stubs. Ioctl return values:
  `BLKGETSIZE64` → total backing file size in bytes (from `os.Stat(backingFile).Size()`)
  `BLKPBSZGET` → physical sector size, always 512 for virtual devices
  `BLKBSZGET` → logical block size, always 512
  `BLKSSZGET` → hardware sector size, always 512 (distinct from BLKBSZGET; used by blkid/mkfs)
  `HDIO_GETGEO` → cylinders=0, heads=0, sectors=0, start=0 (virtual device, no geometry)
- `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/dev` content from virtual socket/interface state
- `getsockopt(SO_PEERCRED)` → virtual UID/GID/PID for Unix sockets
- File locking: `flock()`, `fcntl(F_SETLK/F_GETLK/F_OFD_SETLK)` → passthrough for real fds
  (real kernel enforces them). For virtual fds (MemBackend or plugin mounts): maintain a
  per-Simulation lock table keyed by **virtual inode** (`map[(layer,dev,ino)]*fileLock`), NOT
  by VirtualFD. Keying by inode means two fds in the same Simulation open to the same inode
  correctly detect lock conflicts (matching POSIX semantics). Plugin-vs-plugin conflicts on
  the same underlying inode are also detected. Cross-Simulation lock conflicts are not detected
  (acceptable limitation). `F_GETLK` returns "no conflict" for locks from other Simulations.
- **`clone3` emulation** (translate `clone_args *` → `clone()` call + handle `CLONE_INTO_CGROUP`
  via `cgroup.procs` write): required for runc 1.2+ `CLONE_INTO_CGROUP` atomic cgroup placement.
  **NOT required for Alpine Linux:** musl 1.2.5 does not use clone3 (verified against upstream
  source). Without clone3 emulation, Phase 6 cannot provide atomic cgroup placement for modern runc. Translate `clone_args` fields to the
  equivalent `clone()` flags and arguments; for `CLONE_INTO_CGROUP`, write the child's PID to the
  specified cgroup fd's `cgroup.procs` after the child is created.
  **CRITICAL — clone3 BPF classification is impossible via argument inspection:**
  Unlike `clone()` where `rdi` IS the flags value, `clone3(struct clone_args *uargs, size_t size)`
  passes `uargs` — a guest user-space POINTER — in `rdi`. `seccomp_data.args[0]` therefore
  contains the pointer address, not the flags. Classic BPF has no memory-dereference instructions
  and cannot read `uargs->flags`. Any BPF program that tries to inspect `seccomp_data.args[0]`
  bits for `CLONE_NEWPID`, `CLONE_INTO_CGROUP` etc. is actually comparing pointer-address bits
  against flag masks — which produces nonsensical results and silently misclassifies every call.
  **The correct approach:** route ALL clone3 calls unconditionally to `SECCOMP_RET_USER_NOTIF`.
  Do NOT classify as `SCMP_ACT_ALLOW` — as stated in the Phase 2 BPF classification (lines
  ~11248-11258), clone3 MUST NOT be ALLOW in Phase 2+, because with `seccomp=unconfined` an
  ALLOW-classified clone3 would reach the kernel and succeed. USER_NOTIF gives the supervisor
  control regardless of the outer seccomp. Then read
  `clone_args.flags` from guest memory via `process_vm_readv(uargs, ...)` INSIDE the handler
  (at the USER_NOTIF or PTRACE_SYSEMU stop) and branch based on the actual flags.
  **CRITICAL — clone3 emulation requires PTRACE_SYSEMU or seccomp=unconfined for vanilla docker run:**
  Under vanilla `docker run`, the outer Moby seccomp returns ENOSYS for clone3 BEFORE the
  supervisor's USER_NOTIF handler fires (the outer seccomp's ERRNO action wins over USER_NOTIF).
  Therefore, the Phase 6 clone3 emulation (which runs in the supervisor's USER_NOTIF handler)
  NEVER fires in vanilla docker run — the outer seccomp intercepts clone3 first. To make clone3
  emulation work, the deployment MUST use EITHER: (a) `--security-opt seccomp=unconfined` (no outer
  seccomp), OR (b) Phase 2 hybrid PTRACE_SYSEMU mode for clone3 (BPF classifies clone3 as
  SCMP_ACT_ALLOW so PTRACE_SYSEMU catches it before seccomp fires). Standard `docker run` without
  these options cannot use clone3 emulation for runc 1.2+ CLONE_INTO_CGROUP. Alpine images
  are unaffected (musl does not use clone3). Document the runc 1.2+ requirement prominently
  in Phase 6 release notes.
- Add The Anomaly test to CI (weekly schedule, not per-commit)

**Unit tests (pkg/net/filter):**

iptables/nftables rule matching — the most valuable unit test target in the project:
- Single rule match: packet matching rule → ACCEPT
- Single rule miss: packet not matching rule → falls through to policy
- Chain traversal: JUMP to named chain, return
- MASQUERADE target in NAT table
- Stateful conntrack simulation (basic: NEW/ESTABLISHED/RELATED)
- Legacy iptables `ipt_entry` struct parsing → internal rule representation
- nftables netlink message → same internal rule representation (verifies unified backend)
- Both frontends producing the same rule state for equivalent rule sets

**Internal rule representation** (the unified model both frontends map to):
```go
type Rule struct {
    Match   []Match    // conditions that must ALL be true
    Target  Target     // action when all matches pass (ACCEPT, DROP, JUMP, MASQUERADE, ...)
}
type Match struct {
    Proto   int        // IPPROTO_TCP, IPPROTO_UDP, 0=any
    SrcNet  *net.IPNet // nil=any
    DstNet  *net.IPNet
    SrcPort [2]uint16  // [min, max], both 0=any
    DstPort [2]uint16
    InIface string     // interface name, ""=any
    OutIface string
    State   ConntrackState // NEW|ESTABLISHED|RELATED|0=any
}
type Target struct {
    Type    string     // "ACCEPT", "DROP", "RETURN", "JUMP", "MASQUERADE", "DNAT", "SNAT"
    Chain   string     // for JUMP
    NATAddr net.IP     // for DNAT/SNAT
    NATPort uint16
}
```
Both frontends (legacy iptables `ipt_entry` structs, nftables netlink messages) parse into
this representation before evaluation. Tests verify the parse AND the match logic.

These are pure logic tests. The packet filter engine is the most complex pure-logic component
in the networking stack and benefits most from exhaustive unit testing.
Target: 100% coverage of `pkg/net/filter`.

**Integration tests — mixed tiers:**

Tier 2 (Go library tests):
- `rt.Run("iptables", "-nL")` → exit 0, empty ruleset (nftables path works)
- `rt.Run("iptables-legacy", "-nL")` → exit 0 (legacy frontend works)
- Both frontends produce identical rule state after writing rules via each (unified backend)
- dind detection sequence: run the exact shell logic from the dind entrypoint script as a
  `rt.Run("sh", "-c", "...")` call; verify `iptablesLegacy` is unset (nftables chosen)

Tier 3 (binary, GOCOVERDIR):
- `simulacra run dockerd &; docker pull alpine` → succeeds (requires real Docker client)
- `simulacra run dockerd &; docker run alpine echo hello` → prints "hello"
- `simulacra run --cgroup-mode v1 dockerd` on cgroupv2 host → succeeds (unique value proposition)
- These require Docker CLI and cannot be run as pure Go tests
- The Anomaly test: `simulacra -- simulacra -- simulacra run dockerd` → starts, pulls, runs container

**CI backends:** HostNative + UML 6.6. Add The Anomaly test to CI (weekly schedule).

---

### Phase 7: OCI runtime interface

**Goal:** `docker run --runtime simulacra ubuntu bash` works.

**Phase 7 v1 — shell implementation:**
`simulacra-oci-runtime` is a standalone shell script handling `create`/`start`/`state`/
`kill`/`delete` using `jq` to parse `config.json` and translate to `simulacra run` flags.
State persisted to `$XDG_RUNTIME_DIR/simulacra/<id>/` (or `/run/simulacra/<id>/` fallback).
No symlink needed — the script IS the binary. This approach makes the `config.json` → flag
translation explicit and auditable. Graduate to Go when `exec` support or production
reliability is needed.

**`exec` deferred to daemon mode:** requires joining a running simulation's process
namespace via daemon API. The v1 shell implementation returns a clear error for `exec`
referencing the tracking issue. The `Container` abstraction is interface-shaped for future
daemon-mode `exec` without redesign.

**Go implementation:**
- OCI `config.json` parsing (`github.com/opencontainers/runtime-spec/specs-go`)
- Configure `Container` from OCI spec: capabilities, seccomp, user, environment, mounts,
  hostname, cgroup path
- The `state` subcommand returns JSON matching the OCI Runtime Specification v1.2.0 §5.2:
  `{"ociVersion": "1.2.0", "id": "<id>", "status": "creating"|"created"|"running"|"stopped",
  "pid": <host-TGID-of-container-init>, "bundle": "<bundle-path>"}`.
  Status values per OCI Runtime Specification v1.2.0: `"creating"` (during `create` before
  init starts), `"created"` (container process CREATED and waiting for `start` — process exists but has not yet executed the entrypoint; "init started" would be incorrect here), `"running"` (init running
  after `start`), `"stopped"` (init exited). All four must be supported.
  The `pid` field MUST be the real **host TGID** (thread group ID) of the container's init
  process (use `Process.hostTGID`, NOT `Process.hostPID` which is the thread TID — for the
  init process these are equal since it is always the thread-group leader, but hostTGID is
  the semantically correct field). containerd uses this pid for process management; returning
  VirtualPID(1) for every container would make all containers indistinguishable to containerd.
- State directory: `$XDG_RUNTIME_DIR/simulacra/<container-id>/` if `$XDG_RUNTIME_DIR` is set
  and the directory is writable; otherwise fall back to `/run/simulacra/<container-id>/`;
  otherwise fall back to `$TMPDIR/simulacra-<container-id>/`. Fatal error if none are writable.
- `runtimeArgs: ["oci-runtime"]` in Docker's `daemon.json` documented and tested
- Daemon mode stub: `oci-runtime exec` returns clear error message referencing the tracking
  issue; the `Container` abstraction is already interface-shaped for future daemon mode

**Unit tests (pkg/oci):**
- OCI `config.json` parsing: given JSON → correct `Container` configuration fields
- Capability mapping: OCI cap names → virtual capability bitfield
- Mount spec parsing: bind, tmpfs, overlay specs → VFS mount table entries
- State serialization: `Container` state → correct OCI state JSON (`ociVersion`, `id`, `status`, `pid`)

**Integration tests — mixed tiers:**

Tier 2 (Go library tests):
- OCI `config.json` round-trip: parse spec → configure Container → serialize state → correct JSON
- All OCI lifecycle transitions tested via library: create → start → state → kill → delete

Tier 3 (binary, GOCOVERDIR — Docker CLI required):
- `docker run --runtime simulacra --rm alpine echo hello` → prints "hello"
- `docker run --runtime simulacra --user 1000:1000 alpine id` → uid=1000 (virtual)
- OCI conformance test suite (where applicable to our feature set)
- `simulacra oci-runtime exec` → returns clear error referencing daemon mode issue

**CI backends:** HostNative + UML 6.6.

---

### Phase 8: Plugin system

**Goal:** first external filesystem plugin (ext4) working; built-in plugins refactored to use
the same interface.

**Implementation:**
- Plugin registry with priority system (`PriorityBuiltin = 0`, `PriorityExternal = 100`)
- Subprocess plugin transport: `socketpair(AF_UNIX, SOCK_SEQPACKET)`, plugin receives fd 3,
  SCM_RIGHTS for fd passing
- Unix socket plugin transport: connect to pre-existing path (for plugins running as
  separate processes). Socket created with permissions `0600`; no additional authentication
  is needed since all legitimate connections originate from processes sharing the supervisor's
  UID. SCM_RIGHTS fd passing works normally over Unix sockets.
- Log at `debug` level the transport used per plugin at load time:
  "plugin foo: subprocess transport (pid 1234)" or "plugin foo: Unix socket transport (/run/foo.sock)".
- Plugin protocol: versioned handshake message + JSON request/response + SCM_RIGHTS attachment
  for fd passing. Version in handshake ensures forward/backward compatibility.

**Plugin feature detection handshake:** during the handshake, after the supervisor sends
the plugin's config, the plugin responds with a feature object declaring its capabilities.
The supervisor adjusts its behavior based on these flags. **Invariant: no feature flag
exists without a concrete simulation-side behavior change.** Flags and defaults:

| Flag | Default | Simulation behavior when true |
|---|---|---|
| `readonly-exempt` | false | mounts from this plugin are NOT made read-only under `--read-only` (like tmpfs); plugin controls writability |
| `supports-writes` | true | plugin accepts write operations; false → supervisor rejects writable mount configs at startup |
| `supports-inotify` | false | supervisor sets up inotify tap for this mount; false → skip tap, suppress inotify-not-supported noise |
| `supports-posix-locks` | true | flock/fcntl routed to plugin; false → return EOPNOTSUPP |
| `supports-xattrs` | false | xattr ops forwarded to plugin; false → return ENOTSUP |
| `hardlink-capable` | false | cross-mount hard links to/from this plugin allowed; false → return EXDEV |
| `seek-capable` | true | seek ops valid on plugin fds; false → return ESPIPE |

**Init errors in the handshake:** if the plugin cannot initialize (invalid config, missing
dependency, etc.), it responds in the handshake with a structured error instead of feature
flags: `{"error": "message", "code": "INVALID_CONFIG"}`. The supervisor propagates this as
a `NewSimulation` error with the plugin name and message. This replaces the opaque
subprocess-exit failure that would otherwise surface. The plugin MUST NOT proceed past the
handshake if initialization failed — the simulation must not go live with a broken plugin.

- TCP is not a supported transport. Fd passing is fundamental to the plugin model
  (filesystem plugins return real fds, device plugins hand back kernel fds) and cannot be
  implemented over TCP without a full fd-over-TCP emulation layer. If remote plugins are
  ever needed, the right architecture is a local proxy that speaks the Unix socket protocol
  on one end — not a native TCP plugin transport.
- Plugin capability interfaces: `FilesystemPlugin`, `DevicePlugin`, `SyscallPlugin`,
  `NetlinkFamilyPlugin`, `ModulePlugin`
- Plugin configuration: the supervisor sends `config map[string]string` in the handshake
  message, populated from `--plugin name=path,key=value,key=value` CLI args and from
  `SIMULACRA_PLUGIN_<NAME>_<KEY>=value` env vars. Plugins receive their config at init,
  not via cobra flags.
- Plugin logging: plugins emit log entries using a `*slog.Logger` provided by the plugin SDK.
  For built-in plugins: a real `*slog.Logger` with `slog.String("plugin", name)` attribute
  injected — entries flow directly into the supervisor's slog pipeline.
  For external plugins: a `*slog.Logger` backed by a custom `slog.Handler` that serializes
  entries as `{"type":"log","level":"warn","msg":"...","fields":{...}}` messages over the
  protocol socket. The supervisor receives them and calls `slog.WarnContext(ctx, msg,
  "plugin", name, ...fields)`. From the user's perspective, all plugin log entries appear
  as normal simulacra log output tagged with the plugin name. Plugins never call
  `slog.Default()` directly — they always use the injected logger.
- First filesystem plugin: ext4 via `go-diskfs` (built-in, statically linked as
  `PriorityBuiltin` plugin — same interface as external plugins)
- Plugin gap logging: unknown module loads, unimplemented filesystem types → structured log
  entries that drive implementation priority

**Unit tests (pkg/plugin):**
- Registry priority: external plugin for `ext4` shadows built-in ext4 plugin
- Protocol handshake: version negotiation, incompatible version error
- Capability dispatch: FilesystemPlugin for `ext4` type → correct plugin selected
- fd passing: SCM_RIGHTS round-trip (can be tested with two goroutines sharing a socketpair)

**Integration tests (Tier 2 — Go library tests):**
- Create ext4 image programmatically in test (`go-diskfs`), pass to `rt.Mount(loopFD, "/mnt", "ext4")`
- Read file from mounted ext4 image via `rt.Run("cat", "/mnt/testfile")`
- Write file, verify persistence: `rt.Run("sh", "-c", "echo hello > /mnt/out")` then re-open image
- Plugin priority: register external plugin for `ext4`, verify it shadows built-in
- Cross-container plugin (Tier 2): two `runtime.New()` instances in same test process, plugin
  communicates via socketpair — no binary exec needed for this case
- Coverage via `go test -coverprofile`

**Note on `--there-is-no-spoon` (Tier 3):** the shim re-exec path is the one component that
genuinely requires binary-level testing. It is explicitly excluded from Tier 2 coverage
requirements and tested via Tier 3 only.
