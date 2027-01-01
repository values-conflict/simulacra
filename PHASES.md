# Implementation Phases

This document tracks simulacra's implementation roadmap -- what is delivered in each phase, in what order, and why that order was chosen.  It is a living document during implementation: phases get marked complete, notes get compressed, and deferred work gets re-evaluated.

Post-implementation it serves as architectural history: why this sequencing, what constraints drove it, what was deliberately deferred.  That context is not recoverable from the code alone.

See [DESIGN.md](DESIGN.md) for the architecture and design rationale.  See [Testing Strategy](DESIGN.md#testing-strategy) for the test tier model used across phases.

## Before starting a phase: check TODO.md

TODO.md is the canonical home for decisions Tianon (the user) needs to make.  Before starting work on any phase, scan TODO.md: items prefixed with that phase are open questions that may change what the phase builds, and the ones that block it are summarized in the phase entry's "Blocking decisions" block.  Items with *no* phase prefix are unspecified, not unrelated -- before dismissing one, double-check that it does not belong to, or affect, the phase being worked on.

## Splitting phases

Phases are occasionally re-divided.  The bar that decides when: **every phase must end in a state that is fully testable and provably correct** -- for guest-facing phases that means a Tier 2 guest-observable demonstration (the `simulacra run ...` command that proves the phase's goal), plus the unit-coverage targets for that phase's packages.  A phase that can only be proven by its internals is acceptable (Phase 0 set that precedent) only when its surface is precisely specced and exhaustively unit-testable.

When a phase grows too large, split it along these lines, in priority order:

1. **Independent testable arcs.**  The strongest seam: two sets of work that each have their own guest-observable end state and would be independently useful if one were delayed.  Example: a phase bundling a read-only file interface with a writable one splits cleanly -- proving the guest sees *supervisor-recorded* metadata (a pre-seeded ownership overlay that the unintercepted kernel would not report) needs none of the machinery that proves the guest's own writes land in the upper layer, and each demo proves its half end-to-end.  Note the example is mechanism-bearing: a demo command that the unintercepted pass-through would also answer correctly (a bare `ls /`) proves nothing, and a phase whose goal is only such a command is not provably correct even if it passes.
2. **New risk islands.**  Mechanisms that fail in new ways earn their own phase even when small: the first supervisor-held-fd data-I/O path (Phase 3) and the first switch of frontend (Phase 1, ptrace) are each isolated so a regression in the new mechanism cannot be blamed on the surrounding work.
3. **Not-yet-consumed work.**  A unit that no earlier phase's demo consumes (abstract-socket isolation had no unotify dependency; ADDFD version gating is a security-model matter) should not ride along with whatever phase it happens to be listed under.  Attach it to the first phase that actually consumes it.

Practical rules learned while splitting:

- **100% coverage targets scope to the implemented surface of that phase, package by package.**  A "100% on `pkg/vfs`" bar is unfinishable while later phases still owe the package layer types (guest `mount()`, mqueue, FUSE) -- it silently forces the phase to swallow later surface, which is exactly the failure mode that makes phases too big.  Write the target as "100% on the implemented surface" and list which layer types arrive with which phase.
- **Renumbering requires a repo-wide reference audit, not just an edit of this file.**  Grep for `Phase [0-9]` across `--include='*.go' --include='*.md' --include='*.sh' --include='*.yml' --include='*.yaml' --include='*.csv'` (code comments, test comments, CI workflow comments, and `contrib/` included) and renumber every reference in place.  Historical numbering must not survive in any prose: no "this document predates the split" mapping notes, no old→new lookup tables -- a reference a reader cannot resolve is a bug.  References whose meaning is ambiguous (a number that pointed at two different things) are resolved against the phase that actually consumes the work; if that cannot be determined, delete the phase pointer rather than leaving a wrong one.
- **Every phase entry keeps its own Goal + Test coverage targets block.**  That block is the phase's proof standard; when splitting, assign each target to exactly one successor phase (a target that spans both halves, like "Tier 2: `id`", gets re-asserted in the later phase and noted as such).
- **Deferred-work notes travel with their consuming phase.**  "Key notes" (e.g. the `CLONE_CHILD_SETTID`/`CLONE_PARENT_SETTID` requirement) must be re-attached to whichever phase actually lands the work they constrain, not left dangling in a struck-through entry.
- **Compress, don't delete, completed entries.**  Completed phases keep their goal and any deviation-from-spec notes (those are the architectural history this file exists to preserve); implementation bullets get trimmed to what a future reader needs.
- **Phase sign-off includes a CI smoke line.**  The smoke step in `.github/workflows/ci.yml` is a growing set of trivial pass-through-differential one-liners (DESIGN.md §CI/CD §Platform); every completed phase adds at least one line asserting its most load-bearing guest-observable property, so a silent regression to pass-through is caught by the five-second CI run even when the full suite is not.

### ~~Phase 0: Skeleton~~

`main.go` shimFlag guard + `shimMain` stub; `Simulation` struct sketch; 24 package stubs with build-tag backends (`linux`/`!linux`/`posix_trap`).  GitHub Actions CI with `go tool` deps, coverage, and `posix-trap` job.  See §CI/CD §Platform in DESIGN.md.

### ~~Phase 1: Basic ptrace interception~~

`pkg/ptrace`: three-goroutine `PTRACE_SYSCALL` supervisor (T_ptrace/waitCollect/B_pid); startup invariants (umask, `RLIMIT_NOFILE`); virtual PID table + VirtualFD table (inherited 0/1/2); `prctl(pdeathsig)`, signal routing, `clone` namespace rejection; cobra CLI; `posix_trap` ucontext skeleton.

**Deviation from spec:** `PTRACE_SYSEMU` for bootstrap then `PTRACE_SYSCALL` for passthrough fails on Linux 6.6 (`PTRACE_SYSCALL` from a `PTRACE_SYSEMU` stop does not execute the syscall; see `kernel/entry/common.c`).  Phase 1 uses `PTRACE_SYSCALL` throughout; intercepted syscalls redirect `ORIG_RAX` to `SYS_GETPID` at entry and rewrite `RAX` at exit.  Phase 5 switches to seccomp-unotify.

**Deviation from spec:** the guest's parent is its kernel parent, so the kernel does what the spec had the supervisor do.  `wait4`/`waitid` and single-target signals pass through with IDs translated (`pkg/ptrace/wait_linux.go`, `signals_linux.go`) instead of the supervisor-owned wait protocol and supervisor-sent signals; `SIGCHLD` and parent-death signals are not synthesized.  Orphans reach virtual PID 1 because it is made the kernel's child subreaper.

**Delivered:** per-thread virtual TIDs (including `CLONE_PARENT_SETTID`/`CLONE_CHILD_SETTID` words and `execve` from a non-leader thread); fork copies credentials and resource limits (shared only across `CLONE_THREAD`) and shares the fd table only under `CLONE_FILES`; PID translation for PID-taking syscalls (including the PIDs in `capget`/`capset` headers and `fcntl` owners and lock holders), process group and session IDs (named by the virtual PID of their leader, with the group the supervisor started in reading as the initial process's, as a container's init leads its own), signal sender PIDs, and `SCM_CREDENTIALS`; resource limits applied by the supervisor, with per-user ones virtual only; the initial process's exit ends the Simulation and gives its status; concurrent Simulations in one process through a shared wait collector; CLI `--env`, `--env-unset`, `--env-clear`, `--ulimit`, `--pid=host`.  The explicit passthrough table in `pkg/seccomp` exempts its entries from `--unknown-syscall` and seeds the Phase 5 census.  Syscalls from any ABI but the native 64-bit one, and `io_uring_setup`, fail ENOSYS; telling the ABIs apart made the minimum host kernel 5.3.

**Stopgaps, each with its successor:** priority-inheritance futexes fail ENOSYS pending a Phase 9 decision.  Host IDs still reach the guest through `SO_PEERCRED` and System V IPC (`shmctl`, `msgctl`, `semctl`), until Phase 9 (sockets and IPC).  The `PRIO_PGRP` selectors, the process group `fcntl` owners and the terminal's `TIOCGPGRP`, `TIOCSPGRP` and `TIOCGSID` are the guest's numbers now (Phase 6, DESIGN.md, "Job control, sessions, and process groups").  Robust mutexes work by swapping the host TID into held lock words just before the kernel releases them (`pkg/ptrace/robust_linux.go`).

**Known gaps, found by review:**
- A host PID is in guest memory for the instant between the kernel's write and the supervisor's rewrite (the `siginfo_t` of `waitid`, the credentials `recvmsg` returns, the `fcntl` lock and owner structures), visible to a sibling thread or a process sharing that memory.  The kernel can write only where the guest can, so a buffer the guest cannot see does not exist; `/proc` shows the same IDs in the files that the synthetic `/proc` does not write yet (`sched`, for one; `status` and `stat` are the guest's), so closing the window protects nothing until it does.
- `posix_trap` is a skeleton: the `ucontext` layout and register helpers (unit-tested against the C library's own), a `SIGILL` handler that does nothing, and a `runSim` that returns "not yet implemented"; `pkg/loader` is empty and no `PtraceEngine` exists, so its CI job only proves it compiles.
- The VirtualFD table holds the inherited descriptors 0, 1, and 2 and follows `clone` flags; nothing adds to it or reads it until Phase 2 tracks descriptors, so no guest-observable behaviour proves it.
- The watchdog sees only thread-group leaders, because other threads are not in the process table: a stalled thread's goroutine goes unnoticed.
- No test makes the tracer panic, so recovery to exit status 1 is untested; the watchdog's exit status 2 is covered by unit tests with injected timestamps only.
- `signalfd` reported host PIDs in `ssi_pid` (for `SIGCHLD`, and for signals sent with `kill`) until Phase 6, whose descriptor table says which descriptors it made: a `read` of one is translated as the `siginfo_t` of a delivered signal is (a `readv` of one is not yet, and nor is `ssi_uid`).
- `timer_create` has the guest's thread ID in its `sigevent` replaced by the host's for the length of the call, so a sibling thread reading that memory then sees a host TID: the same window as `waitid`'s, and closed by the same Phase 6.
- `RunRegisteredFunc` workers, which run the test binary as the guest, call `Bootstrap` inside the guest, which sets umask 0 and raises `RLIMIT_NOFILE` there, so they do not see the startup umask and limit that every other guest does.  Test support only.
- Job control is not honored: `SIGSTOP`, `SIGTSTP`, `SIGTTIN`, and `SIGTTOU` reach the guest and its parent is told the child stopped, but the child keeps running.  A supervisor that held group-stops itself was tried and reverted: it hung a multi-threaded guest hit by a quick stop and continue (4 to 7 runs of 12; none of 12 before, none natively) and resumed one of four threads for a thread-directed `SIGCONT`.  Without `PTRACE_SEIZE` the kernel ends a group-stop whenever the tracer resumes the task, does not wake a ptrace-stopped task for `SIGCONT`, and stops a task for good when a stop signal is injected after the `SIGCONT` that should have cancelled it, so no bookkeeping in the supervisor closes the race.  The way out is `PTRACE_SEIZE` with `PTRACE_LISTEN`, which needs the guest started stopped, which the Phase 5 shim provides.  Two more symptoms of it: a second `waitid(P_PID, child, WSTOPPED|WNOHANG)` of a stopped child is `ECHILD` where the kernel says 0, and `WCONTINUED` is never reported.

**Test coverage (the proof standard, added after review).**  Each row is unprovable by pass-through:

| Guest | Pass-through gives | Phase 1 gives | Test |
|---|---|---|---|
| `getpid` in the initial process, a forked child, a `vfork`ed one, and after `exec` | host PIDs | virtual PIDs (1, 2, ...) | `process_test.go`, `TestVforkThenExecIsSupervised`, `TestCGuest` |
| `clone(CLONE_UNTRACED)` | an unsupervised child with host PIDs | a supervised child | `TestCloneUntracedChildIsStillSupervised` |
| `getpgid`, `getsid`, `setpgid`, `setsid` | host group and session IDs | virtual ones | `TestProcessGroupAndSessionIDsAreVirtual` |
| `raise(SIGTRAP)`, `sigqueue`, `int3` | the signal | the signal | `TestSIGTRAPReachesTheGuest` |
| `timer_create` with `SIGEV_THREAD` or `SIGEV_THREAD_ID` | EINVAL | the timer fires | `TestTimersSignalTheThreadsTheyName` |
| `umask`, and a file created with mode 0666 | 0000, a world-writable file | the startup umask | `TestGuestStartsWithTheStartupUmask` |
| the open-file limit | the raised million | the limit simulacra started with, enforced | `TestGuestSeesTheOpenFileLimitSimulacraStartedWith` |
| open `/proc/PID/mem` of the supervisor read-write | succeeds (where Yama is 0) | refused | `TestGuestCannotOpenTheSupervisorsMemory` |
| `clone` with a namespace flag, `unshare`, `setns`; a foreign ABI | the kernel's answer | ENOSYS, EINVAL, or EPERM | `namespaces_test.go`, `abi_test.go` |
| a cancelled simulation | guests that outlive it | none left, and no goroutines | `TestCancelledSimulationLeavesNothingBehind`, `teardown_test.go` in `pkg/ptrace` |
| `perf_event_open(pid -1)`, `madvise(MADV_HWPOISON)`, a hard-limit raise by a non-root guest | allowed on a privileged host | refused | `pkg/ptrace/hardening_test.go` |

**Entry/exit pairing invariant:** `PTRACE_EVENT_EXEC` must not clear `AwaitingPassthroughExit`.  The `execve` exit stop still arrives and must pair with its entry; clearing it swaps every later entry and exit stop on the thread.

### ~~Phase 2: Residual + read-only VFS~~

`pkg/vfs`: the Residual database (`inode`: format version 1, atomic read-modify-write persistence, and a stat-signature `Refresh` at every resolution so that the guest sees outside changes, a file that cannot be adopted leaving the last good copy in service and failing writes with EIO), the `upper` directory backend (`os.Root`-confined, with copy-up), the mount table with overlay-union resolution, symlink and `..` resolution, a synthetic `/dev`, merged directory listings, and `stat`/`statx` synthesis with the Residual overlaid.  `pkg/ptrace`: every path-taking syscall anchored in the guest's view and either answered by the supervisor or passed through with the host path substituted, one that cannot be failing; every change to the tree refused, by path or through a descriptor, as are the `ioctl`s that change a file; script interpreters, ELF loaders, and unix socket destinations resolved in the guest's view; SUID/SGID transitions at `execve`; and scratch memory for the substitutions.  CLI: `--root`, `--overlay`, `--user`, `--workdir`, `--read-only`.

**Goal:** every read the guest performs returns the *virtual* answer, not the host's -- `stat` under `--user 0:0` reports the recorded ownership, `ls` omits whiteout-ed entries, `cat` of a root-only file as a non-root guest fails EACCES even though the real kernel would allow it, setuid binaries transition credentials, and `--root` confines resolution to the configured rootfs.  "Read-only" means the guest cannot change anything through the VFS.  The write side of fakeroot is Phase 4: until then the `setuid` family never reaches the host and succeeds only where it changes nothing, so a setuid program that then changes its identity itself, as `sudo` and `su` do, gets EPERM.

**Proof:** Tier 2, pass-through-differential (`pkg/integration/vfs`), each row unprovable by pass-through, plus the plain read-path smoke (`ls -la /`, `stat /`, `cat` of an overlay file).  Coverage of the implemented surface: 100% `inode`, 99.7% `vfs`, 96.4% `upper`, with five accepted exceptions marked `coverage exception` in the code, since reaching them takes a concurrent change or a failing call that a test cannot arrange without a seam added for it.

| Guest | Pass-through would give | Phase 2 gives |
|---|---|---|
| `stat` of a file a Residual re-owns | real host metadata | recorded uid/gid/mode |
| `ls` with a recorded whiteout | lists the name | omits it; `stat` is ENOENT |
| reading a file recorded 0600 for another user | succeeds | EACCES |
| `ls /dev` in a root with no `/dev` | ENOENT | synthetic devices with specified modes and numbers |
| `ls` under an overlay | one layer | the merged union, upper wins |
| `id` under `--user 0:0` | the host user | 0, with supplementary groups |
| running a file recorded setuid | no transition | the recorded identity |
| listing a layer root with a Residual | shows the file | hides it (ENOENT to read, EACCES to create) |
| changing a file through a descriptor it may only read | succeeds | EROFS, by every route to a descriptor |

**Notes:**

- Gaps that remain, with the phase that closes each: the supervisor is non-dumpable, so path substitution through `/proc/<its pid>/fd/N` fails EACCES where it is needed: for opening `/dev/stdout`, `/dev/stderr` or `/proc/self/fd/N` for writing, and for changing the owner, mode or times of a descriptor that is not a file of the tree (a pipe, a memfd, a standard descriptor; accepted until `SECCOMP_IOCTL_NOTIF_ADDFD` replaces the substitution in Phase 8, rather than leave the supervisor's memory and the layer roots' directory handles open to the guest; `/dev/stdout` is where container images send their logs, so this is a known gap, not a narrow one); a descriptor received through `SCM_RIGHTS` is untracked, so paths relative to it fail EBADF and its metadata and attributes are the host's (Phase 8); `/proc` is the host's but for the numbers of its tasks, their `status` and `stat`, a few files of the system, and what is read-only or masked, so exposing it in a private root is not confinement (the rest of Phase 6); `SO_PEERCRED` reports host IDs to the user-notification frontend (the ptrace one rewrites it), and System V IPC and POSIX message queues are the host's (Phase 9); unlisted syscalls pass through, so `--root` is not yet a security boundary (Phase 5); the Landlock backstop is not built (Phase 5).
- **Deviation from spec:** substitutes go in scratch memory rather than over the guest's strings; `openat2` runs as `openat` once the supervisor has applied its restrictions; `sendmmsg` sends one message per call.
- **AT_FDCWD duality:** gcc zero-extends the 32-bit `AT_FDCWD` (0xffffff9c) into the 64-bit register; the supervisor must compare `int32(dirfd) == int32(AT_FDCWD)`, or relative opens silently revert to host-cwd passthrough.  glibc's `opendir()` is built on `open(2)`, so the plain form goes through the same handler as `openat`.
- **Entry/exit pairing invariant:** `PTRACE_EVENT_EXEC` must *not* clear `AwaitingPassthroughExit` -- the execve's EXIT stop still arrives after the exec event and must pair with its entry.  Clearing it entry/exit-swaps every subsequent syscall on the thread (the bug behind the spurious-uid SUID report and rax=-30 on every syscall in the exec'd image).
- **Working directory:** the initial kernel cwd comes from `--workdir`, or when unset a reverse lookup of the host cwd through the bind mounts, overlay layers too (longest `Source` prefix wins, newest declaration breaks ties, implicit `src=/,dst=/` is the fallback).  An *explicit* `--workdir` that does not resolve is kept as-is (WARN; relative syscalls answer ENOENT); an *implicit* miss falls back to `/` (WARN).  Exec'd images inherit the per-process virtual cwd.
- The fakeroot read-side (fake UID/GID) landed here rather than in its own phase because it is unprovable in isolation: `id` returning 0 is a register rewrite, and fake credentials only become observable where something consults them -- the stat overlay and the permission checks.  The write side (setuid family, chown/chmod permission rules, guest-syscall-driven Residual mutation, COW on write-open) is Phase 4.

### ~~Phase 2.5: Architecture seam + arm64~~

**Status:** done, and audited against its own entry (2026-12-22): the registers and the syscall numbers are behind the seam, nothing outside the files of one architecture names a register or a call that another lacks (what a build for each of amd64, arm64, 386 and arm checks), and the suite passes on arm64 in CI (all six legs, on the hosted runner) and on the emulated arm64 development machine, whose kernel is a real one.  The seam's own files (`abi_amd64.go`, `regs_amd64.go`, `abi_arm64.go`, `regs_arm64.go`, and the allow list) are at 100% of their statements in a hosted run, and the shared `abi_linux.go` at 92% to 94%, whose rest was three error paths that are marked as exceptions now.  The audit added the test that every call the supervisor serves has a number in the 32-bit ABIs or is listed as absent from them (`TestEveryCallThatIsServedHasANumberInTheNarrowABIs`), which found that the number that stands for `accept` in a 386 build was the one of `set_thread_area` (put right), and the calls that 32-bit programs were refused and 64-bit ones were served (Phase 2.75).

Numbered 2.5 so that no later phase is renumbered (that takes the repo-wide audit above).

**Goal:** the supervisor reads every syscall through the ABI it entered the kernel by, and arm64 passes the demonstrations and smoke lines that x86-64 does, in CI on arm64.  Nothing a guest can observe changes on x86-64.

**Why here:**

- arm64 must be supported, so the port is owed, and it only gets dearer: `pkg/ptrace` names x86-64 registers and syscall numbers throughout (87 compile errors in 12 files on `GOARCH=arm64`, measured when this phase was planned), and every phase after this one adds handlers.
- Phase 5's syscall census is per ABI by construction; written against one ABI first, it would be done twice.
- 32-bit guests and emulated foreign architectures come next (Phase 2.75).  A seam designed against one table takes that table's shape, so a second, different table arrives with it: arm64 differs in what a native ABI can differ in (no legacy calls, only the `*at` forms; registers reached through regsets, not `PTRACE_GETREGS`; other numbers and argument registers, and another order for `clone`'s; another `struct stat`).  What it shares with x86-64 is the width and nearly every layout the supervisor decodes, so those wait for the 32-bit ABIs, whose real layouts they can be built against.

Implementation -- see DESIGN.md §Architectures and ABIs for the specification:

- an ABI value for each traced thread, taken from the `arch` the kernel reports for each syscall entry: the call a number names, the registers that carry the number, arguments, and result
- handlers keyed by call, not by number, so that a legacy x86-64 call and the general form it aliases are one handler; nothing outside the per-architecture, build-tagged files names a syscall number or a register
- the x86-64 table moved behind the seam with no change of behavior: the whole existing suite passing unchanged is the proof
- the arm64 table: the generic syscall table, registers by `PTRACE_GETREGSET` (`NT_PRSTATUS`, and `NT_ARM_SYSTEM_CALL` to change the number)
- the foreign-ABI refusal of Phase 1 restated as "an ABI with no table", unchanged in effect
- `pkg/trap/posix` (the `posix_trap` skeleton): the `ucontext` layout, the registers of the syscall number, arguments and result, and the length of the trapping instruction per architecture, each checked against the C library's own
- `pkg/seccomp`: the allow list, by the call that each ABI's number stands for, so that one list serves every architecture (the filter that has `AUDIT_ARCH_*` in it, and the test that every call of an ABI's table is classified, are Phase 5's census)
- CI: an arm64 leg on the hosted `ubuntu-26.04-arm` runner, the arm64 image that matches the 26.04 that `ubuntu-latest` is for the amd64 legs today (arm64 images have no `latest` alias, so it is bumped by hand when `ubuntu-latest` moves), running what the amd64 legs run, the smoke step and the Docker confinement levels included, so that the port cannot rot unseen

**Test coverage targets:**

- the seam's implemented surface (ABI tables, register access): 100%, by the usual rule above
- a table test: every call a handler knows has a number in each registered table, or is recorded as absent from it (the legacy calls, on arm64): on the 64-bit tables it is the compiler's (a call that a handler names and arm64 lacks is a number of the `absent` range, or the build fails), and on the 32-bit ones `TestEveryCallThatIsServedHasANumberInTheNarrowABIs`
- Tier 2: the Phase 1 and Phase 2 demonstrations and smoke lines, unchanged, on arm64; the foreign-ABI refusal (`abi_test.go`) on each ABI the host can enter by
- CI backends: HostNative, on x86-64 and arm64

**Planned, and shaped by now (none of it built in this phase):**

- 32-bit ABIs are Phase 2.75, and the seam is built for them: a process's ABI is not fixed (a 64-bit process can enter by `int $0x80`, and `execve` can change it), so the ABI is read at every syscall entry and never remembered per process.
- foreign architectures through `binfmt_misc` emulators are Phase 2.75 too: to the kernel an emulated program is the emulator, a native process, so the seam needs nothing of its own for it.  See DESIGN.md §Foreign architecture binaries.

### ~~Phase 2.75: 32-bit and foreign-architecture guests~~

**Status:** done, and audited against its own entry (2026-12-22): i386 programs run on x86-64, and arm32 programs (ARM and Thumb) on arm64, through the table of their ABI, and a static Go program of each (threads, signals, files, epoll) runs.  A handler serves the 32-bit ABIs only once it has been reviewed for what it reads of the guest (`pkg/ptrace/dispatch_linux.go`), and every one has been.  arm32 runs natively only on the emulated arm64 development machine, so its tests skip in CI.  The `stat` family, `wait4`, `waitid`, `execve`, `lseek`, `_llseek`, and the resource limits have been made to read through the ABI, and a static i386 busybox runs `ls -l`, `stat`, `id`, `find`, `df`, `cp`, and shell pipelines with background jobs; the socket calls (the message headers and control messages in the ABI's layout, and i386's `socketcall` unpacked into the call it carries) and robust lists (whose head is taken from the registering call, since the kernel reports a 32-bit task's to nobody) have been too; the signal collection, timers, capabilities, the calls that change the tree, and the ID and priority calls are served too, and the static busybox of each architecture runs a wide set of applets (`ls`, `cp`, `mkdir`, `ln`, `mv`, `df`, `tar`, `find`, `dmesg`, shell pipelines and jobs) with nothing refused; what is refused, as a decision, is the 16-bit forms of the ID calls, which cannot hold a virtual ID, the old forms whose layouts the newer calls replaced (`mmap` with its block of arguments, `select`, `stat`, `signal` and `sigaction`, which no C library makes now), and what the kernel itself answers ENOSYS; every other call of the two ABIs has a row, which a test checks (`TestEveryCallThatIsServedHasANumberInTheNarrowABIs`: a call that the supervisor serves, or the allow list names, has a number in them or is listed as absent from them, with why).  The audit added the rows of about seventy calls that 64-bit programs were served and 32-bit ones were told ENOSYS (the allow list's `mlock` and `msync`, the System V and POSIX queues and semaphores, asynchronous I/O, the keys, `personality`, `sendfile`, and the like, which the unknown-syscall policy has as it has them natively), `pipe` (which musl's `pipe` makes), the calls that only arm32 has directly (`accept`, `send`, `recv`, `semop`), and i386's `ipc`, which nothing of the supervisor looks at and so is not unpacked as `socketcall` is; and tests of what the hosted runs had never reached in the i386 files (the old `getrlimit`, a `socketcall` that is none or has no arguments), which are at 100% now.  The emulator route works as the design says where the host has a registration for the program: a static Go program (threads, signals, files, sockets and credentials, a child and a script, refused changes to the tree) runs under the supervisor as arm, arm64, riscv64, and ppc64le on an x86-64 host that has qemu-user registered, with nothing the supervisor does for it (`TestStaticGoProgramEmulated`, skipped where the host has none), and where the host has none the kernel answers ENOEXEC and the supervisor runs the program in the qemu-user emulator it finds on its own PATH (no flag), as `emulator -0 argv0 program args...` with the program's guest path, so that the emulator's opens go through the guest's view and the names the program sees for itself are the guest's: for the initial program and for a guest's `execve`, which is run a second time from its exit stop (`pkg/ptrace/emulator_linux.go`; checked with a hand-assembled MicroBlaze program in the real qemu-user 10.0.13 of Debian 13, as the initial program and as a command of a guest shell, and with a fake emulator that checks how it is run); what a registered emulator is given is the host path, which the supervisor cannot repair.  The CI leg that registers emulators (`emulators`, which runs these tests with qemu-user alone and then with `qemu-user-binfmt`) was green on run 83 of CI (2026-12-22), for the supervisor's own route to an emulator and for the kernel's.

Numbered 2.75 for the same reason as 2.5.

**Goal:** a 32-bit program runs under the supervisor on a host that can run it (i386 on x86-64, arm32 on arm64), every syscall it makes is read through its own ABI's table, and a program of another architecture runs through a `binfmt_misc` emulator where the host has one, which also serves 32-bit programs on hosts that cannot run them.  The Phase 1 and Phase 2 demonstrations hold for each as they do for a native 64-bit program.

**Why here:**

- 32-bit guests must be supported, most of all on 64-bit hosts that also run 32-bit, and the seam of Phase 2.5 is only proven once the ABI varies *within* a process: a 64-bit process can enter by `int $0x80`, and `execve` can change a process's ABI.
- Every handler reads structures from guest memory: 27 `readMem` and `writeMem` calls in 12 files of `pkg/ptrace`, and about 15 kernel structures decoded at fixed offsets and sizes (`msghdr` and its relatives, `robust_list_head`, `flock`, `sigevent`, `siginfo`, `xattr_args`, and the like), counted by hand.  x86-64 and arm64 share those layouts, so Phase 2.5 has nothing for an ABI-generic access to vary, and it is made here, once, against the real 32-bit pointer width and layouts, which is what gives the abstraction its right shape, so that the handlers of Phase 3 on are written once.
- Native 32-bit is a phase of its own, not part of 2.5, because it is a new risk island: the supervisor first meets a task whose ABI differs from what it expects, a process that changes ABI at `execve`, the registers a compat task has through `ptrace`, and a CI proof (arm32) that may not be available, and none of that should hold the arm64 port, or its proof of no change on x86-64, hostage.
- The emulator route belongs with it, not later: it needs the same change to the exec path (today another architecture's programs are left to the kernel and 32-bit ones are ENOEXEC), and an emulator is how a 32-bit program runs on a host with no 32-bit support at all.  It is the cheaper half, since the emulator is a native process and the supervisor's existing table reads its syscalls.  If it proves blocked it splits off as a phase of its own, by the rules above, and is not dropped.

Implementation -- see DESIGN.md §Architectures and ABIs:

- the 32-bit tables behind the seam: i386 on x86-64 hosts, arm32 on arm64 hosts, each with its `seccomp_data.arch` value
- the calls an ABI multiplexes unpacked into the calls they carry, so that each is handled once (`socketcall` on i386; its `ipc` carries calls that no handler looks at, so it is left to the unknown-syscall policy as they are)
- the registers of a 32-bit task as the 64-bit host's `ptrace` presents them
- guest memory reached only through the ABI: every structure, pointer array, and address the handlers read or write is accessed through the ABI's pointer width and layouts, with no offset or width written at a handler
- the exec path: a 32-bit program is no longer ENOEXEC where the host can run it, and the supervisor learns whether the host can by trying, never by comparing versions
- an ABI with no table (x32, or a 32-bit ABI the host cannot enter by) still fails ENOSYS, as the Phase 1 invariant has it
- the emulator route, for foreign architectures and for 32-bit on hosts that cannot run it: the exec path learns when an emulator will take a program, again by trying, and where the host has no registration runs the emulator as DESIGN.md §Foreign architecture binaries specifies; the name the emulator sees for the program (`argv[0]`, `AT_EXECFN`, `/proc/self/exe`) is repaired as for a guest's own loader; the emulator's own opens and reads pass through the virtual path as the guest's would
- not here: what qemu-user cannot run (`dockerd`, the limitation DESIGN.md records) and the filter and namespace help DESIGN.md describes for it, which need Phase 5

**Test coverage targets:**

- the 32-bit tables and layouts: 100% on the implemented surface, and the table test of Phase 2.5 extended to each new ABI
- Tier 2: the Phase 1 and Phase 2 demonstrations and smoke lines, run by static 32-bit programs on every host the CI has that can run them, and by static programs of another architecture through an emulator registered on the runner; the foreign-ABI refusal (`abi_test.go`) for the ABIs that stay refused
- CI backends: HostNative, with a qemu-user registration in `binfmt_misc` on the runner for the emulated legs

**Notes:**

- The hosted arm64 runners run no AArch32: arm32 on them has only ever been emulated, so arm32 on arm64 is proved natively only on the emulated arm64 development machine (qemu with the `max` CPU, which does run it), and in CI only through the emulator, where the supervisor sees the host's own ABI.  The emulated machine's kernel being a real arm64 kernel, what it shows of the AArch32 registers and `PTRACE_GET_SYSCALL_INFO` is the kernel's own.
- A registration with the `F` flag reaches into containers, as checked: a development container with no emulator of its own, and no registrations visible in it, runs a static arm32 program through the host's.  The registrations of Debian 13's `qemu-user-binfmt` (qemu-user 10.0) carry `OPF`, and Ubuntu's package registers the same way, so the Docker legs reach an emulator the runner registered.
- Packaging is checked (DESIGN.md §Foreign architecture binaries): CI installs `qemu-user-binfmt`, which every release the CI uses has.
- What already works, measured before any change of this phase: a static arm32 program runs under the supervisor on x86-64 through the host's emulator, by a host path and from a `--root`, as the design says it should (the emulator is a native process); a static i386 program, which the host runs natively, is refused at the exec path as ENOEXEC.

### ~~Phase 2.875: Native 32-bit builds~~

**Status:** done: `GOARCH=386` and `GOARCH=arm` build, vet, and pass their unit tests (`pkg/ptrace` included) as the 32-bit programs they are, on an x86-64 machine and on the emulated arm64 one, where the core packages (`pkg/ptrace`, `pkg/integration/process`, `pkg/integration/vfs`, `pkg/simulation`, `pkg/vfs`, `internal` and the command itself; the compat test is a run of its own) passed as an arm64 build and as a native arm build on 2026-12-22.  The static Go guest of Phase 2.75 passes under the 386 build, and a static busybox of each architecture runs a wide set of applets under its own build (386 here, arm on the emulated machine) with nothing refused: the shell falls back to reading the host's 64-bit `printenv` as a script, which is the ENOEXEC the build owes it.  A 32-bit build serves its own architecture's programs through the same rows as a 64-bit build serves them by (its native ABI is the table that is `abiNarrow` there), reads its registers by the build's own set (`regs_386.go`, `regs_arm.go`), and refuses a 64-bit image at the exec path (ENOEXEC); the allow list of `pkg/seccomp` and the `posix_trap` layouts have both (i386's checked against the kernel's header, arm's against the Go runtime's own definition, since no 32-bit ARM C toolchain is at hand; their layout test compares with the C library's `ucontext_t` wherever a compiler for the word size exists, and skips where not).  CI runs the 386 build in three ways: vetted with the others in the lint job, tested natively in the amd64 legs, and, whole, in a `docker-386` leg on a 32-bit userland.  The pass over the supervisor for the width of what it computes with is done (2026-12-22).  What the compiler and the tests had found was a guest address in a `uint64` where a `uintptr` was meant, `AT_FDCWD`, the `si_pid` offset in test guests, the old `getrlimit`, and the 16-bit calls that x/sys's `Getresuid` makes; then a type-checker run over every package with the sizes of `GOARCH=386` listed the 31 places where a 64-bit integer becomes an `int`, `uint` or `uintptr`, which are where bits are lost on a 32-bit build and where nothing else shows it, and each was read.  Two were wrong: the comparison of `setpriority` with `RLIMIT_NICE`, which took an unlimited limit for -1 (and, on a 32-bit build, one of 2^31 or more for a negative number), and the address in the 64-bit field of the arguments of `getxattrat`, whose high bits a 32-bit build dropped.  The module has no 64-bit `sync/atomic` function (which a 32-bit build needs to be aligned) and no `binary.Write` of a struct.  The integration tests run a program only if the build can supervise it, and skip by that capability otherwise (`pkg/integration/supervisable`): on a machine whose userland is 64-bit, as this one's is, a 386 build runs about two thirds of them and skips the rest, so the whole suite, as the 64-bit builds run it, needs a 32-bit userland, which is a container (`--platform linux/386`) in CI.  The first run of that leg (2026-12-19) failed some thirty tests that no machine here could show, and what it found is put right: the calls that Phase 4 serves for every ABI had no 32-bit rows (`mount`, `umount2`, `chroot`, `creat`, `fchmodat2`, the `*xattrat` calls, and those that are refused whatever they ask), so a 32-bit program was told ENOSYS, and a C library's fallback for the missing `fchmodat2` (`chmod` through `/proc/self/fd`) was told EROFS; the layout of the siginfo that `PTRACE_GETSIGINFO` gives a 32-bit tracer (the sender of a signal was never made virtual); the lock queries, whose numbers x/sys has as the 64-bit-offset ones on a 32-bit build; the offset of a `pwrite64` and the length of a `fallocate`, in two registers; a stat of a held file by `AT_EMPTY_PATH` (which a 64-bit program makes with `statx`, and was wrong for a file with no name too); and the synthetic inode numbers, which are below 2^32 now so that a program built without large-file support can list `/dev`.  The test guests are 32-bit clean now (the credential calls of the 32-bit ABI, a pointer is not an error, `_FILE_OFFSET_BITS=64`).  A machine with a 64-bit userland can run the same tests with a `cc` that builds 32-bit static programs (Debian's multilib packages unpacked in a scratch directory, and a `cc` that wraps `gcc -m32 -static`); the few that fail there run a program of the host's, which a 386 build refuses.  Run 74 of CI (2026-12-19), which has them, was green on all sixteen legs, `docker-386` and the native 386 steps included.

Numbered 2.875 for the same reason as 2.5 and 2.75.

**Goal:** simulacra built for a 32-bit architecture (`GOARCH=386` and `GOARCH=arm`) supervises that architecture's own programs: their ABI is the build's native one, and the demonstrations and smoke lines of the earlier phases pass as they do on x86-64 and arm64.  It is what runs in a 32-bit container (`--platform linux/386`, `linux/arm/v7`), on a 64-bit kernel that runs 32-bit programs or on a 32-bit one.

**Why here:**

- Debian and Docker both have i386 and arm32 images, and a supervisor run inside one is a 32-bit build; each later phase's handlers should be written once, for all four architectures, and a native 32-bit build is what keeps them honest about width.  Phase 2.75 serves a 32-bit guest from a 64-bit supervisor, which can read a structure's layout through the ABI but still computes in 64 bits; the first 32-bit build finds what that hides (a guest address held in a `uint64` where a `uintptr` was meant, a 64-bit word read where a pointer is, a `syscall.Stat_t` that is the kernel's `stat64` and not its `stat`).
- It is cheap to test on x86-64: a `GOARCH=386` binary runs natively on the amd64 runners, so the whole suite can run as a 32-bit build in CI with no emulator.  arm32 cannot: the hosted arm64 runners run no AArch32, so it runs on the emulated arm64 development machine, and in CI only through the emulator route.
- A 32-bit supervisor cannot supervise a 64-bit program, which was checked, not assumed: on x86-64 a 32-bit tracer's `PTRACE_GETREGS` of a 64-bit task fails EINVAL, and a stack address does not fit its `uintptr`.  So a 32-bit build must refuse every 64-bit image at the exec path (`ENOEXEC`, as x32 and ILP32 are refused now), never run it unsupervised.

Implementation -- see DESIGN.md §Architectures and ABIs:

- the registers of each behind the seam: 386 by `PTRACE_GETREGS` (its own `user_regs_struct`, arguments in `ebx` to `ebp`), arm by `PTRACE_GETREGS` too (its `uregs`, arguments in `r0` to `r5`, number in `r7`, set by `PTRACE_SET_SYSCALL`); the instruction length and the clone argument order are the 32-bit ABIs' already
- the build's native ABI is the 32-bit one: the identities of the handlers' calls are its numbers (`sysnums_386.go`, `sysnums_arm.go`, with the sentinels for what each lacks), and the rows of Phase 2.75 are what the 64-bit builds use to name a 32-bit call by
- the exec path refuses what the build cannot supervise: the 64-bit machines (`EM_X86_64`, `EM_AARCH64`), and the foreign-ABI check of each entry
- `pkg/seccomp`: the allow list for `AUDIT_ARCH_I386` and `AUDIT_ARCH_ARM`; `pkg/trap/posix`: the layouts and registers of each
- an audit for the width of what the supervisor computes with: guest addresses, sizes, offsets, and the structures it serializes
- CI: legs that build, vet, and test `GOARCH=386` on the amd64 runners

**Test coverage targets:**

- the registers and tables of each build: 100% on the implemented surface, and the table test extended to each
- Tier 2: the Phase 1 and Phase 2 demonstrations and smoke lines, as a 386 build in CI and as an arm build on the emulated machine; the refusal of a 64-bit image
- CI backends: HostNative, as a 386 build on x86-64

### ~~Phase 3: MemBackend + tmpfs mounts~~

**Status:** done, with the mount and directory backends and `RuntimeCaps` moved out (below): the suite passes on amd64, as a native 386 build, and on the emulated arm64 machine as arm64 and as a native arm build, and the CI smoke step has a line for each of the capabilities below.  On a hosted runner (2026-12-19, run 74) its smoke lines, the `emulators` leg and the `docker-386` leg of Phase 2.875 have run green, which is what it was not struck for.

**Goal:** `simulacra run --in-memory sh -c 'echo hi > /out; cat /out'` round-trips entirely in RAM -- reads still fall through to the host lower, and nothing is written to host disk.

**Settled decision (Tianon, 2026-12-18): descriptors the supervisor holds.**  Having the guest's kernel open the supervisor's `memfd` through `/proc` was tried first and does not work: the supervisor makes itself non-dumpable (so that a guest cannot reach its memory through `/proc/PID/mem`), and that makes `/proc/PID/fd/N` answer EACCES to the guest too (checked: the same open succeeds when the holder is dumpable, and fails when it is not).  So injection comes forward, in the form the ptrace frontend has: the supervisor runs calls in the guest at an entry stop (`inject_linux.go`) that give it the descriptor over a socket (`socket`, `connect` to one of the supervisor's own, `recvmsg` with `SCM_RIGHTS`), where `SECCOMP_IOCTL_NOTIF_ADDFD` does it for the unotify frontend (Phase 8).  No data-I/O slow path is needed beside it: the guest holds a descriptor of the file, so its own kernel does the I/O and the mappings (below).

**Moved out of this phase:** the mount and directory backends of the backend selection (a real `mount("tmpfs")` where the supervisor has `CAP_SYS_ADMIN`; a directory on a host tmpfs), and `RuntimeCaps`, which the selection needs.  The builtin backend is always there and serves every guest.  The other two give it a real tmpfs where the host has one, and the files of a real directory have the virtual ownership that the Residual records, which is Phase 4's to write; the mount backend also cannot be exercised where the supervisor has no capabilities (the development container has none, and refuses `unshare`).  They are Phase 4.5, and `RuntimeCaps` is Phase 4's, whose Residual writes are its first consumer.

**What was built:**

- The tree (`pkg/vfs/mem`): directories, regular files whose data is a memfd made when it is first wanted, symbolic links, special files, hard links, `rename` with its flags, the attributes, extended attributes, the exact `size=` limit, `nr_inodes=`, a file that outlives its last name while a handle is open, and the size and times that a descriptor handed to a guest changes behind its back.  A layer of a mount can be one (resolution, listing, stat, and where an entry would be made: `CreateTarget`); `type=tmpfs` and `Config.InMemory` build one; each has a device number of its own (an anonymous one, major 0), which its files say they are on, so that `mountpoint`, `df` and `find -xdev` tell it from the host's and from another tmpfs.
- A guest creates, opens, reads, writes, maps and stats the regular files by the descriptor injection above, with `O_EXCL`, `O_APPEND`, `O_TRUNC`, two opens with offsets of their own, and `mmap`.
- The syscalls that change the tree are served as a filesystem would (`mkdir`, `rmdir`, `unlink`, `rename` with its flags, `link`, `symlink`, `mknod`, `chmod`, `chown`, the times, `truncate`, the extended attributes and their reads, and the changes by descriptor), with who may do what decided by the owners and modes the tree records (the write and search permission of the directory, the sticky bit, the owner and root for attributes).
- `--in-memory` works: `simulacra run --in-memory sh -c 'echo hi > /out; cat /out'` prints `hi` and the host has no `/out`.  `--tmpfs PATH[:OPTIONS]` and `--mount type=bind|tmpfs,...` are flags (with `--root` and `--overlay`, one list in command-line order, which is the order of the layers).
- The layers below the tree are changed as an overlay does: a file of the host's is copied into the tree when it is opened for writing or its attributes change, what is removed or moved away is hidden by a whiteout (a node of the tree, so that the tree has no Residual, as the design says), a directory made where a deleted one was is opaque, and a directory of the host's is not renamed (EXDEV, as an overlay without redirects says).  `simulacra run --in-memory` runs `sed -i`, `cp`, `mv`, `rm`, `mkdir -p`, `tar` and `dd` on the host's own files with the host as it was afterwards.
- The `size=` limit holds for writes through a descriptor: the tree asks the file its size when a call that may have grown it is done, and a write that does not fit in the room left is a short one (ENOSPC if none), as are `ftruncate`, `fallocate`, and `truncate` past it.  A vectored write, or a 32-bit `pwrite`, whose length or offset is not read, is let run if there is any room, and so can pass the limit by the one call that crosses it.  `nr_inodes=` limits the files, which every way of making one counts (ENOSPC when full) and `statfs` reports, as `df -i` shows.
- `statfs` and `fstatfs` of a file of the tree say what a tmpfs says (`TMPFS_MAGIC`; blocks of a page, the `size=` in them or half the host's memory for none, less what the files take; the files it may have and has left; the flags of the mount), in the structure of each ABI (a 32-bit task's `statfs` has no room for a count of 32 bits and more, and says EOVERFLOW as the kernel does, and `statfs64` has); a name of the host's files, in an overlay or not, is the kernel's to answer.
- A file of the tree that a guest has open is held for its descriptors (a count that `dup`, `fork`, a shared table and `execve` keep, as a directory's listing cursor's is), so that `fstat`, `fchmod`, `fchown`, `futimens`, the extended attributes, `ftruncate`, `statfs`, and the size limit are those of the file itself once it is unlinked (the way a temporary file is made) or moved, and not of a name that is none, or another file's.  `O_TMPFILE` in a directory of the tree (or of a layer below it, in an overlay) makes a file with no name, which counts against `size=` while it is open and is given a name by `linkat` (of its link in `/proc`, or of its descriptor for root) unless it was made with `O_EXCL`; before, the open was passed to the kernel with the host's `/` as the directory, so that a supervisor allowed to write there made the file on the host's disk.
- A FIFO of the tree (`mkfifo`, `mknod`) has a real one behind it, which the guest's kernel opens, so that opens block and fail as a FIFO's do; a unix socket bound to a name in the tree is a node of it (stat, listed, removed by `unlink`, moved by `rename`) with the real socket behind it, which the kernel binds when the guest binds and the guest connects to or sends to by the name, and a bind that fails leaves no node.  The real ones are in a directory of the supervisor's own that goes with it, and hold no data.  The address of such a socket is the name the guest bound it by, where `getsockname`, `getpeername`, `accept`, `recvfrom` and `recvmsg` tell it (not `recvmmsg`'s, and not the length when the guest's buffer has room for none of it), and never the real one's path, which is the host's.
- A watch (`inotify_add_watch`) of a file of the tree is ENOSPC, which a program takes to mean that it has to poll: nothing that happens to one is something the kernel could tell it of, and the host path that its directories are given is the host's root.
- A guest that is virtual root may `mount` a tmpfs (or a ramfs, which is one here) on a directory of its view, of the tree or of the host's, with the flags and the data a tmpfs takes as the kernel reads them (`size=` in pages, with a percentage of memory, `nr_blocks=`, `nr_inodes=`, `mode=`, `uid=`, `gid=`, `ro`; `mpol=`, `huge=` and anything else are EINVAL), owned by the mounter unless it says; may remount one it made (`MS_REMOUNT`: the flags are the whole set, and the limits that the data names, EINVAL below what the tree holds); and may `umount2` one it made, which is EBUSY while a process has its working directory or a file in it, or another mount is on it, unless `MNT_DETACH`, and shows what it covered again.  A mount of the supervisor's own (the command line's) is EPERM to change; other types, a bind, a move, and a change of propagation are EPERM as before, and `mountinfo` lists them (Phase 6).
- A program that is in the tree runs (a build's output, a script the guest wrote), from a sealed memory file that the supervisor keeps for each version of it (nothing can write it again, so a process that runs it is not changed by the guest writing the file, which Linux refuses with ETXTBSY, as Phase 4 does), since the kernel has no path to a file of the tree: the guest is given a description of it for the exec, which is `execveat` of a close-on-exec descriptor with an empty path in place of the `execve`, and the supervisor closes the descriptor in the guest when the exec fails, before the guest sees the failure.  Where the host will not run a memory file (`vm.memfd_noexec=2`), and for a program of another architecture, which an emulator is told the path of to open, it is run from a copy in the supervisor's private directory instead.  The guest sees its own name for it in `argv[0]`, `/proc/self/exe`, and a script's `$0`, and the tree's modes decide whether it may be run.
- A character device node that the guest makes in the tree and that is one the synthetic `/dev` has (null, zero, full, random, urandom, tty, ptmx, kmsg and console) opens as the host's device (a mount that is `nodev` refuses it); any other device node, and every block device, is ENXIO.
- `ISOLATION.md` is generated (`go generate`: `gen_isolation.go`, `internal/isolation`) from the `// ISOLATION:` comments, and a comment that has no "Checked against:" or "Safe because:", or cites an invariant that DESIGN.md's Isolation Invariant section does not have, fails the generation (which CI's lint job runs, and then checks that nothing changed).

**Not needed, as the settled decision turned out:** the supervisor-held-fd data-I/O service (`read`/`write`/`pread`/`pwrite`/`ftruncate`/`lseek` on supervisor-held memfds through `process_vm_readv`/`process_vm_writev`).  The guest holds a descriptor of the file instead, so its own kernel does that I/O and the mappings; what the supervisor owes the file is its size and times read back from the memfd (the quota), and the changes of metadata and size that go by descriptor (`fchmod`, `fchown`, `fsetxattr`, `futimens`, `ftruncate`, `fallocate`), which it serves or checks.  `epoll` and `poll` need nothing either.  Not built, and not wanted so far: a subtree wrapper that mounts part of a backend (it would have to prefix Residual keys), since each tmpfs is a tree of its own.

**Proof:** Tier 2, guest-observable (`pkg/integration/process`, `pkg/integration/vfs`): the in-memory write/read round-trip, read fallthrough to the host lower, the ephemeral proof (the host's disk untouched after a run), forced-backend subtests of the mem access paths, `--mount` parsing and options, a unix socket on a writable mount, `O_TMPFILE`, a guest's `mount("tmpfs")`, waiting on an in-memory file, and programs run from a tree, with the supervisor's directory made unusable so that none can be run from a copy; the 32-bit forms of these by a Go guest of each 32-bit architecture where the host runs one.  A line in the CI smoke step for each capability.  By hand, real tools under `--in-memory` (`gcc`, `git`, `make -j`, `tar`, `perl`) found five bugs that the tests had not.  Coverage: 99.8% of `pkg/vfs/mem` (the one branch left is `memfd_create` failing, marked as a coverage exception); the target was 100% of the tree's implemented surface.

See DESIGN.md: §Virtual Filesystem → Overlay filesystem, §--mount flag, §Security Model → Path-based AF_UNIX sockets on virtual VFS mounts and → Interception Set, §fakeroot and Permission Virtualization → The Residual (`O_TMPFILE`), §The Isolation Invariant.

### ~~Phase 4: Writable VFS + fakeroot writes~~

**Status:** done: the goal works, there is a CI smoke line for what it built, and runs 74, 78 and 80 of CI (2026-12-19 and 2026-12-20) were green on all sixteen legs, the real-root one included.  The suite passes on amd64, as a native 386 build (which skips the compat programs that are 64-bit), and on the emulated arm64 machine as arm64 and as a native arm build (the compat package with `-short`, which skips the two programs that take minutes there).  What it leaves is in the phases it names and in TODO.md.

**Coverage** (measured 2026-12-20, merged over the packages' own tests and the guests' (`pkg/integration/vfs` and `pkg/integration/process`), on amd64 as a user who is not root): `pkg/vfs` 98.5%, `pkg/vfs/inode` 99.8%, `pkg/vfs/upper` 97.6%, `pkg/vfs/mem` 99.8%, and `RuntimeCaps`'s file 100%.  The target of 100% is not met to the statement: of the 21 statements that `pkg/vfs` misses, 19 are marked `coverage exception` (the failure of a call on what was there a moment ago, as Phase 3's one branch is), and the other two are the `lchown` that succeeds in `giveTo`, which only a supervisor with `CAP_CHOWN` reaches, which is the real-root CI leg, whose coverage this measurement did not include.

**What was built:** a writable directory layer (`--overlay DIR`, `--root DIR`, a writable bind mount) is changed through the same `Store` interface as an in-memory tree, with the same rules of who may do what: `open(O_CREAT)`, `mkdir`, `symlink`, `mknod` (regular files, FIFOs, sockets, and devices as a record), `unlink` and `rmdir` (a name a layer below has is hidden by a whiteout record), `rename` (a file of a layer below is copied up and its name hidden; a directory of one is EXDEV), `chmod`, `chown`, `utimensat`, `truncate`, and the extended attribute calls, by name and by descriptor; the owner and mode a guest sees that the host's file cannot say are in the layer's Residual, a change of only those to a file of a layer below is a record and no copy, and `Residual.Transact` writes several records as one.  DESIGN.md §Virtual Filesystem → "Writes to a directory layer" says how.  The identity is the guest's to change too: `setuid`, `setgid`, `setreuid`, `setregid`, `setresuid`, `setresgid`, `setfsuid`, `setfsgid` and `setgroups` change the virtual identity by the kernel's rules (the privileged case being virtual root until capabilities are virtualized), files are checked by the file-system IDs, `execve` makes the saved and file-system IDs the effective ones, the user selectors of `getpriority`, `setpriority`, `ioprio_get` and `ioprio_set` select over the supervised tasks whose real user it is, the guest's own `umask` governs what it makes, and `internal/decisions` fails when a credential is compared with 0 outside the places that decide what root may do.  Hard links are real ones on the host, with what is recorded of the file kept once, under its first name, and a pointer from the others; the times of a file that is not the supervisor's user's, and path and attribute names that are not UTF-8, are in the Residual (still version 1); and a layer's Residual writes a burst of changes together, since 3000 files took 14 seconds when each wrote the whole file.  A Unix socket can be bound to a name of a directory layer, and `ETXTBSY` is given for a program that a task runs, to an open for writing and to `truncate`.  `chroot` moves the root directory of a task (shared under `CLONE_FS`): a path is taken from there, `..` stops at it, an absolute link starts from it, `getcwd` and `/proc/self/cwd` say where the task is from it, and what is run in it is run from there; `pivot_root` is Phase 9's.  `RuntimeCaps` says what the supervisor has of the host's capabilities, and the Residual's writes try the host's file first where it has `CAP_CHOWN` and `CAP_FOWNER` (tested with a forced set, since the development machine's user has neither).  A topmost writable overlay whose directory is missing is made (the rule of DESIGN.md, "Topmost-overlay src auto-creation"), and `/dev/shm` is a tmpfs of 64 MiB, mode 1777, unless the user mounted something there, since `shm_open` had nowhere to make a file.  The synthetic `/dev` takes `mknod`, `mkdir`, `symlink`, `rename`, `chmod`, `chown` and removal (a default that is removed is hidden).  `O_TMPFILE` in a directory layer is answered `EOPNOTSUPP`, as a filesystem without unnamed files does, which the libraries that ask for one take as the cue to make a named file and remove it (DESIGN.md, "Writes to a directory layer"); a tmpfs serves it.  Loop devices are Phase 11's, and the UML and QEMU backends of Tier 3 wait for the phase that has a behavior to compare across kernel versions (TODO.md).  The first run on hosted runners (2026-12-19) found one thing in how a 64-bit guest is served (a `statx` or `fstatat` by descriptor of a held file that had lost its name, which Phase 2.875 says more of), and otherwise what the machines here could not show: the compat test needed a few of its own lines made independent of the runner (the order of what several tasks print, the hooks of the runner's dpkg, a `make` with two goals), the tests of the Residual assumed that the supervisor is not root, which `docker-default` is, a smoke line compared the names of users that have none, and the 32-bit leg found what Phase 2.875 says; all of it is put right.  The compat test (`pkg/integration/compat`: nine C and shell programs, compared on the host's kernel and on each layer of simulacra, which found some thirty bugs of this phase's and the one before it; DESIGN.md, "The KernelBackend interface") is how the layers were checked against the kernel; what it lists as different is an overlay's own or the supervisor's not being the host's root.

**Goal:** `simulacra run --user 0:0 sh -c 'touch /x; ls -la /x'` -- guest writes land in the upper layer with correct fake ownership, and fakeroot's permission rules (not the supervisor's real UID) decide who may write what.

**Settled decision (Tianon, 2026-12-19): the Residual stays version 1.**  This phase has the first Residual writer, so no file that simulacra wrote exists yet, and the three things that would have needed a version bump and a `simulacra residual upgrade` (hard link groups, timestamps, names that are not UTF-8) are added to version 1 instead, before it ships; a bump, and the upgrade command with it, waits for the first change made after a release that writes one.  DESIGN.md §fakeroot and Permission Virtualization → The Residual says so.

**Settled decisions (Tianon, 2026-12-19):** the implicit base of a bare run is read-write and `--read-only` is what changes that (DESIGN.md §Virtual Filesystem → Writes to a directory layer); a file of a directory layer that a guest holds open and that has lost its name keeps the host's owner and mode, with no hold on it by inode, until a program is found that looks; a file that the host user may not read waits for Phase 6's capabilities; `O_TMPFILE` in a directory layer stays `EOPNOTSUPP` until a program is found that does not fall back (the note is in DESIGN.md, and at the code that answers it); the links that a lower layer has among its own files are not tracked, as in overlayfs without `index=on`, which is Docker's default.  And the user experience that the whole design ends in, settled the same day: every default of a run is the host's, so `--user` defaults to the host's own identity, whatever the layers; a bare run pretends nothing (the implicit base has no Residual, and a change of its files is the host's to make or refuse), and a guest that is another user over files that it may change is refused until a layer is there to keep what it pretends (`--in-memory`, `--overlay`, `--root`) or the tree is `--read-only`; every write goes to the topmost layer, with no write-in-place and no try-then-copy-up (a writable bind mount of the directory is the way); and `residual=PATH` is the one way that a Residual gets a place of its own, designed in DESIGN.md and not built until a case needs it.

**Where DESIGN.md specifies each of them (all built):**

- COW on write: atomic (temp+rename), dedup lock keyed by the lower-layer `(dev, ino)`, virtual inode-number stability (real `ino` from `fstat`; changes on COW, matching overlayfs): §Virtual Filesystem → Overlay filesystem
- `mkdirat`/`rmdir`, `unlinkat` (whiteout created in the upper Residual for cross-layer deletes), `rename`/`renameat` (file renames COW + rename -- never EXDEV; directory renames across layers return EXDEV in this phase, recursive tree COW is Phase 11+ work), `symlinkat`, `mknod` (regular file + Residual device record; nodes under `/dev/` route to `devfsState`), `truncate` (path-mangling) -- built: §Virtual Filesystem
- Identity in messages and selectors: `getpriority`/`setpriority` `PRIO_USER` and `ioprio_get`/`ioprio_set` `IOPRIO_WHO_USER` select over virtual processes by virtual real UID, replacing the Phase 1 EPERM refusal
- `chmod`/`fchmod` + `chown`/`lchown`/`fchown`: the full Linux two-check rules (preliminary `CAP_FOWNER` ownership check, secondary `CAP_CHOWN`/group-membership check, GID-only changes to the caller's own groups), chown-vs-lchown Residual key distinction (symlink itself vs resolved target), whole-record copy-up on metadata write: §fakeroot and Permission Virtualization
- Residual writes on creation: attempt real-FS metadata writes first (always chmod; lchown only with the capability), record a Residual entry only for fields that still diverge -- a stale Residual entry is worse than none: §fakeroot and Permission Virtualization → The Residual
- xattr set/get/list/remove (Residual-authoritative; namespace-specific write-through policy; `security.*` never falls through): §fakeroot and Permission Virtualization
- These are the first Residual writers: each returns the error to the guest (the `inode` package already logs when a Residual becomes unusable, or a write starts or stops failing, so a handler need not): §fakeroot and Permission Virtualization → The Residual.  A burst of writes (a package install) rewrites the whole file each time, which is O(n) per write: batch or debounce the persist if profiling shows it
- Ownership and `setuid`-family rules keep to single decision functions, as the access checks do: §fakeroot and Permission Virtualization → The openat protocol, "The permission decision point".  Add a test that fails when a credential comparison (`EUID == 0`, `VirtualEUID == 0`) appears in non-test code outside those functions, since the write side is where the bypasses would multiply
- `chroot` (built), as a per-process virtual root, which the resolver's `openat2` limits confine to: §Virtual Process Model
- setuid family: `setuid`/`setgid`/`setreuid`/`setregid`/`setresuid`/`setresgid`/`setgroups`/`setfsuid`/`setfsgid` (virtual state transitions with the Linux euid/suid rules; no real-UID change ever), replacing Phase 2's refusal of any change, `umask` (virtual umask applied at creation): §fakeroot and Permission Virtualization
- Creating a missing `src` for the topmost writable overlay, which was a startup error until writes could reach it (built): §--mount flag, "Topmost-overlay src auto-creation"
- `link`/`linkat`, with hard link groups tracked so that every name agrees (recorded in the Residual, in version 1: see "Settled decision" above; built): §Virtual Filesystem → Hardlinks in overlay
- `utimensat` and its relatives, which the goal's `touch` uses, with the timestamps the real file cannot hold recorded in the Residual (version 1 as well; built): §fakeroot and Permission Virtualization
- Path and attribute names that are not UTF-8, which the Residual records instead of refusing them with EILSEQ (version 1 as well; built), so that a guest can make any name Linux allows: §fakeroot and Permission Virtualization → The Residual
- `ETXTBSY` (built), which Linux gives to an open for writing, a `truncate`, and a copy-up of a file that a live process runs, and which a guest could write through (a program runs from a sealed copy, so nothing is harmed, but `cp` and `install` print the error and some programs retry on it): the supervisor records the file each process runs at its exec, and refuses the write while one is live.  Not emulated: an exec of a file that a task has open for writing
- `RuntimeCaps` detection (built), which the Residual writes are the first to need (`CAP_CHOWN` decides whether `lchown` is tried and `CAP_FOWNER` whether the files of others are given a mode and times by the host; `CAP_FSETID` has nothing to decide, since a setuid bit is never the host's); the later consumers are the backend selection (Phase 4.5), and real namespaces and cgroups (TODO.md): §Security Model → Native capability detection and fallback
- The Tier 3 backends: `KernelBackend`, `pkg/integration/compat` (built, with the host's kernel as the backend and the in-memory and directory layers of simulacra to compare with it; its first program, of what files answer, found some twenty differences from the kernel, since put right: a name made below a link to a directory, a name made through a link to nothing, `.` and `..` at the end of a name, the errnos of `rename` in a directory layer and its `RENAME_EXCHANGE`, the setuid bit taken by a write, a truncate or a chown, the order of the checks of `utimensat`, and `mknod` of a directory; and its programs of held descriptors, of the host's own trees, and of the layers below a tree, the last of which differs from a plain filesystem only as an overlay does, which is listed; CI's `docker-default` leg runs the test as real root on the host side, against `--user 0:0` on ours, so that virtual root is compared with a real one), and the UML jobs, which wait for a phase that needs a kernel other than the host's (TODO.md): §CI/CD

**Test coverage targets:**

- `pkg/vfs` (implemented surface, incl. COW + Residual write paths): 100%
- `RuntimeCaps` (implemented surface): 100%, with a forced capability set for each branch of the Residual writes
- Tier 2: `touch` + `stat` in the overlay (ownership correct under `--user 0:0`), cross-layer file rename, `rm` of a lower-only file (whiteout), opaque directory, `chown` by non-owner → EPERM, `chmod` by non-owner → EPERM, xattr round-trip incl. `security.capability`, `setresuid` drop and re-`id`
- Tier 2: `setpriority(PRIO_USER)` changes guest processes of that virtual UID and nothing else
- Tier 2: `chroot`, `mknod`, `symlink`, `truncate`, `umask`, `ioprio` selectors, hard links, `utimensat`
- Tier 2: a name that is not UTF-8 (a path, and an attribute) survives a save and a load of the Residual; `ETXTBSY` from an open for writing, a `truncate`, and a copy-up of a file that a live process runs, and not from one that has exited, or been replaced by `rename` or `unlink`
- CI backends: HostNative.  The UML jobs wait for the phase that needs a second kernel (TODO.md); when they come, the Phase 1 robust-mutex test must pass there: releasing a SIGKILLed owner's locks relies on an exit stop that `ptrace` does not promise

### ~~Phase 4.5: A real tmpfs where the host has one (the mount and directory backends)~~

Numbered 4.5 so that no later phase is renumbered (that takes the repo-wide audit above).  Moved out of Phase 3, which built the third backend of the backend selection, the in-memory tree, and the guest-visible behavior of every tmpfs (DESIGN.md §Virtual Filesystem → Overlay filesystem → the tmpfs backends).  It is after Phase 4 because the directory backend is a real directory whose files have the virtual ownership the Residual records, and because `RuntimeCaps`, which the selection is made from, is Phase 4's.

**Goal:** where the host allows, a `type=tmpfs` mount is the kernel's own, with the tree remaining the fallback that is always there: a real `mount("tmpfs", ...)` when the supervisor has `CAP_SYS_ADMIN` (the mount backend, which takes every option natively, `mpol=` and `huge=` included, and is exact for `size=`), or a directory on a host tmpfs (the directory backend, which cannot enforce `size=` and is skipped when it is set).  What the tree cannot give is what shows it: an `inotify` watch of a file of the tmpfs works (the tree answers ENOSPC), and a program runs by its own path with no memory file made of it.

**Status:** done: the directory backend (a directory on a tmpfs) passes the guest tests and the compat test, which has it as a backend that differs from the kernel as a directory layer does and no more, and the mount backend (the real mount) passes the guest tests of `pkg/integration/process` and `pkg/integration/vfs` on a hosted runner: the `docker-max-simulation` leg runs them a second time with `SIMULACRA_TMPFS_BACKEND=mount`, which fails where the mount is refused and does not fall back, and run 83 of CI (2026-12-22) was green on all seventeen jobs, the Docker legs' directory backend among them (their `/tmp` is a tmpfs that programs run from).  The one guest test that the two answer differently is the size limit, since the kernel's tmpfs holds whole pages (`size=100` is 4096 bytes), which is pinned to the tree.  The deviations and the guest tests that say what differs are in DESIGN.md, "As built (Phase 4.5)", and what is left is in TODO.md (a tmpfs that a guest mounts is still the tree).  The default is `auto`, the first backend that the host allows (decided with Tianon, 2026-12-22), and `--tmpfs-backend` picks one.

Implementation -- see DESIGN.md for full specification:

- The backend probes and their order (the mount backend: `CAP_SYS_ADMIN` cap-check, then the authoritative real-tmpfs probe; the directory backend: `statfs` of `$TMPDIR` and `/tmp` for `TMPFS_MAGIC`, a tmpfs that programs run from; the builtin backend: always), lazily on the first tmpfs that needs them, each cached for the build of the filesystem (built; there is no daemon mode yet): §Virtual Filesystem → Overlay filesystem → the tmpfs backends, "Upgrade path -- backing directory selection"
- Mounting in the mount backend: the mount at a path under the supervisor's own private directory, `umount2(MNT_DETACH)` of each when the filesystem is closed (built); the options that the kernel holds are its data, and the owner and mode of the root are the Residual's: §Virtual Filesystem → Overlay filesystem → "Mounting in the mount backend"
- Backing directories of the directory backend, one for each mount, with the Residual kept in memory and never written (a file would be in a watch of the root, in the quota of a mount tmpfs, or on a disk), since the layer does not outlive the run (built; not settled for the long run, Tianon 2026-12-21): §Virtual Filesystem → Overlay filesystem → "Backing directory allocation in the directory backend", "Upgrade path -- Residual"
- The options that need the mount backend (`mpol=`, `huge=`) are a startup error where it is not available (built): §--mount flag

**Test coverage targets:**

- Backend selection: 100% on implemented surface, with each backend forced, and the probes against a fake `statfs` and a fake mount
- Tier 2: the Phase 3 guests (`pkg/integration/process`) passing unchanged on each backend that the host allows, so that the three are indistinguishable to a guest except where DESIGN.md says they differ; `inotify` of a tmpfs working on the mount and directory backends
- A `docker-max-simulation` CI leg, where the supervisor has `CAP_SYS_ADMIN` (`docker run --cap-add SYS_ADMIN --cap-add NET_RAW`, which is SECURITY.md's "Maximal simulation lockdown" without its seccomp profile, which waits for Phase 5), since the mount backend cannot be exercised in an unprivileged container, which the development one is

### Phase 5: Interception v2 (seccomp-unotify)

**Goal:** `simulacra run --there-is-no-spoon ls -la /` behaves identically to Phase 4, faster -- USER_NOTIF passthrough replaces per-syscall `PTRACE_SYSCALL` stops.

**Blocking decisions (must be settled before implementing this phase; each is tracked in TODO.md as its canonical open question):**

1. **Guest seccomp filters.**  This phase installs the supervisor's own filter, so what happens to a guest's must be settled.
2. **Host kernel version check.**  The spec's startup check conflicts with the rule against version-comparing the host kernel, and this phase raises the minimum kernel.
3. **Substituted paths without register rewrites.**  `FLAG_CONTINUE` cannot make the substitutions the `openat` protocol relies on.
4. **The `memfd` interpreter race.**  Whether the Landlock backstop is its answer.
5. **Docker's default seccomp profile.**  It refuses several syscalls before `USER_NOTIF` can see them, `mount` and module loading among them.
6. **What `--there-is-no-spoon` is.**  This entry uses it as a flag of `run`; the spec calls it internal.

Implementation -- see DESIGN.md for full specification:

- `--there-is-no-spoon` shim (re-exec, filter install before execve, bootstrap window; the `shimFlag`/`shimMain` stub already exists in `main.go`): §The Shim → Phase 5 shim sequence
- seccomp-unotify fast path (BPF classification USER_NOTIF/ALLOW, notifier loop, `PTRACE_O_TRACESECCOMP`): §The Shim, §Security Model
- The argument rewrites for `execve` and socket addresses (including the `sendmmsg` that runs as `sendmsg`) need register changes, which `FLAG_CONTINUE` cannot make: §fakeroot and Permission Virtualization → The openat protocol
- The filter must refuse other ABIs (`seccomp_data.arch`, the x32 bit), as the `ptrace` path does: §fakeroot and Permission Virtualization → "Reading a syscall as the kernel does"
- The Landlock backstop under `--root` and `--read-only`: opportunistic defense in depth, and one possible answer to the `memfd` interpreter race: §Security Model → Landlock backstop
- Syscall census: every known Linux syscall explicitly classified (intercepted, ALLOW, or version-gated ENOSYS), extending the passthrough table in `pkg/seccomp`; the filter's default action routes anything unclassified to the supervisor: §`--unknown-syscall` flag
- `--unknown-syscall` default becomes `enosys+log`, for the CLI and for the library zero value (`UnknownSyscallPolicy` ordering): §`--unknown-syscall` flag
- Gap logger (`pkg/gap`, still a stub): repeats of an unknown syscall are collapsed per process and syscall number, a process's entries are dropped when it exits, and gaps are emitted whatever `--log-level` says: §Log output, and `GapLogger` in §Minimal sketch
- `--kernel-version`, `KernelVersion`, and `uname()`'s answer for them, which the version gating is compiled against: §Kernel Version Virtualization
- `simulacra operator seccomp-profile` and the profile it prints (`pkg/seccomp/seccomp.json`), which later phases assume, and which simulacra applies to itself when unconfined: §CLI and library UX conventions
- The supervisor's capability drop after setup: §Security Model → Capability drop lifecycle
- `runtime.MaybeShim()` and `Config.PtraceBackend`, which the benchmark needs: §The Shim
- Guest `landlock_*` calls fail ENOSYS: §Security Model → Interception Set
- PID translation keeps working: `wait4`/`waitid`, signals, every PID-taking syscall, `clone` results, and credential messages rewrite arguments or results around the real syscall (as does robust-lock release on `execve` entry), which `FLAG_CONTINUE` passthrough cannot do.  Each needs a ptrace stop alongside unotify, or supervisor emulation; verify the former before relying on it.  The child-subreaper injection needs a ptrace stop too: §Virtual Process Model

**Seccomp terminology note:** Phase 5 uses `SECCOMP_RET_USER_NOTIF`, NOT `SCMP_ACT_TRACE`.  They are different: `SCMP_ACT_TRACE` generates a ptrace stop (still slow); `SECCOMP_RET_USER_NOTIF` uses the notifier fd (faster, decoupled from ptrace).  Phase 5 uses USER_NOTIF for intercepted syscalls and `SCMP_ACT_ALLOW` for passthrough.

**Not in this phase:** `SECCOMP_IOCTL_NOTIF_ADDFD` fd injection + `SECCOMP_ADDFD_FLAG_SEND` version gating (Phase 8 -- security-model work whose first real consumer is networking; the Phase 3 MemBackend fds stay on the process_vm slow path until then) and abstract Unix socket isolation (Phase 8 -- plain bind/connect name mangling with no unotify dependency).

**Test coverage targets:**

- Tier 2: every existing Tier 2 target (Phases 1–4) still passes under `--there-is-no-spoon`; performance benchmark (Phases 1–4 ptrace vs Phase 5 unotify) per §Performance benchmarking
- Syscall census completeness: a test fails when any known syscall number lacks a classification
- `pkg/gap`: the repeat window, its summary counts, and cleanup at process exit
- `pkg/kernel`: 100%
- Tier 2: `uname -r` and version-gated ENOSYS, the Landlock backstop, the filter's refusal of other ABIs, the new default policy, guest `landlock_*`
- Tier 3: the `--there-is-no-spoon` shim, whose re-exec path takes a built binary to test (TODO.md)
- CI backends: HostNative + UML 5.15

### Phase 6: Process environment

**Goal:** `simulacra run --user 0:0 bash` works interactively.

**Status:** begun: the UTS namespace (`--hostname`, `--uname-machine`, virtual `uname`, `sethostname` and `setdomainname`, `clone` and `unshare` with `CLONE_NEWUTS`), as built in DESIGN.md, "Hostname and domain name"; and the capability sets (`--cap-add`, `--cap-drop`, `capget`, `capset`, the bounding set of `prctl`), as built in DESIGN.md, "`--cap-add` / `--cap-drop` flags".  The checks ask the capabilities and not `EUID == 0`, and the sets change with the user IDs and an exec.  The bit that keeps the capabilities, the securebits, the ambient set and `--no-new-privileges` are built.  The synthetic `/proc` is begun: `/proc` is a mount of its own, the numbers in it are the guest's (`/proc/1`, `/proc/self`, the listing of tasks and of a task's threads, and a number that is no task of the guest's is ENOENT, the supervisor's among them), and the `status` and `stat` of a task say what the guest is (DESIGN.md, "As built (the tasks, `status` and `stat`)").  The files that say what the system is are the guest's too (`cmdline`, `filesystems`, and the host name and domain name of `sys/kernel`).  `mountinfo` and `mounts` are the simulation's mount table, the links of a task (`exe`, `cwd`, `root`, and the names of its descriptors) say what the guest sees, and its `ns/uts` and `ns/pid` have numbers of the simulation's, so that `setns` joins a UTS namespace by a descriptor of the link.  A terminal's foreground group and session, the group selectors of the priority calls, and the process group owners of `fcntl` are the guest's numbers (a shell's job control reads and sets them), so that an interactive `bash` in a terminal has job control, which is the goal of this phase: a test types at one (a job in the background, brought to the foreground, stopped by the terminal's stop key, put back in the background and ended), where before it said `no job control in background`.  The `stat` of a task that has one of the guest's terminals says which it is and the group in front of it, as `ps` reads them (`pts/N` and the `+` of the foreground group).  The paths that a container's `/proc` has read-only or covered are so (`sys`, `irq`, `bus` and `fs` are read-only mounts; `kcore`, `sysrq-trigger` and the others are not found), so that a supervisor that may write the host's kernel does not give a guest that.  `maps` and `smaps` name the files that a process has mapped as the guest does.  A child that has ended and has not been waited for is a zombie in `/proc`, as the kernel has it, until its parent waits.  Not yet: the rest of `/proc` (`ns/` of the kinds that a guest cannot make, `version`, `map_files/`), and `--pid=host`'s identity in `status`; `setns` into any other kind of namespace; file capabilities; and the rest of this list, of which a devpts instance of the simulation's own (`mount -t devpts`, `newinstance`, a counter of its own) is the largest: `/dev/pts` has the terminals that the guests hold of the host's, so that `openpty`, `script`, `ttyname` and `tty` work.

**Outer-seccomp caveat (vanilla `docker run`):** `sethostname`, `mount`, `umount`, `unshare`, and `setns` are blocked by Moby's default seccomp profile with ERRNO before USER_NOTIF fires.  Interactive bash works fine; bash scripts calling `hostname -b` or `mount` will fail in vanilla mode.  Requires `--security-opt seccomp=<(simulacra operator seccomp-profile)` or `--security-opt seccomp=unconfined` for full Phase 6 syscall coverage.

**Blocking decisions (must be settled before implementing this phase; each is tracked in TODO.md as its canonical open question):**

1. **Supervisor-owned wait protocol.**  Still needed, or does the Phase 1 translate-and-passthrough stand?

Implementation -- see DESIGN.md for full specification:

- `uname()`'s virtual hostname and `--uname-machine`: §Kernel Version Virtualization
- `clone(CLONE_NEWUTS)` / `unshare(CLONE_NEWUTS)` / `setns(fd, CLONE_NEWUTS)`: graduate Phase 6 per graduation table (§Security Model).  **Phase 6-specific:** implement minimal CLONE_NEWUTS flag-stripping (`regs.RDI &^= CLONE_NEWUTS` at clone() entry, resume PTRACE_SYSCALL) before Phase 9's generic CLONE_NEW* stripping exists.
- Module registry (`finit_module`/`init_module`): §Module System
- `capget()`/`capset()`, `--cap-add`, `--cap-drop`, and `--no-new-privileges`: §fakeroot and Permission Virtualization
- A file that the host user may not read (`/etc/shadow`, mode 000), which an in-memory tree cannot copy (the kernel's overlayfs copies with its own rights) and a directory layer opens as the host would: `useradd` and `passwd` run into it.  Whether it is root's to give, with the capabilities above, is what Phase 4 left for here (the `layers` program of the compat test lists it as `unreadable`)
- `reboot`, which is refused with EPERM, as are the module calls, `kexec_load`, `sethostname`, `setdomainname`, `vhangup` and the calls that set the clock, in every ABI, until it is intercepted (a privileged guest could use them on the host): §Security Model → Interception Set
- `inotify` virtualization and synthetic `fanotify`: §Security Model → Interception Set
- The rest of the synthetic `/proc` (`ns/` of the other kinds, `version`, `sys/net`, `net/`), a synthetic `/sys` with its static stubs, and the default `devpts` mount: §/proc Virtualization, §/sys and /dev Virtualization
- `prctl()`, `PR_SET_PDEATHSIG` delivery: §Virtual Process Model.  Note: Phase 1 records the setting and the kernel delivers it; Phase 6 takes over delivery only where the kernel's parent differs from the virtual one.
- Seccomp BPF rewriting (TSYNC flag stripping, KILL_THREAD rewrite, ERRNO→ALLOW downgrade): §Security Model
- Sessions/process groups (`setsid`, `setpgid`, `tcsetpgrp`): §Virtual Process Model
- Supervisor-owned `wait4`/`waitid` protocol (exit queues, blocking wakeups, option filtering), replacing the Phase 1 translate-and-passthrough, if still wanted (TODO.md): §Virtual Process Model
- Process group IDs virtualized wherever they appear: `kill`/`wait4`/`waitid` group targets, terminal ioctls, and `getpriority`/`setpriority` `PRIO_PGRP` with `ioprio_*` `IOPRIO_WHO_PGRP` and `fcntl` `F_SETOWN`/`F_SETOWN_EX` group owners (replacing the Phase 1 EPERM refusals): §Virtual Process Model
- `signalfd` sender PIDs (built for `read`; Phase 1 translates delivered signals and `rt_sigtimedwait`): §Virtual Process Model
- PTY allocation (per-devpts-instance counter, `posix_openpt`, routing via devpts mount scan): §/sys and /dev Virtualization
- `/proc/self/status`, `/proc/self/mountinfo`, `/proc/PID/maps` path-rewriting: §/proc Virtualization
- Until `/proc` is synthesized, exposing the host's inside a private root is not confinement: its magic links (`/proc/self/root`, and any process's `root`, `cwd`, and `fd`) lead back to the host.  Also owed here: `/proc/PID/exe` of other processes, `/proc/self/cwd` after a `chdir`, `cmdline` of a program run through a guest loader, and the host path in `AT_EXECFN`: §/proc Virtualization
- When a guest's own binds are served, keeping a bind over the supervisor's `/proc` or `/sys` refused to it (the operator's `--mount` there is the operator's, and is not refused): §Virtual Filesystem
- `/proc/self/cgroup` placeholder (built: `0::/`; full paths Phase 7): §Cgroup Virtualization.  cgroupV1HierarchyIDs canonical table MUST be consistent between `/proc/self/cgroup` and `/proc/self/mountinfo`.
- `gethostname()`/`sethostname()`: §Kernel Version Virtualization

**Test coverage targets:**

- `pkg/module`, `pkg/kernel`, `pkg/seccomp`, `pkg/proc`: 100%
- Tier 2: `id` (re-asserted from Phase 2, now including the virtual capability set), `modprobe overlay`, signal routing (virtual PID 1 SIGTERM immunity)
- Tier 2: the interactive `bash` of the goal, PTY allocation, sessions and process groups, a UTS namespace, `signalfd` senders, `/proc/1`
- CI backends: HostNative + UML 5.15 + UML 6.6

### Phase 7: Cgroup virtualization

**Goal:** dockerd starts without crashing on cgroup detection.

Implementation -- see DESIGN.md for full specification:

- Virtual cgroup tree (`CgroupNode`), `statfs` magic numbers, `/proc/self/cgroup`, `/proc/self/mountinfo` cgroup entries: §Cgroup Virtualization
- `lsmod`/`/sys/module/` from module registry: §Module System
- Resource limit enforcement via `prlimit(hostPID, ...)` in Phase 5+ (replaces PTRACE_SYSCALL injection): §Foundational Constraints
- `--cgroup-mode hybrid` and `/proc/cgroups`: §Cgroup Virtualization

**Default cgroup mode:** v2 always, regardless of host version, unless `--cgroup-mode v1` is explicit.

**Test coverage targets:**

- `pkg/cgroup`: 100%; simulate Moby's exact cgroup detection sequence in unit tests
- Tier 2: statfs responses, v1/v2 `/proc/self/cgroup` format, full Moby detection sequence, `lsmod`, resource limit enforcement
- CI backends: HostNative + UML 5.15 + UML 6.6

### Phase 8: Networking

**Goal:** `simulacra curl https://example.com` works.

Phase 8 additionally covers: `SECCOMP_ADDFD_FLAG_SEND` version gating + ADDFD fd injection (Phase 3's memfd fds get injected here instead of served via process_vm) and abstract Unix socket isolation (per-Simulation name mangling in the bind/connect handlers, `--abstract-sockets` policy).

**Phase 8 prerequisites:**

- Link endpoint fallback hierarchy: `AF_PACKET` (`pkg/net/link/afpacket`; requires `CAP_NET_RAW` in effective set) → TUN/TAP (requires `CAP_NET_ADMIN`; not in Docker's default capability set) → socket-proxy (`pkg/net/link/proxy`; no caps; TCP/UDP only -- ICMP and guest raw socket traffic has no external reach).  Phase 8 implements all three tiers.
- Alpine Linux (musl 1.2.5) does NOT use clone3 -- valid Phase 8 validation target.
- `NETLINK_SOCK_DIAG` (protocol 4) MUST be implemented in Phase 8 -- return `NLMSG_DONE` with `nlmsg_flags=NLM_F_MULTI`, `nlmsg_seq=request.nlmsg_seq`, `nlmsg_pid=0`.  Without this, runc/containerd's libnetwork hangs indefinitely.

Implementation -- see DESIGN.md for full specification:

- AF_PACKET outgoing-frame suppression (`PACKET_IGNORE_OUTGOING`, dedicated MAC): §Networking → Architecture overview
- gVisor netstack (`gvisor.dev/gvisor/pkg/tcpip`), fdbased link endpoint: §Networking → gVisor netstack
- Netlink server (`NETLINK_ROUTE`, `RTM_GETLINK/GETADDR/GETROUTE/NEWLINK/DELLINK`): §Networking → Netlink server
- Passthrough and supervisor-created fd injection (`SECCOMP_IOCTL_NOTIF_ADDFD`), incl. the `SECCOMP_ADDFD_FLAG_SEND` version gate (5.14+ required; two-step ADDFD+NOTIF_SEND fallback on 5.9–5.13) and MemBackend/memfd injection (replacing Phase 3's process_vm slow path): §Networking, §Security Model
- Descriptors received through `SCM_RIGHTS` enter the descriptor table with their virtual paths (until now paths relative to them fail EBADF, and their metadata and attributes are the host's): §Virtual Filesystem
- Abstract Unix socket isolation (per-Simulation name mangling in the bind/connect handlers, `--abstract-sockets` policy): §Security Model → Abstract Unix sockets
- Virtual interfaces (`dummy`, `veth`), `/sys/class/net/` virtualization: §Networking
- Non-Linux `PacketLink` (`pkg/net/link/translate` TCP/UDP passthrough): §Side Quests / Future Work → Platform portability layer

**Test coverage targets:**

- `pkg/net/netlink`: 100%; table-driven RTM_ message parsing and round-trips
- Tier 2: `ip addr show`, `curl https://example.com`, dummy interface creation, abstract-socket isolation under each `--abstract-sockets` policy
- Tier 2: each link backend, a descriptor received through `SCM_RIGHTS`, injection with and without `SECCOMP_ADDFD_FLAG_SEND`, `/sys/class/net`
- CI backends: HostNative + UML 5.15 + UML 6.6

### Phase 9: First dockerd run

**Goal:** `simulacra run dockerd` can pull an image and run a container.

**Phase 9 notes:**

- glibc-based images work under vanilla `docker run`; Alpine (musl) works without clone3 emulation.  runc 1.2+ CLONE_INTO_CGROUP requires clone3 emulation AND either `--security-opt seccomp=<(simulacra operator seccomp-profile)` or `seccomp=unconfined` (outer Moby seccomp returns ENOSYS for clone3 before USER_NOTIF fires under vanilla docker run).
- **Per-netNS socket dispatch required:** `socket()` handler must route by `Process.netNS` (root netNS → passthrough, nested netNS → gVisor).  See §Networking → Per-netNS socket dispatch.
- **Writable `/proc/sys/net`:** until then `/proc/sys` is a read-only mount (Phase 6, as in a container), so a guest cannot set what the host's kernel is; dockerd and the networking tools write the network parameters of their own namespace (`ip_forward`, the bridge and conntrack settings), which this phase serves as a virtual store that `/proc/sys/net/*` reads and writes per network namespace, and the rest of `/proc/sys` stays read-only (DESIGN.md, "/proc/sys/").

**Blocking decisions (must be settled before implementing this phase; each is tracked in TODO.md as its canonical open question):**

1. **Priority-inheritance futexes.**  Refused since Phase 1.  This is the first phase running large third-party workloads: decide whether they stay unsupported or how to support them.
2. **Nested `simulacra`.**  The Anomaly test runs it inside itself, which needs guest `ptrace` or a virtual seccomp notifier, and no phase delivers either.

Implementation -- see DESIGN.md for full specification:

- Unified iptables/nftables rule engine (`Rule`/`Match`/`Target` model): §Packet Filtering
- `NETLINK_NETFILTER` (nftables), legacy iptables `IPT_SO_*` frontend: §Packet Filtering
- `/dev/net/tun`, VXLAN virtual interface: §Networking
- Nested mount + network + PID namespaces (all required simultaneously for dockerd): §Virtual Process Model
- clone3 emulation (`clone_args *` → `clone()` + `CLONE_INTO_CGROUP` via `cgroup.procs` write): §Virtual Process Model.  BPF must route ALL clone3 to USER_NOTIF (cannot inspect flags via BPF -- `rdi` is a pointer, not flags).
- Block device stubs (`BLKGETSIZE64`, `BLKPBSZGET`, etc.): §Virtual Filesystem → Loop devices
- The guest's mount surface: `pivot_root`, `umount2`, bind, remount, move, and propagation, and mounting `proc`, `sysfs`, `devpts`, `cgroup`, `mqueue`, `devtmpfs`, and `overlay`: §Virtual Filesystem
- Cgroup namespaces, `setns` for the remaining namespace types, and LSM stubs with `SO_PEERSEC`: §Security Model
- File locking for virtual fds (keyed by virtual inode, not VirtualFD): §Security Model → Interception Set
- `getsockopt(SO_PEERCRED)`: done in ptrace mode, at the exit stop (`handlePeerCred`); the USER_NOTIF mode still needs a hostFD: §Security Model → Interception Set
- Virtual IPC namespaces: System V IPC and POSIX message queues are the host's until now: §Virtual Process Model
- The Anomaly test: added to CI (weekly schedule)

**Test coverage targets:**

- `pkg/net/filter`: 100%; exhaustive iptables/nftables rule matching tests
- Tier 2: each namespace type through `clone`, `unshare`, and `setns`, `clone3`, the mount operations, block device `ioctl`s, file locking, `SO_PEERCRED`, IPC isolation
- Tier 3 (binary): `docker pull alpine`, `docker run alpine echo hello`, `--cgroup-mode v1` on cgroupv2 host, The Anomaly test
- CI backends: HostNative + UML 6.6

### Phase 10: OCI runtime interface

**Goal:** `docker run --runtime simulacra ubuntu bash` works.

Phase 10 v1 uses a shell script (`contrib/oci-runtime/runc.sh`) for `create`/`start`/`state`/`kill`/`delete`.  State persisted to `$XDG_RUNTIME_DIR/simulacra/<id>/` (or `/run/simulacra/<id>/` fallback).  Graduate to Go when `exec` or production reliability is needed.

**`exec` deferred to daemon mode.**  The `Container` abstraction is interface-shaped for future daemon-mode exec without redesign.

**Blocking decisions (must be settled before implementing this phase; each is tracked in TODO.md as its canonical open question):**

1. **Shell script or Go.**  This entry plans a script; the longer design is a Go subcommand.

Implementation -- see DESIGN.md §OCI Runtime Interface, and §Pending Design Decisions → "OCI runtime interface implementation", for full specification:

- OCI `config.json` parsing (`github.com/opencontainers/runtime-spec/specs-go`)
- OCI state JSON (v1.2.0 §5.2): `ociVersion`, `id`, `status` (creating/created/running/stopped), `pid` (host TGID -- use `Process.hostTGID`, NOT virtualPID(1))
- State directory fallback: `$XDG_RUNTIME_DIR/simulacra/<id>/` → `/run/simulacra/<id>/` → `$TMPDIR/simulacra-<id>/`
- `runtimeArgs: ["oci-runtime"]` in Docker's `daemon.json`

**Test coverage targets:**

- `pkg/oci`: OCI config parsing, lifecycle transitions, state JSON format
- Tier 3: `docker run --runtime simulacra --rm alpine echo hello`, `docker run --user 1000:1000 alpine id`
- CI backends: HostNative + UML 6.6

### Phase 11: Plugin system

**Goal:** first external filesystem plugin (ext4) working; built-in plugins refactored to use the same interface.

**Blocking decisions (must be settled before implementing this phase; each is tracked in TODO.md as its canonical open question):**

1. **Exit statuses of processes the supervisor does not own.**  Plugin subprocesses are the first thing simulacra itself starts that the shared wait collector could reap out from under their owner.
2. **A TCP transport for plugins.**  This entry rules one out; the spec describes one.

Implementation -- see DESIGN.md §Plugin System for full specification:

- Plugin registry (priority system), subprocess and Unix socket transports, SCM_RIGHTS fd passing: §Plugin System → Plugin transport
- Feature detection handshake flags (`readonly-exempt`, `supports-writes`, etc.): §Plugin System → Plugin feature detection handshake
- A plugin that synthesizes file content declares whether it may be written (read-only by default): §fakeroot and Permission Virtualization → The openat protocol, "Synthesized file content"
- Plugin logging via injected `*slog.Logger` (built-in: direct slog; external: serialized over protocol socket)
- ext4 plugin via `go-diskfs` as first built-in external plugin example
- Loop devices: attaching one (`losetup`), which has no consumer before a plugin can mount what it attaches, and mounting it, which needs the first filesystem plugin: §Virtual Filesystem → Loop devices
- TCP transport explicitly NOT supported (fd passing is fundamental to the plugin model)
- The built-in plugins move to the same interface: §Plugin System

**Test coverage targets:**

- `pkg/plugin`: 100%; registry priority, handshake, capability dispatch, SCM_RIGHTS round-trip
- Tier 2: mount ext4 image, read/write files, plugin priority shadowing, loop device mounting, plugin logging

