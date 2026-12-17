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

### ~~Phase 0: Skeleton~~

`main.go` shimFlag guard + `shimMain` stub; `Simulation` struct sketch; 24 package stubs with build-tag backends (`linux`/`!linux`/`posix_trap`).  GitHub Actions CI with `go tool` deps, coverage, and `posix-trap` job.  See §CI/CD §Platform in DESIGN.md.

### ~~Phase 1: Basic ptrace interception~~

`pkg/ptrace`: three-goroutine `PTRACE_SYSCALL` supervisor (T_ptrace/waitCollect/B_pid); startup invariants (umask, `RLIMIT_NOFILE`); virtual PID table + VirtualFD table (inherited 0/1/2); `prctl(pdeathsig)`, signal routing, `clone` namespace rejection; cobra CLI; `posix_trap` ucontext64 skeleton.

**Deviation from spec:** `PTRACE_SYSEMU` for bootstrap then `PTRACE_SYSCALL` for passthrough fails on Linux 6.6 (`PTRACE_SYSCALL` from a `PTRACE_SYSEMU` stop does not execute the syscall; see `kernel/entry/common.c`).  Phase 1 uses `PTRACE_SYSCALL` throughout; intercepted syscalls redirect `ORIG_RAX` to `SYS_GETPID` at entry and rewrite `RAX` at exit.  Phase 5 switches to seccomp-unotify.

**Deviation from spec:** the guest's parent is its kernel parent, so the kernel does what the spec had the supervisor do.  `wait4`/`waitid` and single-target signals pass through with IDs translated (`pkg/ptrace/wait_linux.go`, `signals_linux.go`) instead of the supervisor-owned wait protocol and supervisor-sent signals; `SIGCHLD` and parent-death signals are not synthesized.  Orphans reach virtual PID 1 because it is made the kernel's child subreaper.

**Deviation from spec:** job control holds group-stops itself instead of using `PTRACE_SEIZE` with `PTRACE_LISTEN`, which DESIGN suggests.  Seizing needs the guest started stopped, which the Phase 5 shim provides, and the guest is started with `PTRACE_TRACEME` until then.  Without it the kernel ends a group-stop whenever the tracer resumes the task and does not wake a ptrace-stopped task for `SIGCONT`, so the supervisor leaves a group-stopped task stopped, and a poller (`pkg/ptrace/jobcontrol_linux.go`, every 20 ms, only while a task is held) resumes it once `/proc` shows a `SIGCONT` pending for it.  Any way of sending the signal works, at the cost of up to 20 ms of delay.

**Delivered:** per-thread virtual TIDs (including `CLONE_PARENT_SETTID`/`CLONE_CHILD_SETTID` words and `execve` from a non-leader thread); fork copies credentials and resource limits (shared only across `CLONE_THREAD`) and shares the fd table only under `CLONE_FILES`; PID translation for PID-taking syscalls (including the PIDs in `capget`/`capset` headers and `fcntl` owners and lock holders), process group and session IDs (named by the virtual PID of their leader, with the group the supervisor started in reading as the initial process's, as a container's init leads its own), signal sender PIDs, and `SCM_CREDENTIALS`; resource limits applied by the supervisor, with per-user ones virtual only; the initial process's exit ends the Simulation and gives its status; concurrent Simulations in one process through a shared wait collector; CLI `--env`, `--env-unset`, `--env-clear`, `--ulimit`, `--pid=host`.  The explicit passthrough table in `pkg/seccomp` exempts its entries from `--unknown-syscall` and seeds the Phase 5 census.  Syscalls from any ABI but the native 64-bit one, and `io_uring_setup`, fail ENOSYS; telling the ABIs apart made the minimum host kernel 5.3.

**Stopgaps, each with its successor:** `PRIO_USER` and `PRIO_PGRP` selectors (and the `ioprio` equivalents) fail EPERM until Phases 4 and 6, as do process group `fcntl` owners until Phase 6; priority-inheritance futexes fail ENOSYS pending a Phase 9 decision.  Host IDs still reach the guest through `SO_PEERCRED`, System V IPC (`shmctl`, `msgctl`, `semctl`), and the terminal's `TIOCGPGRP`/`TIOCSPGRP`/`TIOCGSID`, until Phase 6 (terminals and groups) and Phase 9 (sockets and IPC).  Robust mutexes work by swapping the host TID into held lock words just before the kernel releases them (`pkg/ptrace/robust_linux.go`).

**Known gaps, found by review:**
- A host PID is in guest memory for the instant between the kernel's write and the supervisor's rewrite (the `siginfo_t` of `waitid`, the credentials `recvmsg` returns, the `fcntl` lock and owner structures), visible to a sibling thread or a process sharing that memory.  The kernel can write only where the guest can, so a buffer the guest cannot see does not exist; `/proc` shows the same IDs (`/proc/self/status`) until Phase 6, so closing the window protects nothing before then.
- `posix_trap` is a skeleton: the `ucontext64` layout and register helpers (unit-tested against the C library's own), a `SIGILL` handler that does nothing, and a `runSim` that returns "not yet implemented"; `pkg/loader` is empty and no `PtraceEngine` exists, so its CI job only proves it compiles.
- The VirtualFD table holds the inherited descriptors 0, 1, and 2 and follows `clone` flags; nothing adds to it or reads it until Phase 2 tracks descriptors, so no guest-observable behaviour proves it.
- The watchdog sees only thread-group leaders, because other threads are not in the process table: a stalled thread's goroutine goes unnoticed.
- No test makes the tracer panic, so recovery to exit status 1 is untested; the watchdog's exit status 2 is covered by unit tests with injected timestamps only.
- `signalfd` reports host PIDs in `ssi_pid` (for `SIGCHLD`, and for signals sent with `kill`).  Telling a `signalfd` from any other descriptor takes the descriptor table to say so, which Phase 2 begins to have, and the rest waits for Phase 6.
- `timer_create` has the guest's thread ID in its `sigevent` replaced by the host's for the length of the call, so a sibling thread reading that memory then sees a host TID: the same window as `waitid`'s, and closed by the same Phase 6.
- `RunRegisteredFunc` workers, which run the test binary as the guest, call `Bootstrap` inside the guest, which sets umask 0 and raises `RLIMIT_NOFILE` there, so they do not see the startup umask and limit that every other guest does.  Test support only.

**Test coverage (the proof standard, added after review).**  Each row is unprovable by pass-through:

| Guest | Pass-through gives | Phase 1 gives | Test |
|---|---|---|---|
| `getpid` in the initial process, a forked child, a `vfork`ed one, and after `exec` | host PIDs | virtual PIDs (1, 2, ...) | `process_test.go`, `TestVforkThenExecIsSupervised`, `TestCGuest` |
| `clone(CLONE_UNTRACED)` | an unsupervised child with host PIDs | a supervised child | `TestCloneUntracedChildIsStillSupervised` |
| `getpgid`, `getsid`, `setpgid`, `setsid` | host group and session IDs | virtual ones | `TestProcessGroupAndSessionIDsAreVirtual` |
| `raise(SIGTRAP)`, `sigqueue`, `int3` | the signal | the signal | `TestSIGTRAPReachesTheGuest` |
| `SIGSTOP` and the terminal stop signals, then `SIGCONT` | a parent told "stopped" about a running process | a stopped process, then a continued one | `TestJobControlStopsAndContinuesAGuest` |
| `timer_create` with `SIGEV_THREAD` or `SIGEV_THREAD_ID` | EINVAL | the timer fires | `TestTimersSignalTheThreadsTheyName` |
| `umask`, and a file created with mode 0666 | 0000, a world-writable file | the startup umask | `TestGuestStartsWithTheStartupUmask` |
| the open-file limit | the raised million | the limit simulacra started with, enforced | `TestGuestSeesTheOpenFileLimitSimulacraStartedWith` |
| open `/proc/PID/mem` of the supervisor read-write | succeeds (where Yama is 0) | refused | `TestGuestCannotOpenTheSupervisorsMemory` |
| `clone` with a namespace flag, `unshare`, `setns`; a foreign ABI | the kernel's answer | ENOSYS, EINVAL, or EPERM | `namespaces_test.go`, `abi_test.go` |
| a cancelled simulation | guests that outlive it | none left, and no goroutines | `TestCancelledSimulationLeavesNothingBehind`, `teardown_test.go` in `pkg/ptrace` |
| `perf_event_open(pid -1)`, `madvise(MADV_HWPOISON)`, a hard-limit raise by a non-root guest | allowed on a privileged host | refused | `pkg/ptrace/hardening_test.go` |

**Entry/exit pairing invariant:** `PTRACE_EVENT_EXEC` must not clear `AwaitingPassthroughExit`.  The `execve` exit stop still arrives and must pair with its entry; clearing it swaps every later entry and exit stop on the thread.

### Phase 2: Residual + read-only VFS

**Goal:** every read the guest performs returns the *virtual* answer, not the host's -- `stat` under `--user 0:0` reports the ownership the supervisor recorded for a file the host owns as the supervisor's UID, `ls` omits whiteout-ed entries, `cat` of a root-only file as a non-root guest fails EACCES even though the real kernel would allow it, setuid binaries transition credentials, and `--root` confines resolution to the configured rootfs.  (A bare `ls -la /` is part of this but proves almost nothing on its own: pass-through answers it nearly correctly too.  The proof is the differential table below.)

"Read-only" means the *guest* cannot mutate the VFS in this phase -- not that the supervisor serves reads unmodified. What this phase builds is the read machinery that makes guest-visible reads *differ* from the unintercepted kernel: mount-table and overlay-union resolution, the Residual metadata overlay, whiteout/opaque suppression, the synthetic `/dev`, fakeroot permission enforcement, and `--root` isolation. The Residual database itself ships complete in this phase, write path included (Load/Save/atomic persist/flock/version validation, unit-covered); what Phase 4 defers is guest-syscall-driven mutation (`chmod`/`chown`/`unlink`/`rename` writing into the Residual, COW of file content on write-opens), not the database.

The fakeroot read-side (fake UID/GID) lands here rather than in its own phase because it is unprovable in isolation: `id` returning 0 is a register rewrite, and fake credentials only become observable -- hence testable -- where something *consults* them, which is the stat overlay and the permission checks above.  The dependency is one-way (the VFS read path consumes credentials; credentials never consult the VFS), so this is layering, not entanglement; the write side (setuid family, chown/chmod permission rules) stays in Phase 4.

**Blocking decisions (must be settled before implementing this phase; each is tracked in TODO.md as its canonical open question):**

1. **Residual file mutated, corrupted, or version-bumped mid-run.**  The Residual database ships complete in this phase (Load/Save, atomic persist, best-effort `flock`, version validation with hard refusal), but the spec currently only defines *load-time* behavior: refuse to load a file whose `"version"` is not 1, hard error.  Undecided: what a mount point serves when the on-disk `.simulacra-residual.json` changes under a live simulation -- newer version written by a newer simulacra, external modification, or corruption mid-write.  Candidate answers: serve from the in-memory copy loaded at startup (stale but consistent); fail the mount; reload-and-refuse.  This is a blocker for `pkg/vfs/inode` behavior, and the test-coverage targets below ("version refusal, corrupt JSON" failure paths) cannot be written until it is answered.
2. **`encoding/json/v2` and the Residual forward-compat calculus.**  The §Residual spec in DESIGN is written on top of stdlib `encoding/json`'s specific behaviors: the two-pass `map[string]json.RawMessage` parse exists because the stdlib cannot unmarshal the heterogeneous version/path-key object; the custom marshaling exists for deterministic key order (`"version"` first, path keys ascending); and the strict forward-compat rules (hard version refusal; no silent re-save of a newer file) exist to compensate for the stdlib *silently dropping unknown fields*.  If `encoding/json/v2` changes any of those premises -- especially its unknown-field handling -- the compatibility rules and the scope of the custom-marshal requirement change with it.  Note the key-ordering requirement stands independently of library choice (reproducible diffs, `jq --sort-keys` compatibility), so the decision is "how much custom marshaling", not "whether".  Decide the library before `InodeMeta`/`ResidualRecord` marshaling is written.
3. **"Permissive" mode and the shape of the permission-check layer.**  This phase implements the fakeroot read-side permission checks: open-time permission checking (mode/uid/gid from the Residual, virtual UID 0 bypass) and stat overlaying.  An open TODO question asks what an opt-in per-simulation "permissive" mode would look like where UID escalation works and EPERM checks are bypassed.  The plugin angle (permissive mode *as a plugin*, synthetic `sudo`) is Phase 11, but the *hook shape* is a Phase 2 decision: a single permission-enforcement point (where a per-sim flag can short-circuit) or checks scattered per-handler.  The scattered layout is cheaper per-handler but makes a global bypass invasive to retrofit; decide before the check layer is frozen.
4. **Sub-hierarchy of a mount (design note only).**  An open TODO question (a sub-bullet of the FUSE sub-hierarchy flag, which carries no phase prefix) asks for a generic way to expose only a subdirectory of a given mount at run time (e.g., a plugin-backed mount rooted at a subpath).  The `Mount` type and the resolution order (longest-prefix-match, newest-entry-wins stacking) land in this phase.  If mounts may need a "rooted at subpath" notion later, the field should exist in the `Mount` type now -- retrofitting it into resolution is more invasive than adding it up front.  A design note on `Mount` suffices; no full spec in this phase.
5. **Content synthesis in the VFS (design note only).**  An open TODO question asks for a flag that shims `/etc/passwd` additions directly (format TBD, `nss_wrapper`-style; the feature itself lands Phase 4+), and its Phase 2 sub-bullet raises the VFS design consequence: this phase's read machinery synthesizes *metadata* (the Residual stat overlay) while *content* passes through to real host files.  Serving a file whose content is synthesized -- completely, or partially transformed from an underlying file -- is a new capability the Phase 2 VFS design must anticipate: decide whether synthetic content is expressible in this phase's types (e.g., a content-provider notion alongside the metadata overlay) or cleanly layered on top later.  Companion questions tracked in the TODO item: expected behavior when a synthesized file is opened for write (does the write get blocked? what gets persisted?), and if a plugin provides the content, whether the plugin decides writability and persistence.  A design note suffices; no `/etc/passwd` deliverable in this phase.

**Proof standard: pass-through differentiation.** Every Tier 2 target below must produce a different, correctly virtualized result than the same command run unintercepted -- at least one test per mechanism, so a regression that silently reverts a mechanism to pass-through fails the suite rather than hiding in it:

Implementation -- see DESIGN.md for full specification:

- Residual database (`pkg/vfs/inode`): `InodeMeta`/`FilePermBits`/`ResidualRecord`; format version 1 (two-pass parse, version validation with hard refusal of other versions, custom marshaling with `version` first then path keys in ascending byte order); atomic write (temp+fsync+rename); best-effort `flock` around read-modify-write; whiteout/opaque records; xattr records (nil value = whiteout): §fakeroot and Permission Virtualization → The Residual
- DirBackend (`pkg/vfs/upper`): `os.Root`-confined host-directory access (Lstat, ReadDir, Readlink, Mkdir, Unlink, Rename, Symlink, mknod-as-regular-file); the COW primitive (temp+rename) lives here because open-with-write-flags against a lower-only file already needs it: §Virtual Filesystem → Overlay filesystem
- VFS core (`pkg/vfs`): mount table (longest-prefix-match, newest-entry-wins stacking), layer-1 unconditional synthetic mounts (synthetic `/dev` with `*devfsState`; `/proc`, `/sys`, `/sys/fs/cgroup` are reserved and pass through to the real kernel until Phases 6/7 implement their synthetic handlers), full resolution order, symlink resolution (40 hops, ELOOP, `..` capped at the virtual root), `getdents64` merge (upper/lower, whiteout/opaque suppression, mount-point name injection, `d_off` semantics), virtual inode numbers (real host `ino` for layer files; `SyntheticInoBase` sequential for synthetic entries), `.simulacra-residual.json` hidden at every overlay root (ENOENT on read, EACCES on create): §Virtual Filesystem
- fakeroot read-side: `SharedCreds` (RUID/EUID/SUID, RGID/EGID/SGID, FsUID/FsGID) + `virtualGroups`; `Config.SupplementaryGroups` wired in; `getuid`/`geteuid`/`getgid`/`getegid`/`getresuid`/`getresgid`/`getgroups` intercepted; VFS permission checking on open (mode/uid/gid from the Residual, virtual UID 0 bypasses); stat overlaying (Residual UID/GID/Mode, device-node `S_IFMT` from `DevType`); exec-time SUID/SGID transitions (apply the target's virtual mode bits from the Residual to `SharedCreds` at `PTRACE_EVENT_EXEC`; Phase 1 skips this -- no Residual exists yet, which is why `sudo` cannot work before this phase): §fakeroot and Permission Virtualization
- ptrace VFS handlers: `openat`/`openat2`/`creat` (the openat path-mangling protocol: resolve → compute real host path → write into the guest's path buffer → passthrough → restore the original buffer at the exit stop → record the passthrough VirtualFD), `getdents64` (+ legacy `getdents` 78), `newfstatat`/`statx`/`fstat`/`fstatat` (synthesized `struct stat`, Residual overlaid), `readlink`/`readlinkat`: §fakeroot and Permission Virtualization → The openat protocol

**Test coverage targets:**

- `pkg/vfs/inode`, `pkg/vfs/upper`, and `pkg/vfs` (implemented surface): 100%, including the full Residual write cycle (Set → Save → reload-from-disk → verify) and failure paths (version refusal, corrupt JSON, atomic-rename failure); 30+ table-driven path-resolution cases
- Tier 2, pass-through-differential (each row is unprovable by pass-through):

  | Guest command | Setup | Pass-through would give | Phase 2 must give |
  |---|---|---|---|
  | `stat /x` | pre-seeded Residual `{uid:0, gid:0, mode:"0640"}` over a host file owned by the supervisor's real UID | real host metadata | overlaid virtual uid/gid/mode |
  | `ls /` | pre-seeded `"/hidden": {"whiteout": true}` | lists `hidden` | does not list it; `stat /hidden` → ENOENT |
  | `cat /shadow` as `--user 1000:1000` | Residual says uid 500 mode 0600; **real file readable by the supervisor's real UID** | succeeds (kernel allows) | EACCES from the supervisor |
  | `ls -la /dev` | `--root <dir>` whose rootfs has no `/dev` | ENOENT | synthetic devfs with correct modes/majors/minors |
  | `ls /` | `--overlay` with an upper shadowing a lower entry | one layer only | merged union, upper wins |
  | `id` | host UID 1000, `--user 0:0` | 1000 | 0, with supplementary groups |
  | run a setuid binary | Residual `mode:"4755", uid:0` on a file whose *real* mode is 0755 | no transition (kernel sees 0755); euid stays 1000 | virtual SUID transition at execve; euid 0 (`sudo`/`su` work) |
  | `ls /` | overlay configured | shows `/.simulacra-residual.json` | hides it (ENOENT on read, EACCES on create) |

- Plus the plain read-path smoke: `ls -la /`, `stat /`, `cat` of an overlay file
- CI backends: HostNative

### Phase 3: MemBackend + tmpfs mounts

**Goal:** `simulacra run --in-memory sh -c 'echo hi > /out; cat /out'` round-trips entirely in RAM -- reads still fall through to the host lower, and nothing is written to host disk.

Implementation -- see DESIGN.md for full specification:

- MemFile: anonymous kernel-backed files (`memfd_create` on Linux; platform variants per §Side Quests / Future Work → Platform portability layer) -- never Go byte slices, so `mmap`/`ftruncate` work from day one: §Virtual Filesystem → Overlay filesystem
- MemBackend: in-memory inode tree (directory entries + file data + metadata; no Residual file -- metadata lives in the inode table), in-memory stat/getdents/mkdir, exact `size=` enforcement via supervisor byte counter
- tmpfs mount type: `--tmpfs` and `--in-memory` (topmost writable tmpfs at `dst=/`), plus guest-issued `mount("tmpfs", ...)`; tier selection (tier 1: `CAP_SYS_ADMIN` cap-check + real-tmpfs probe, mount management with `umount2(MNT_DETACH)` cleanup; tier 2: host directory on `TMPFS_MAGIC`, skipped when `size=` is set; tier 3: MemBackend, always available); `ramfs` aliased to tmpfs: §Virtual Filesystem → Overlay filesystem
- Supervisor-held fd data-I/O service (the slow path): `read`/`write`/`pread`/`pwrite`/`ftruncate`/`lseek` on supervisor-held memfd VirtualFDs via `process_vm_readv`/`process_vm_writev` -- the first data-I/O path in the supervisor; Phase 5's unotify fast path will replace it with `SECCOMP_IOCTL_NOTIF_ADDFD` injection against the *same* handlers, which is why the slow path lands first and is proven identical under both frontends
- `O_TMPFILE` (memfd fallback for in-memory targets): §fakeroot and Permission Virtualization → The Residual

**Test coverage targets:**

- MemBackend + tier selection: 100% on implemented surface
- Tier 2: in-memory write/read round-trip, read fallthrough to host lower, ephemeral proof (host disk untouched after run), forced-backend subtests for the mem access paths
- CI backends: HostNative

### Phase 4: Writable VFS + fakeroot writes

**Goal:** `simulacra run --user 0:0 sh -c 'touch /x; ls -la /x'` -- guest writes land in the upper layer with correct fake ownership, and fakeroot's permission rules (not the supervisor's real UID) decide who may write what.

Implementation -- see DESIGN.md for full specification:

- COW on write: atomic (temp+rename), dedup lock keyed by the lower-layer `(dev, ino)`, virtual inode-number stability (real `ino` from `fstat`; changes on COW, matching overlayfs): §Virtual Filesystem → Overlay filesystem
- `mkdirat`/`rmdir`, `unlinkat` (whiteout created in the upper Residual for cross-layer deletes), `rename`/`renameat` (file renames COW + rename -- never EXDEV; directory renames across layers return EXDEV in this phase, recursive tree COW is Phase 11+ work), `symlinkat`, `mknod` (regular file + Residual device record; nodes under `/dev/` route to `devfsState`), `truncate` (path-mangling): §Virtual Filesystem
- Identity in messages and selectors: UID/GID in `SCM_CREDENTIALS` (Phase 1 translates only the PID); `getpriority`/`setpriority` `PRIO_USER` and `ioprio_get`/`ioprio_set` `IOPRIO_WHO_USER` select over virtual processes by virtual real UID, replacing the Phase 1 EPERM refusal
- `chmod`/`fchmod` + `chown`/`lchown`/`fchown`: the full Linux two-check rules (preliminary `CAP_FOWNER` ownership check, secondary `CAP_CHOWN`/group-membership check, GID-only changes to the caller's own groups), chown-vs-lchown Residual key distinction (symlink itself vs resolved target), whole-record copy-up on metadata write: §fakeroot and Permission Virtualization
- Residual writes on creation: attempt real-FS metadata writes first (always chmod; lchown only with the capability), record a Residual entry only for fields that still diverge -- a stale Residual entry is worse than none: §fakeroot and Permission Virtualization → The Residual
- xattr set/get/list/remove (Residual-authoritative; namespace-specific write-through policy; `security.*` never falls through): §fakeroot and Permission Virtualization
- setuid family: `setuid`/`setgid`/`setreuid`/`setregid`/`setresuid`/`setresgid` (virtual state transitions with the Linux euid/suid rules; no real-UID change ever), `umask` (virtual umask applied at creation): §fakeroot and Permission Virtualization

**Test coverage targets:**

- `pkg/vfs` (implemented surface, incl. COW + Residual write paths): 100%
- Tier 2: `touch` + `stat` in the overlay (ownership correct under `--user 0:0`), cross-layer file rename, `rm` of a lower-only file (whiteout), opaque directory, `chown` by non-owner → EPERM, `chmod` by non-owner → EPERM, xattr round-trip incl. `security.capability`, `setresuid` drop and re-`id`
- Tier 2: `setpriority(PRIO_USER)` changes guest processes of that virtual UID and nothing else
- CI backends: HostNative; add UML 5.15 at end of phase.  The Phase 1 robust-mutex test must pass there: releasing a SIGKILLed owner's locks relies on an exit stop that `ptrace` does not promise

### Phase 5: Interception v2 (seccomp-unotify)

**Goal:** `simulacra run --there-is-no-spoon ls -la /` behaves identically to Phase 4, faster -- USER_NOTIF passthrough replaces per-syscall `PTRACE_SYSCALL` stops.

**Blocking decisions (must be settled before implementing this phase; each is tracked in TODO.md as its canonical open question):**

1. **Guest seccomp filters.**  This phase installs the supervisor's own filter, so what happens to a guest's must be settled.
2. **Host kernel version check.**  The spec's startup check conflicts with the rule against version-comparing the host kernel, and this phase raises the minimum kernel.

Implementation -- see DESIGN.md for full specification:

- `--there-is-no-spoon` shim (re-exec, filter install before execve, bootstrap window; the `shimFlag`/`shimMain` stub already exists in `main.go`): §The Shim → Phase 5 shim sequence
- seccomp-unotify fast path (BPF classification USER_NOTIF/ALLOW, notifier loop, `PTRACE_O_TRACESECCOMP`): §The Shim, §Security Model
- The filter must refuse other ABIs (`seccomp_data.arch`, the x32 bit), as the `ptrace` path does: §fakeroot and Permission Virtualization → "Reading a syscall as the kernel does"
- Syscall census: every known Linux syscall explicitly classified (intercepted, ALLOW, or version-gated ENOSYS), extending the passthrough table in `pkg/seccomp`; the filter's default action routes anything unclassified to the supervisor: §`--unknown-syscall` flag
- `--unknown-syscall` default becomes `enosys+log`, for the CLI and for the library zero value (`UnknownSyscallPolicy` ordering): §`--unknown-syscall` flag
- Gap logger (`pkg/gap`, still a stub): repeats of an unknown syscall are collapsed per process and syscall number, a process's entries are dropped when it exits, and gaps are emitted whatever `--log-level` says: §Log output, and `GapLogger` in §Minimal sketch
- PID translation keeps working: `wait4`/`waitid`, signals, every PID-taking syscall, `clone` results, and credential messages rewrite arguments or results around the real syscall (as does robust-lock release on `execve` entry), which `FLAG_CONTINUE` passthrough cannot do.  Each needs a ptrace stop alongside unotify, or supervisor emulation; verify the former before relying on it.  The child-subreaper injection needs a ptrace stop too: §Virtual Process Model

**Seccomp terminology note:** Phase 5 uses `SECCOMP_RET_USER_NOTIF`, NOT `SCMP_ACT_TRACE`.  They are different: `SCMP_ACT_TRACE` generates a ptrace stop (still slow); `SECCOMP_RET_USER_NOTIF` uses the notifier fd (faster, decoupled from ptrace).  Phase 5 uses USER_NOTIF for intercepted syscalls and `SCMP_ACT_ALLOW` for passthrough.

**Not in this phase:** `SECCOMP_IOCTL_NOTIF_ADDFD` fd injection + `SECCOMP_ADDFD_FLAG_SEND` version gating (Phase 8 -- security-model work whose first real consumer is networking; the Phase 3 MemBackend fds stay on the process_vm slow path until then) and abstract Unix socket isolation (Phase 8 -- plain bind/connect name mangling with no unotify dependency).

**Test coverage targets:**

- Tier 2: every existing Tier 2 target (Phases 1–4) still passes under `--there-is-no-spoon`; performance benchmark (Phases 1–4 ptrace vs Phase 5 unotify) per §Performance benchmarking
- Syscall census completeness: a test fails when any known syscall number lacks a classification
- `pkg/gap`: the repeat window, its summary counts, and cleanup at process exit
- CI backends: HostNative + UML 5.15

### Phase 6: Process environment

**Goal:** `simulacra run --user 0:0 bash` works interactively.

**Outer-seccomp caveat (vanilla `docker run`):** `sethostname`, `mount`, `umount`, `unshare`, and `setns` are blocked by Moby's default seccomp profile with ERRNO before USER_NOTIF fires.  Interactive bash works fine; bash scripts calling `hostname -b` or `mount` will fail in vanilla mode.  Requires `--security-opt seccomp=<(simulacra operator seccomp-profile)` or `--security-opt seccomp=unconfined` for full Phase 6 syscall coverage.

**Blocking decisions (must be settled before implementing this phase; each is tracked in TODO.md as its canonical open question):**

1. **Supervisor-owned wait protocol.**  Still needed, or does the Phase 1 translate-and-passthrough stand?

Implementation -- see DESIGN.md for full specification:

- `uname()`, virtual kernel version, hostname: §Kernel Version Virtualization
- `clone(CLONE_NEWUTS)` / `unshare(CLONE_NEWUTS)` / `setns(fd, CLONE_NEWUTS)`: graduate Phase 6 per graduation table (§Virtual Process Model).  **Phase 6-specific:** implement minimal CLONE_NEWUTS flag-stripping (`regs.RDI &^= CLONE_NEWUTS` at clone() entry, resume PTRACE_SYSCALL) before Phase 9's generic CLONE_NEW* stripping exists.
- Module registry (`finit_module`/`init_module`): §Module System
- `capget()`/`capset()`: §fakeroot and Permission Virtualization
- `prctl()`, `PR_SET_PDEATHSIG` delivery: §Virtual Process Model.  Note: Phase 1 records the setting and the kernel delivers it; Phase 6 takes over delivery only where the kernel's parent differs from the virtual one.
- Seccomp BPF rewriting (TSYNC flag stripping, KILL_THREAD rewrite, ERRNO→ALLOW downgrade): §Security Model
- Sessions/process groups (`setsid`, `setpgid`, `tcsetpgrp`): §Virtual Process Model
- Supervisor-owned `wait4`/`waitid` protocol (exit queues, blocking wakeups, option filtering), replacing the Phase 1 translate-and-passthrough, if still wanted (TODO.md): §Virtual Process Model
- Process group IDs virtualized wherever they appear: `kill`/`wait4`/`waitid` group targets, terminal ioctls, and `getpriority`/`setpriority` `PRIO_PGRP` with `ioprio_*` `IOPRIO_WHO_PGRP` and `fcntl` `F_SETOWN`/`F_SETOWN_EX` group owners (replacing the Phase 1 EPERM refusals): §Virtual Process Model
- `signalfd` sender PIDs (Phase 1 translates delivered signals and `rt_sigtimedwait`): §Virtual Process Model
- PTY allocation (per-devpts-instance counter, `posix_openpt`, routing via devpts mount scan): §/sys and /dev Virtualization
- `/proc/self/status`, `/proc/self/mountinfo`, `/proc/PID/maps` path-rewriting: §/proc Virtualization
- `/proc/self/cgroup` placeholder (Phase 6: return minimal cgroup stub; full paths Phase 7): §Cgroup Virtualization.  cgroupV1HierarchyIDs canonical table MUST be consistent between `/proc/self/cgroup` and `/proc/self/mountinfo`.
- `gethostname()`/`sethostname()`: §Kernel Version Virtualization

**Test coverage targets:**

- `pkg/module`, `pkg/kernel`, `pkg/seccomp`, `pkg/proc`: 100%
- Tier 2: `id` (re-asserted from Phase 2, now including the virtual capability set), `uname -r`, `modprobe overlay`, signal routing (virtual PID 1 SIGTERM immunity)
- CI backends: HostNative + UML 5.15 + UML 6.6

### Phase 7: Cgroup virtualization

**Goal:** dockerd starts without crashing on cgroup detection.

Implementation -- see DESIGN.md for full specification:

- Virtual cgroup tree (`CgroupNode`), `statfs` magic numbers, `/proc/self/cgroup`, `/proc/self/mountinfo` cgroup entries: §Cgroup Virtualization
- `lsmod`/`/sys/module/` from module registry: §Module System
- Resource limit enforcement via `prlimit(hostPID, ...)` in Phase 5+ (replaces PTRACE_SYSCALL injection): §Foundational Constraints

**Default cgroup mode:** v2 always, regardless of host version, unless `--cgroup-mode v1` is explicit.

**Test coverage targets:**

- `pkg/cgroup`: 100%; simulate Moby's exact cgroup detection sequence in unit tests
- Tier 2: statfs responses, v1/v2 `/proc/self/cgroup` format, full Moby detection sequence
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
- Abstract Unix socket isolation (per-Simulation name mangling in the bind/connect handlers, `--abstract-sockets` policy): §Security Model → Abstract Unix sockets
- Virtual interfaces (`dummy`, `veth`), `/sys/class/net/` virtualization: §Networking
- Non-Linux `PacketLink` (`pkg/net/link/translate` TCP/UDP passthrough): §Side Quests / Future Work → Platform portability layer

**Test coverage targets:**

- `pkg/net/netlink`: 100%; table-driven RTM_ message parsing and round-trips
- Tier 2: `ip addr show`, `curl https://example.com`, dummy interface creation, abstract-socket isolation under each `--abstract-sockets` policy
- CI backends: HostNative + UML 5.15 + UML 6.6

### Phase 9: First dockerd run

**Goal:** `simulacra run dockerd` can pull an image and run a container.

**Phase 9 notes:**

- glibc-based images work under vanilla `docker run`; Alpine (musl) works without clone3 emulation.  runc 1.2+ CLONE_INTO_CGROUP requires clone3 emulation AND either `--security-opt seccomp=<(simulacra operator seccomp-profile)` or `seccomp=unconfined` (outer Moby seccomp returns ENOSYS for clone3 before USER_NOTIF fires under vanilla docker run).
- **Per-netNS socket dispatch required:** `socket()` handler must route by `Process.netNS` (root netNS → passthrough, nested netNS → gVisor).  See §Networking → Per-netNS socket dispatch.

**Blocking decisions (must be settled before implementing this phase; each is tracked in TODO.md as its canonical open question):**

1. **Priority-inheritance futexes.**  Refused since Phase 1.  This is the first phase running large third-party workloads: decide whether they stay unsupported or how to support them.

Implementation -- see DESIGN.md for full specification:

- Unified iptables/nftables rule engine (`Rule`/`Match`/`Target` model): §Packet Filtering
- `NETLINK_NETFILTER` (nftables), legacy iptables `IPT_SO_*` frontend: §Packet Filtering
- `/dev/net/tun`, VXLAN virtual interface: §Networking
- Nested mount + network + PID namespaces (all required simultaneously for dockerd): §Virtual Process Model
- clone3 emulation (`clone_args *` → `clone()` + `CLONE_INTO_CGROUP` via `cgroup.procs` write): §Virtual Process Model.  BPF must route ALL clone3 to USER_NOTIF (cannot inspect flags via BPF -- `rdi` is a pointer, not flags).
- Block device stubs (`BLKGETSIZE64`, `BLKPBSZGET`, etc.): §/sys and /dev Virtualization
- File locking for virtual fds (keyed by virtual inode, not VirtualFD): §Virtual Filesystem
- `getsockopt(SO_PEERCRED)`: §Networking
- The Anomaly test: added to CI (weekly schedule)

**Test coverage targets:**

- `pkg/net/filter`: 100%; exhaustive iptables/nftables rule matching tests
- Tier 3 (binary): `docker pull alpine`, `docker run alpine echo hello`, `--cgroup-mode v1` on cgroupv2 host, The Anomaly test
- CI backends: HostNative + UML 6.6

### Phase 10: OCI runtime interface

**Goal:** `docker run --runtime simulacra ubuntu bash` works.

Phase 10 v1 uses a shell script (`contrib/oci-runtime/runc.sh`) for `create`/`start`/`state`/`kill`/`delete`.  State persisted to `$XDG_RUNTIME_DIR/simulacra/<id>/` (or `/run/simulacra/<id>/` fallback).  Graduate to Go when `exec` or production reliability is needed.

**`exec` deferred to daemon mode.**  The `Container` abstraction is interface-shaped for future daemon-mode exec without redesign.

Implementation -- see DESIGN.md §OCI Runtime Interface for full specification:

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

Implementation -- see DESIGN.md §Plugin System for full specification:

- Plugin registry (priority system), subprocess and Unix socket transports, SCM_RIGHTS fd passing: §Plugin System → Plugin transport
- Feature detection handshake flags (`readonly-exempt`, `supports-writes`, etc.): §Plugin System → Plugin feature detection handshake
- Plugin logging via injected `*slog.Logger` (built-in: direct slog; external: serialized over protocol socket)
- ext4 plugin via `go-diskfs` as first built-in external plugin example
- Loop device mounting (attaching landed in Phase 4's `mknod`/device-record work; mounting an attached loop device requires the first filesystem plugin): §Virtual Filesystem → Loop devices
- TCP transport explicitly NOT supported (fd passing is fundamental to the plugin model)

**Test coverage targets:**

- `pkg/plugin`: 100%; registry priority, handshake, capability dispatch, SCM_RIGHTS round-trip
- Tier 2: mount ext4 image, read/write files, plugin priority shadowing

**Note on `--there-is-no-spoon` (Tier 3):** the shim re-exec path requires binary-level testing and is explicitly excluded from Tier 2 coverage.  Tested via Tier 3 only.
