<!-- remove from file when complete; keep a double space between TODO entries so they're more readable / digestible unless two entries are tightly related (then their whitespace can be tight) -->
<!-- sub-bullets (2-space indent, `-`, cuddled -- no blank line between parent and sub-bullets, nor between sibling sub-bullets) are for related side notes subordinate to the main item but distinct enough to stand alone -- use a semicolon continuation for the same thought, a sub-bullet for a related angle, and a new top-level entry for a separate concern; sub-sub-bullets are fine too -->

<!-- every top-level bullet (and any sub-bullet belonging to a *different* phase) is prefixed "(Phase N)" / "(Phase N, M)" / "(Phase N+)" if the phase is known; the prefix is the locating mechanism, so a bullet only cross-references PHASES.md or DESIGN.md when those files carry their own notes -->

- (Phase 5) guest `seccomp()` / `PR_SET_SECCOMP`: DESIGN §Interception Set says to fake success without installing anything, but its reason is `PTRACE_SYSEMU` and Phase 1 uses `PTRACE_SYSCALL`; today they pass through, so with `no_new_privs` a guest filter really applies -- fake it per the spec, keep passthrough, or something else?
  - a real guest filter also judges the supervisor's own rewrites (intercepted calls become `getpid`)
  - see PHASES.md, Phase 5 → "Blocking decisions"

- (Phase 5) DESIGN §--kernel-version says to check the host kernel version with `uname()` at startup and exit 125 below the minimum, but AGENTS.md says never to version-compare the host kernel -- drop the check, or carve out an exception?
  - see PHASES.md, Phase 5 → "Blocking decisions"

- (Phase 9) priority-inheritance futexes fail ENOSYS outside `--pid=host` (so `pthread_mutex_init` returns ENOTSUP for `PTHREAD_PRIO_INHERIT`), because the kernel reads thread IDs from a contended lock word and guests hold virtual ones -- leave them unsupported, or support them: a real PID namespace where permitted, so that virtual and kernel TIDs agree, or emulation without real priority inheritance?
  - see PHASES.md, Phase 9 → "Blocking decisions"

- (Phase 11) the shared wait collector uses `wait4(-1)`, so while a simulation runs it can consume the exit status of a child it does not own (an embedding program's `exec.Cmd`, later a plugin subprocess), whose owner then gets ECHILD -- document this as a constraint on library users, hand such statuses back, or restructure to wait only on tracees?
  - see PHASES.md, Phase 11 → "Blocking decisions"

- (Phase 6) `--color` is specified in DESIGN but not implemented, and nothing simulacra prints is colored yet -- add it, or drop it from DESIGN?

- (Phase 6) is the supervisor-owned `wait4`/`waitid` protocol still needed, now that waiting passes through and orphans reach virtual PID 1 by way of the kernel's child subreaper?
  - (Phase 9) nested PID namespaces need their own init to adopt orphans; the same subreaper mechanism may cover that
  - see PHASES.md, Phase 6 → "Blocking decisions"

- (Phase 6) we document and emulate PID1 semantics -- maybe instead of encouraging tools like tini and dumb-init we should have a flag for disabling PID1 semantics?
  - separately, this is interesting when simulacra itself is PID1 because it can capture and forward *more* signals to the simulation

- (Phase 6) while simulacra is in its terminal's foreground with the guest, it does not pass on `SIGINT`, `SIGQUIT` or `SIGWINCH`, because the terminal has sent the guest its own copy and the two cannot be told apart, so a `kill -INT` aimed at simulacra alone is lost then -- accept that, pass every copy on (Ctrl-C arrives twice, some of the time), or give the guest its own process group or terminal?

- (Phase 11) given the key to env var mapping for plugins, we should probably reject any ambiguous duplicates the same way we reject exact duplicates

- (Phase 3) best-effort size quotas for `type=bind` mounts (tmpfs already has `size=`)? is the complexity worth it?

- (Phase 1) the `pkg/integration/process` package hangs about once in fifty full runs (`TestBroadcastKill`, once; a 600-second hang before that; run alone, it did not in 150 runs), with every supervisor goroutine idle and one `runBPid` for host PID 0, which only `handleForkClone` can make, from a fork event whose message was 0.  A task that is killed in the stop of a fork event goes on to its exit event, whose message is its exit status (0 for a group that exits, 9 for a kill), which `handleForkClone` took for the ID of a new task; a guard refuses a message of 0 or less (`fork event with no child`) and one that no task of ours has, but lets pass an ID that no task has at all, which is where the request sweep (`TestAnyRequestThatFailsTheRunEnds`) found the same idle `runBPid`, for the host ID 9.  `handleForkClone` now asks which event the task is at after it has read the message, and is likely to have been the cause here too.  This entry goes when about fifty full runs of the package in CI have not hung.
  - see PHASES.md, Phase 1

- (Phase 4) a process that has ended stays in the tables (the simulation's, and its PID namespace's) until its own goroutine retires it (`handleExit`), and the kernel wakes its parent at the report of the end, which `dispatchStop` reads first, so for a short while a guest that has waited for a child can be answered from the tables about a process that is gone.  `Process.MarkEnded`, which `dispatchStop` calls, closes that for the file the process ran (`textBusy`, `ETXTBSY`), and nothing else reads it.  What the supervisor answers from the tables alone is open to it: `prlimit` of the child (`handlePrlimit64`) is, and succeeds where the host says ESRCH.  What is handed to the host kernel with the host ID (`kill` and the other calls that name a task, through `targetTask`, and the sender of credentials in a message) is not, since the kernel has reaped the child and says so.  The fix for another is the one for `textBusy`: the lookup treats a process that is marked ended as gone.
  - see PHASES.md, Phase 4

- (Phase 5) the `--unknown-syscall=enosys` and `enosys+log` policies cannot run a dynamic guest until the census classifies the plain calls (`read` is unclassified, and the loader's own reads are refused), so the flag's help says so; the policies are for when the census is done
  - see PHASES.md, Phase 5

- (Phase 6) `Process.SigHandler` answers `SigDFL` for every signal, so the `SigIgn` branch of `handleSignalDelivery` carries a coverage exception until `rt_sigaction` is tracked; remove it then, and add a guest that ignores a signal that is sent to it
  - see PHASES.md, Phase 6

- (Phase 4) serve the extended attributes of a held file with no name from the host file through the pin (`changeNameless`, `xattr_linux.go`) and empty the `stores_held` ledger of the compat test; `devStore.CopyUp` never fails, so it needs no error return
  - see PHASES.md, Phase 4

- (Phase 5) a guest that sandboxes itself with a seccomp filter that does not allow `socket`, `connect`, `recvmsg`, `dup3` and the call that maps memory cannot open a file of an in-memory tree, which the kernel could let it; the unotify frontend, where `SECCOMP_NOTIF_ADDFD` needs no call in the guest, is the way out
  - see PHASES.md, Phase 5

- (Phase 4) `setxattrat` and `removexattrat` with `AT_EMPTY_PATH` are not served: they need rows in `emptyPathFlags` (`changes_linux.go`) and cases in `changeDescriptor`
  - see PHASES.md, Phase 4

- (Phase 5) `linkat` with `AT_EMPTY_PATH` by a caller that is not privileged answers `ENOENT`, which is the rule before kernel 6.6; since then the kernel links when the descriptor was opened with the caller's own credentials.  Decided on 2026-12-28: the rule follows the virtual kernel version once `--kernel-version` exists (6.6 and later link, earlier answers `ENOENT`, and a default version is the host's, so a guest gets the answer of the kernel it runs on), and until then the old rule stays.  What it needs: the credentials that opened a descriptor, kept in its `FDEntry` (one that arrived by `SCM_RIGHTS` has none, which is not the caller's); and the compat test can compare only the side that the host's kernel is, so the other side is a unit test of the handler at each version
  - see PHASES.md, Phase 4

- (Phase 4) `linkat` of a directory by `/proc/self/root` (or any link that leads to one) to a name on another mount answers `EPERM`, where the kernel compares the mounts first and answers `EXDEV`; the compat program accepts either, since a runner that keeps its scratch directory on a mount of its own shows the kernel's order.  Recommended: where both names are the host's own, compare their devices before refusing a directory

- (Phase 4) xattr, chmod and truncate by a descriptor's `/proc/self/fd/N` link act on the host's file and not the guest's (`ENODATA`, an empty list, `EROFS` to change); `RESOLVE_NO_XDEV` into `/proc` is allowed since the VFS has no `/proc` mount; `mkdir` and `symlink` of a new name directly under `/proc` are `EACCES` (the kernel says `ENOENT`); `fsetxattr` of a pipe is `EACCES` (the kernel says `EPERM`)
  - see PHASES.md, Phase 4

- (Phase 4) fchmod, fchown and futimens of a directory that was removed from a directory layer are `EROFS`, and `rmdir` of a lower directory that the host user may not list is `EACCES` (both are pinned by tests, as what is answered now)
  - see PHASES.md, Phase 4

- (Phase 4) another running supervisor's `simulacra-<id>` directory is in a guest's view of the host (`scratch.Own` is the directories that this process holds); hiding it takes a probe of the lock for each lookup of a name that begins `simulacra-`, and a supervisor that a guest runs in its own directory layer would then be hidden from itself
  - see PHASES.md, Phase 4

- (Phase 4) a socket that is bound by a name of some seventy bytes or more, in a directory that is deeper than an address holds, is `ENAMETOOLONG` where the kernel binds it by the relative name (the link's path and the name are one address, and the supervisor's directory is `simulacra-` and an ID in the temporary directory); `bind-to-a-name-with-no-end` in the compat program's ledger is the name that fills an address
  - see PHASES.md, Phase 4

- (Phase 6) a stopped guest child is reported once, and `WSTOPPED` and `WCONTINUED` waits answer as the kernel's do (needs `PTRACE_SEIZE`); `F_SETOWN` and `F_SETOWN_EX` to a process group are `EPERM`
  - see PHASES.md, Phase 6

- (Phase 4) fexecve of an unlinked or renamed file of an in-memory tree is `ENOENT` (the fix needs `backingStore.program` from a handle); exec while a descriptor is open for writing in an in-memory tree is not `ETXTBSY`; a relative name under a working directory of nearly `PATH_MAX` is `ENAMETOOLONG` in every layer (`virtualPath` makes names absolute: resolve from the cwd); a host path over `PATH_MAX` in a directory layer is `ENAMETOOLONG` in `redirectPath`
  - see PHASES.md, Phase 4

- (Phase 4) with no descriptor or no address space left for the supervisor's scratch memory, every call that needs a substituted path is `ENOMEM` and is never passed through: raise the limit for the injected calls; a task started by fexecve is named from the file by kernel 6.12 and the supervisor assumes the older rule (the descriptor's number)
  - see PHASES.md, Phase 4

- (Phase 5) `SECCOMP_IOCTL_NOTIF_ADDFD` cannot substitute the path of an `open` under `FLAG_CONTINUE` -- keep a `ptrace` stop on syscalls whose paths are substituted?  (The Phase 3 half of this, how a guest gets a descriptor the supervisor holds, is settled: see PHASES.md, Phase 3.)
  - injection could not serve `chdir`, `statfs`, or the extended attribute calls, whose paths are substituted too
  - see PHASES.md, Phase 5 → "Blocking decisions"

- (Phase 5) under `--root` and `--overlay`, a guest can still get the host's ELF loader or `#!` interpreter run by rewriting a `memfd` between the supervisor reading it and the kernel executing it -- leave that to the Landlock backstop planned for this phase, check what was mapped after the `exec` and kill on a mismatch, or refuse to execute files the guest can write?
  - see PHASES.md, Phase 5 → "Blocking decisions"

- time virtualization (DESIGN §Time Virtualization) and virtual kernel keyrings are specified but no phase delivers them -- where do they go?

- FUSE (`/dev/fuse`, guest mounts, and `simulacra fuse`) is specified but no phase delivers it -- where does it go?

- WireGuard, XFRM/IPsec, capture taps, and the silent uevent socket are specified but no phase delivers them -- where do they go?

- using real namespaces and cgroup enforcement where simulacra is privileged enough is specified, and SECURITY.md counts on it, but no phase delivers it -- where does it go?

- `operator completion`, VFS-aware completion, generated man pages, the custom help tree, and file bind mounts are specified but no phase delivers them -- schedule them, or drop them from DESIGN?

- `pkg/loader`, `pkg/trap` (its `posix_trap` backend included, which DESIGN §CI/CD expected to validate from Phase 1), and `pkg/pid`, whose table lives in `pkg/simulation`, are stubs no phase fills -- schedule them, or delete them?

- (Phase 5) under Docker's default seccomp profile, `mount`, `unshare`, module loading, and others are refused before `USER_NOTIF` sees them (DESIGN §Constraints: Vanilla docker run) -- keep a `ptrace` stop for those, require `seccomp=unconfined` or simulacra's own profile, or accept the degraded features, which include targets earlier phases passed?
  - see PHASES.md, Phase 5 → "Blocking decisions"

- (Phase 5) is `--there-is-no-spoon` a flag users give `run` to choose the fast path, as PHASES.md has it, or only simulacra's internal re-exec marker, as DESIGN has it; and which test tier covers the shim?
  - see PHASES.md, Phase 5 → "Blocking decisions"

- (Phase 9) the Anomaly test runs `simulacra` inside itself, but guest `ptrace` is not virtualized and the kernel refuses a second seccomp notifier -- virtualize one of them, have an inner `simulacra` detect the outer one and step aside, or drop the test from this phase?
  - the same gap keeps `strace` and debuggers from working in a guest
  - see PHASES.md, Phase 9 → "Blocking decisions"

- (Phase 10) the OCI runtime is a shell script in PHASES.md and one part of DESIGN, and a Go subcommand with its own flag handling in another -- which first?
  - see PHASES.md, Phase 10 → "Blocking decisions"

- (Phase 11) DESIGN describes a TCP mode for plugins and PHASES.md rules one out -- which stands?
  - see PHASES.md, Phase 11 → "Blocking decisions"

- are there any FUSE-specific `-o` flags `simulacra fuse` should support? (distinct from the mount-helper `mount.simulacra` question, which is already deferred in DESIGN)
- (Phase 10+) the live-view FUSE subcommand placement is TBD in DESIGN (`simulacra fuse --attach` vs `simulacra mount` vs `simulacractl fuse` vs a daemon API call) -- settle it with daemon mode

- would a flag on `simulacra fuse` to expose only a sub-hierarchy of the simulation's mount set be convenient, or too magical?

- (Phase 8) confirm and document that DNS needs no special handling -- it's "just" networking, all userspace
- (Phase 8) the `--network` flag design is TBD in DESIGN (must be defined in terms of the two-tier architecture, not borrowed from Docker) -- specify it when networking lands
  - relatedly, is `--network=none` worth a dedicated flag given the guest can reach the same state via `unshare(CLONE_NEWNET)`? (DESIGN leaves this for Phase 8 design)

- (Phase 10+) which config options could daemon mode allow updating live (while a simulation is actively running)?
  - DESIGN §Pending Design Decisions → "Daemon transparency gaps" holds the companion operator-input items: the startup-only vs session flag partition (this item is the "session" half of it), PID locality in `oci-runtime state` output, and `--log-output`/`--color` daemon-vs-CLI binding
  - relatedly, the daemon-mode subcommand naming is unsettled (`simulacra construct` is a candidate; nothing committed)

- (Phase 4+) should we add a flag for shimming `/etc/passwd` additions directly (format TBD) -- ala `nss_wrapper`, but via simulacra instead of `LD_PRELOAD`?

- (Phase 11) what would a "permissive" mode look like, where things like UID escalation just work, bypassing all EPERM checks, as an opt-in feature per-simulation?
  - possible future work: a synthetic `sudo`, or an injected permissive `/etc/sudoers`, via a shorthand flag
  - synthetic commands might be a good new plugin use case, especially ones that change permissions/privileges before executing, so `sudo` could be fully implemented in terms of a plugin and automatically shadow any in-`PATH` version
  - it would also be interesting if "permissive mode" were a plugin instead, so it doesn't even exist in the core binary's codepaths (feels safer for the security model)

- (Phase 5, the first with a behavior that differs by kernel version) the UML jobs of the Tier 3 backends, which DESIGN.md names as 5.15 and 6.6: kernel.org publishes UML as source only (`make ARCH=um`, which is also how the kernel's own KUnit tests run), and 5.15 and 5.10 are end of life as of 2026-12 (the longterm kernels are 6.1, 6.6, 6.12 and 6.18); Debian has `user-mode-linux` as one deb of 36 to 41 MB, with its SHA256 in the `Packages` index (6.1 in bookworm, 6.12 in trixie), which CI could fetch and check, as it does Phase 2.875's busybox, with no kernel build, while 6.6 and 6.18 would have to be built (and cached by version).  A UML kernel is an unprivileged process whose root is a disk image or, through hostfs, a host directory (not checked: whether Debian's has hostfs built in).  Which versions, and may CI fetch them from Debian?  Recommended: nothing until a phase has a behavior to compare across versions, then Debian's 6.1 and 6.12 for free, and a built 6.6 only if something falls between them; 5.15 is end of life, so the design's name for it wants replacing
  - see DESIGN.md §Testing Strategy → Backend implementations, and the CI backends lines of PHASES.md

- (Phase 5) `simulation.Config`'s zero identity is virtual root, and the CLI's default is the host's own: an embedder has to spell the host's (`contrib/simulacra-ptrace-run` does), and a `Config{}` over the host's own files is refused as another user's.  Recommended: a way to say "the host's own" that a zero `Config` has (a field, or the zero value meaning it), in the API pass before 1.0
  - see DESIGN.md §--user flag

- (Phase 4+) what a bare run still refuses of the host's own files, which only a record could say: extended attributes (`user.*` could be written through to the host's file, DESIGN's "write-through for metadata" side quest), and device nodes where the supervisor is root (the host would make one).  The setuid bit stays refused on purpose: the host's file would have it for every user who runs it
  - the compat test's `bare` backend lists what differs from the kernel (`files_test.go`, `setuidFiles`)

- (Phase 5) a bare `simulacra run ls` prints about forty WARN lines under the default `passthrough+log` (every call without a handler, `read` and `rt_sigaction` among them), which is the first thing anyone sees.  Recommended: pass the calls that need no mediation through without a word, and warn only of what is unclassified; Phase 5's census, which makes `enosys+log` the default, is where the classes are decided
  - see DESIGN.md §--unknown-syscall

- (Phase 11) `residual=PATH` (DESIGN.md §fakeroot and Permission Virtualization → The Residual, "Future (designed, not built)"): build it when a case needs it, which would be a package's install tree that must stay clean of a Residual, `fakeroot -s`/`-i`, or the host's own `/` with `--user 0:0`
  - an idea, undecided: a named world, `--world NAME`, that keeps a layer and its Residual together under `$XDG_STATE_HOME/simulacra/worlds/NAME`, explicit and by name where a default store would be hidden state

- (Phase 4.5) a tmpfs that a guest mounts is always the in-memory tree, whatever backend the supervisor's own are in: its remount (`MS_REMOUNT` of the limits), its unmount and the test of whether it is busy are the tree's (`pkg/ptrace/mount_linux.go`, `Layer.Mem`, `e.Hold.Tree`), so a mount that a guest makes in a directory or a real mount would need the same three done for a directory layer (a remount of `size=` is the kernel's for the mount backend and EPERM for the directory backend, the busy test is by directory layer and not by tree, and the unmount takes the backing away)
  - see DESIGN.md §Virtual Filesystem → Overlay filesystem → "As built (Phase 4.5)"

- (Phase 4.5) the Residual of a tmpfs is kept in memory and never written, which Tianon found sane for now and not settled for the long run (DESIGN.md "Upgrade path -- Residual"): if a tmpfs is ever to outlive a run (a named world, a daemon's), its records have to be kept, and the rule is that a layer persists them if it does

- (Phase 4.5) the Residual file of a layer that persists (`--overlay`, a bind mount) is in a guest's `inotify` watch of the layer's root, since a name is hidden from a listing and not from an event: a guest that watches `/` of an overlay is told that `.simulacra-residual.json` was written, which the tree and the in-memory Residual of a tmpfs do not say; no program that is known to look, and closing it would take a filter on events that only the kernel delivers, so it is left

- (Phase 3) an open in the in-memory tree costs about a millisecond (an `open` and `close` of a file that is there took 1.0 to 1.1 ms in a tmpfs that is the tree, and 0.29 ms in a directory on a tmpfs of the host's; a create with data 1.2 against 0.5), which is nearly all of why the directory backend is faster, since the `stat`, `rename` and `unlink` of the two are the same to within noise; the CPU profile of the tree has the descriptor hand-over (`handOverCalls`, `newDescriptorListener`, `sendDescription`) and not the VFS, so a connection that is kept for a process, or fewer round trips between the supervisor and the guest for an open, may bring it down, and the directory backend would then be worth only what `inotify` and a program run by its own path are
  - where the time goes, from `simulacra run --cpuprofile=PATH` (which samples the supervisor and not the guest, so a wait is not in it): `serveOpen` is 2% of the samples, so it is not the VFS and it is not CPU, it is a wait; the open is answered by six calls that the supervisor injects into the guest (`mmap`, `socket`, `connect`, `recvmsg`, `close`, `munmap`: `handOverCalls`), an `open` and `close` of a file of the tree is 16 stops of the guest and 44 ptrace requests, against 4 and 11 in a directory of the host's, so the hand-over is twelve stops and 33 requests, at about 60 microseconds a stop, which is the 0.6 ms that an open of the tree has over a directory's; and about half of the supervisor's CPU in that profile is the runtime parking and waking threads (`futex`, `stopm`, `startm`), because each ptrace request is a channel round trip to the locked tracer thread (`sendPtraceReq`), which every syscall of every backend pays
  - ways down, each a decision: fewer calls per open (a page kept for a process, or the guest opening `/proc/PID/fd/N` of the supervisor's file itself, which is one call but lets a guest's open reach the supervisor's `/proc`, which the isolation invariant has a say in); fewer thread hand-offs per stop (running a handler that does not block on the tracer thread, which is a change to the three-goroutine model); or Phase 5's `SECCOMP_IOCTL_NOTIF_ADDFD`, which puts a descriptor in the guest with no injected call and would make both backends' opens alike, and the directory backend then worth only what `inotify` and a program run by its own path are
  - what fewer round trips to the tracer thread save, measured with the timing guest (medians of eight and ten runs of the old and the changed build, alternating): each syscall stop sends a set of registers and then a resume, which one request does (`then` chains requests already), and that saved up to a tenth of a `stat`, `rename` or `unlink`; not waiting for the answer to a resume, which nothing reads, saved about as much again, so that a `stat` in the tree took 98 microseconds, 91 chained and 81 chained with no wait (a tenth to a seventh of an intercepted call, and none of an open's injected calls); neither is built, since the stops themselves are what Phase 5 takes away, and the larger lever in the ptrace frontend is the hand-offs of a stop (read from `wait4` by one goroutine, passed to the tracer thread and then to the task's, which asks the tracer thread for its registers), where reading the registers on the tracer thread as the stop is taken would be the first to try

- `pkg/ptrace` is at 87% of its statements, as CI collects them on an amd64 leg (it was 83% before what the compat programs and the test binary run again as the command was counted: go test gives a test a directory of its own in `GOCOVERDIR`, so what those processes covered was never collected).  The `badptr` compat program hands each call that the supervisor serves a bad address, and found four calls that answered otherwise than the kernel (DESIGN.md says which).  What an amd64 run still does not reach is the code of a 32-bit guest (`rlimit32Bytes`, `readRlimit32`, which the `docker-386` leg does) and the recoveries that the sweep of `internal/fault` does not get to: it kills a guest, or takes its memory away, at each request that the supervisor makes about it (DESIGN.md says what that reaches), and what is left is the restart of a call that a signal interrupted, the failures of the calls that a guest makes only as part of a program (`memopen_linux.go`, `scratch_linux.go`, `exec_linux.go`: the program of a tree, the scratch memory, the images), and the branches of a call that has no reason to fail, which are for a `coverage exception` comment and not for a test (the report of the `coverage` job lists them, open and excused, file by file).  Recommendation: the guests of the sweep (`sweepGuests` in `requestfault_test.go`) are where to put a call that a recovery is for, and `-sweep.budget=10m` takes every request of each; what is open after that is for the report to say, one file at a time.
