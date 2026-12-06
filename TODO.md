<!-- remove from file when complete; keep a double space between TODO entries so they're more readable / digestible unless two entries are tightly related (then their whitespace can be tight) -->
<!-- sub-bullets (2-space indent, `-`, cuddled -- no blank line between parent and sub-bullets, nor between sibling sub-bullets) are for related side notes subordinate to the main item but distinct enough to stand alone -- use a semicolon continuation for the same thought, a sub-bullet for a related angle, and a new top-level entry for a separate concern -->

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

- (Phase 4) the Residual is JSON, so it cannot record a path or attribute name that is not UTF-8, and such writes fail EILSEQ -- keep refusing them, or define an encoding for them (a format version bump)?

- (Phase 2) the supervisor is non-dumpable, as on `main`, so that a guest cannot write its memory through `/proc/<pid>/mem` (where the kernel's ptrace scope is 0) or open what it holds through `/proc/<pid>/fd/N`, but path substitution has the guest's own kernel open `/proc/<supervisor pid>/fd/N`, so these fail EACCES: opening `/dev/stdout`, `/dev/stderr` or `/proc/self/fd/N` for writing (`echo hi > /dev/stdout`, `tee /dev/stdout`; reading works), changing the owner, mode or times of a descriptor that is not a file of the tree (a pipe, a memfd, a standard descriptor), and connecting to a unix socket whose host path is longer than an address holds -- accept that until `SECCOMP_IOCTL_NOTIF_ADDFD` replaces the substitution (Phase 8), or make the supervisor dumpable again until then and accept that a guest can write its memory, or substitute some other way sooner (a helper process that holds only the files to be opened, so that the supervisor itself can be non-dumpable)?
  - a way out of `--root` as well as a memory write, if left dumpable: the descriptors reachable through `/proc/<supervisor pid>/fd/N` include the directory handles of the layer roots, which `..` is not confined from
  - the cost is not narrow in the target environment: `/dev/stdout` is where container images send logs (the official nginx image links its access log to it)
  - the tests accept EACCES for those calls (`PINNED` in `TestPathSyscalls` and `TestDescriptorsCannotChangeTheTree`, never EROFS, which is the answer for a file of the tree) and `TestUnixSockets` skips its long-path variant; making the supervisor dumpable is `protectSupervisor()` in `pkg/supervisor/run_linux.go`, and those expectations then tighten to success

- (Phase 3, 5) only `SECCOMP_IOCTL_NOTIF_ADDFD` hands a guest a descriptor that the supervisor holds, and it is scheduled for Phase 8, yet Phase 3 serves in-memory files from such descriptors, and Phase 5 cannot substitute the path of an `open` under `FLAG_CONTINUE` -- bring injection forward to the phase that first needs it, or avoid needing it: for Phase 3, by having the guest's kernel open the supervisor's `memfd` through `/proc` (untried), and for Phase 5, by keeping a `ptrace` stop on syscalls whose paths are substituted?
  - injection could not serve `chdir`, `statfs`, or the extended attribute calls, whose paths are substituted too
  - see PHASES.md, Phase 3 and Phase 5 → "Blocking decisions"

- (Phase 5) under `--root` and `--overlay`, a guest can still get the host's ELF loader or `#!` interpreter run by rewriting a `memfd` between the supervisor reading it and the kernel executing it -- leave that to the Landlock backstop planned for this phase, check what was mapped after the `exec` and kill on a mismatch, or refuse to execute files the guest can write?
  - see PHASES.md, Phase 5 → "Blocking decisions"

- time virtualization (DESIGN §Time Virtualization) and virtual kernel keyrings are specified but no phase delivers them -- where do they go?

- FUSE (`/dev/fuse`, guest mounts, and `simulacra fuse`) is specified but no phase delivers it -- where does it go?

- WireGuard, XFRM/IPsec, capture taps, and the silent uevent socket are specified but no phase delivers them -- where do they go?

- using real namespaces and cgroup enforcement where simulacra is privileged enough is specified, and SECURITY.md counts on it, but no phase delivers it -- where does it go?

- `operator completion`, VFS-aware completion, generated man pages, the custom help tree, and file bind mounts are specified but no phase delivers them -- schedule them, or drop them from DESIGN?

- `pkg/loader`, `pkg/trap` (its `posix_trap` backend included, which DESIGN §CI/CD expected to validate from Phase 1), and `pkg/pid`, whose table lives in `pkg/simulation`, are stubs no phase fills -- schedule them, or delete them?

- (Phase 2) the `govulncheck` CI job is marked informational until Phase 2 -- should it block builds from now on?

- (Phase 4) hard link groups and file timestamps are meant to be recorded in the Residual, which format version 1 cannot do, and no phase delivers `simulacra residual upgrade` -- add the new version and the command with Phase 4, or leave out hard link tracking and recorded timestamps?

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

- (Phase 2+) 32-bit syscalls are refused (ENOSYS), so 32-bit programs cannot run, because the supervisor knows only the native table -- leave it so, or support i386 guests some day?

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
