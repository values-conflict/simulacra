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

- (Phase 2+) should we support a `--verbose` flag as an alias for `--log-level=info`? (the `--debug` alias already shipped in Phase 1; evaluate the pros and cons of an info-level flag)

- (Phase 3) best-effort size quotas for `type=bind` mounts (tmpfs already has `size=`)? is the complexity worth it?

- (Phase 2) if a `.simulacra-residual.json` on disk gets a newer version, gets externally modified, or gets corrupted during a simulation run, what happens to that mount point? decide and spec it
  - see PHASES.md, Phase 2 → "Blocking decisions"

- (Phase 2+) 32-bit syscalls are refused (ENOSYS), so 32-bit programs cannot run, because the supervisor knows only the native table -- leave it so, or support i386 guests some day?

- are there any FUSE-specific `-o` flags `simulacra fuse` should support? (distinct from the mount-helper `mount.simulacra` question, which is already deferred in DESIGN)
- (Phase 10+) the live-view FUSE subcommand placement is TBD in DESIGN (`simulacra fuse --attach` vs `simulacra mount` vs `simulacractl fuse` vs a daemon API call) -- settle it with daemon mode

- would a flag on `simulacra fuse` to expose only a sub-hierarchy of the simulation's mount set be convenient, or too magical?
  - (Phase 2) relatedly, if at run time we only want a subdirectory of a given mount (eg a plugin-backed mount), is there a generic way we should handle that?
    - the `Mount` type lands in Phase 2 -- see PHASES.md, Phase 2 → "Blocking decisions"

- (Phase 2) does `encoding/json/v2` change the Residual forward-compat calculus? (its unknown-field handling might let certain changes land without a version bump, or change how we enforce the existing rules)
  - see PHASES.md, Phase 2 → "Blocking decisions"

- (Phase 8) confirm and document that DNS needs no special handling -- it's "just" networking, all userspace
- (Phase 8) the `--network` flag design is TBD in DESIGN (must be defined in terms of the two-tier architecture, not borrowed from Docker) -- specify it when networking lands
  - relatedly, is `--network=none` worth a dedicated flag given the guest can reach the same state via `unshare(CLONE_NEWNET)`? (DESIGN leaves this for Phase 8 design)

- (Phase 10+) which config options could daemon mode allow updating live (while a simulation is actively running)?
  - DESIGN §Pending Design Decisions → "Daemon transparency gaps" holds the companion operator-input items: the startup-only vs session flag partition (this item is the "session" half of it), PID locality in `oci-runtime state` output, and `--log-output`/`--color` daemon-vs-CLI binding
  - relatedly, the daemon-mode subcommand naming is unsettled (`simulacra construct` is a candidate; nothing committed)

- (Phase 4+) should we add a flag for shimming `/etc/passwd` additions directly (format TBD) -- ala `nss_wrapper`, but via simulacra instead of `LD_PRELOAD`?
  - (Phase 2) what effect would that have on the design of VFS? (the ability to synthesize content completely or partially)
    - what would be the expected behavior when the file is opened and written?  does that write get blocked?  what gets persisted?
    - if it's a plugin that provided this behavior, how would that work?  would the plugin decide whether writes are allowed and how that gets persisted?
    - see PHASES.md, Phase 2 → "Blocking decisions"

- (Phase 2) we're emulating the kernel's limitation mechanisms pretty faithfully (a user with no privileges can't escalate, for example) -- what would a "permissive" mode look like where things like UID escalation just work, bypassing all EPERM checks, as an opt-in feature per-simulation?
  - (Phase 11) possible future work: a synthetic `sudo`, or an injected permissive `/etc/sudoers`, via a shorthand flag
  - (Phase 11) synthetic commands might be a good new plugin use case, especially ones that change permissions/privileges before executing, so `sudo` could be fully implemented in terms of a plugin and automatically shadow any in-`PATH` version
  - (Phase 11) it would also be interesting if "permissive mode" were a plugin instead, so it doesn't even exist in the core binary's codepaths (feels safer for the security model)
  - see PHASES.md, Phase 2 → "Blocking decisions" (for the Phase 2 hook-shape half of this question)
