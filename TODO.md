<!-- remove from file when complete; keep a double space between TODO entries so they're more readable / digestible unless two entries are tightly related (then their whitespace can be tight) -->
<!-- sub-bullets (2-space indent, `-`, cuddled -- no blank line between parent and sub-bullets, nor between sibling sub-bullets) are for related side notes subordinate to the main item but distinct enough to stand alone -- use a semicolon continuation for the same thought, a sub-bullet for a related angle, and a new top-level entry for a separate concern -->

<!-- every top-level bullet (and any sub-bullet belonging to a *different* phase) is prefixed "(Phase N)" / "(Phase N, M)" / "(Phase N+)" if the phase is known; the prefix is the locating mechanism, so a bullet only cross-references PHASES.md or DESIGN.md when those files carry their own notes -->

- (Phase 1) `simulacra version`, `--version`, and `-v` should all exist
- (Phase 1) `simulacra help`, `--help`, `-h`, and `-?` should all show contextual help (`simulacra help run` == `simulacra run --help`)
  - DESIGN currently marks `-?` as "future wishlist -- not implemented" (non-standard cobra flag registration); settling this item also settles whether that stays deferred

- (Phase 6) we document and emulate PID1 semantics -- maybe instead of encouraging tools like tini and dumb-init we should have a flag for disabling PID1 semantics?
  - separately, this is interesting when simulacra itself is PID1 because it can capture and forward *more* signals to the simulation

- (Phase 11) given the key to env var mapping for plugins, we should probably reject any ambiguous duplicates the same way we reject exact duplicates

- (Phase 2+) should we support a `--verbose` flag as an alias for `--log-level=info`? (the `--debug` alias already shipped in Phase 1; evaluate the pros and cons of an info-level flag)

- (Phase 3) best-effort size quotas for `type=bind` mounts (tmpfs already has `size=`)? is the complexity worth it?

- (Phase 2) if a `.simulacra-residual.json` on disk gets a newer version, gets externally modified, or gets corrupted during a simulation run, what happens to that mount point? decide and spec it
  - see PHASES.md, Phase 2 → "Blocking decisions"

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

- should simulacra grow a gvx-backed execution mode (or defer to it entirely for some use cases)?  a prototype in `contrib/simulacra-gvx/` runs unprivileged `dockerd` and nested containers under the exact target environment (`no-new-privileges`, default seccomp, no caps, no KVM), so the "can it work at all" question is answered for that route
  - what remains is the strategic call: gvx is a gVisor fork (Apache-2.0, pure Go, weekly upstream sync) with its own Sentry kernel, versus simulacra's ptrace/seccomp-unotify supervisor; the prototype's README lists what the spec would have to bend on (`--kernel-version` is fixed at `4.19.0-gvisor`, `--overlay` persists as opaque ext4 images rather than a live host directory (guests cannot bind unix sockets on host-backed mounts, though guest-to-host forwarding works), one layer above the base, no per-capability model, and nftables is inherited from upstream gVisor as an experimental opt-in with no `reject`, `limit`, or anonymous sets)
  - `--overlay` as simulacra specifies it (a live, host-visible directory plus Residual) is not reachable from outside gvx; a translator that converts at the edges of a run was prototyped and removed because it is not live: the options are to contribute a hostfs-backed upper to gvx's overlay driver (or `mmap` to its FUSE driver, which would make an in-guest FUSE overlay viable but slow), to fork gvx, or to accept image-based persistence for the gvx route
  - the options are roughly: keep the gvx route as `contrib/` only, offer it as an alternative backend behind the same UX, or reconsider the phases that duplicate what gvx already provides

- (Phase 2) DESIGN.md's `--mount` CSV quoting example (`label="my,label"`) cannot be parsed by Go's `encoding/csv` -- a quote may not start mid-field, so it fails with `bare " in non-quoted-field` -- while Docker-style whole-field quoting (`"label=my,label"`) parses fine; either change the spec's examples to the stdlib-parseable form, or commit to a custom key=value tokenizer that accepts `key="quoted,value"`
  - the same rule is claimed for `--plugin` key-value pairs, so the choice applies there too
