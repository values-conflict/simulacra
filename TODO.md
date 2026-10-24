<!-- remove from file when complete; keep a double space between TODO entries so they're more readable / digestible unless two entries are tightly related (then their whitespace can be tight) -->
<!-- sub-bullets (2-space indent, `-`, cuddled -- no blank line between parent and sub-bullets, nor between sibling sub-bullets) are for related side notes subordinate to the main item but distinct enough to stand alone -- use a semicolon continuation for the same thought, a sub-bullet for a related angle, and a new top-level entry for a separate concern -->

<!-- every top-level bullet (and any sub-bullet belonging to a *different* phase) is prefixed "(Phase N)" / "(Phase N, M)" / "(Phase N+)" if the phase is known; the prefix is the locating mechanism, so a bullet only cross-references PHASES.md or DESIGN.md when those files carry their own notes -->

- (Phase 1) `simulacra version`, `--version`, and `-v` should all exist
- (Phase 1) `simulacra help`, `--help`, `-h`, and `-?` should all show contextual help (`simulacra help run` == `simulacra run --help`)

- (Phase 6) we document and emulate PID1 semantics -- maybe instead of encouraging tools like tini and dumb-init we should have a flag for disabling PID1 semantics?
  - separately, this is interesting when simulacra itself is PID1 because it can capture and forward *more* signals to the simulation

- (Phase 11) given the key to env var mapping for plugins, we should probably reject any ambiguous duplicates the same way we reject exact duplicates

- (Phase 2+) should we support a `--verbose` flag as an alias for `--log-level=info`? (the `--debug` alias already shipped in Phase 1; evaluate the pros and cons of an info-level flag)

- (Phase 3) best-effort size quotas for `type=bind` mounts (tmpfs already has `size=`)? is the complexity worth it?

- (Phase 2) if a `.simulacra-residual.json` on disk gets a newer version, gets externally modified, or gets corrupted during a simulation run, what happens to that mount point? decide and spec it

- are there any FUSE-specific `-o` flags `simulacra fuse` should support? (distinct from the mount-helper `mount.simulacra` question, which is already deferred in DESIGN)

- would a flag on `simulacra fuse` to expose only a sub-hierarchy of the simulation's mount set be convenient, or too magical?
  - (Phase 2) relatedly, if at run time we only want a subdirectory of a given mount (eg a plugin-backed mount), is there a generic way we should handle that?

- (Phase 2) does `encoding/json/v2` change the Residual forward-compat calculus? (its unknown-field handling might let certain changes land without a version bump, or change how we enforce the existing rules)

- (Phase 8) confirm and document that DNS needs no special handling -- it's "just" networking, all userspace

- (Phase 0) the "any new native fallback must be explicitly reviewed against it" invariant should be noted in AGENTS.md; inventory what other aspects of the spec should be reflected in AGENTS.md directly

- (Phase 10+) which config options could daemon mode allow updating live (while a simulation is actively running)?

- (Phase 4+) should we add a flag for shimming `/etc/passwd` additions directly (format TBD) -- ala `nss_wrapper`, but via simulacra instead of `LD_PRELOAD`?

- (Phase 2) we're emulating the kernel's limitation mechanisms pretty faithfully (a user with no privileges can't escalate, for example) -- what would a "permissive" mode look like where things like UID escalation just work, bypassing all EPERM checks, as an opt-in feature per-simulation?
  - (Phase 11) possible future work: a synthetic `sudo`, or an injected permissive `/etc/sudoers`, via a shorthand flag
  - (Phase 11) synthetic commands might be a good new plugin use case, especially ones that change permissions/privileges before executing, so `sudo` could be fully implemented in terms of a plugin and automatically shadow any in-`PATH` version
  - (Phase 11) it would also be interesting if "permissive mode" were a plugin instead, so it doesn't even exist in the core binary's codepaths (feels safer for the security model)
