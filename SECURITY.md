# Security

## Reporting Vulnerabilities

Use GitHub's [private vulnerability reporting](https://github.com/values-conflict/simulacra/security/advisories/new) to report security issues confidentially.  We aim to acknowledge reports within 72 hours.

For reports that are clearly out of scope (see below), a public GitHub issue is fine.

## Security Model

**This document describes the design; PHASES.md says what is built.**  Notably, `simulacra operator seccomp-profile`, the self-applied seccomp profile, the supervisor's capability drop, and writes through the virtual filesystem do not exist yet.

simulacra is a **compatibility and capability-expansion tool** that also provides meaningful isolation guarantees -- but those guarantees are not uniform across all dimensions.

### The isolation invariant

simulacra will not modify any kernel resource that is shared outside the supervised process tree.  The outer container's UTS namespace, network namespace, cgroup hierarchy, kernel keyrings, and system-wide kernel state are never written on behalf of a guest, regardless of what syscalls the guest makes.

### Kernel-enforced vs supervisor-enforced isolation

Some isolation is structurally enforced by the kernel.  Some is enforced by the supervisor's own implementation.  The distinction matters: kernel-enforced isolation holds even in the presence of supervisor bugs; supervisor-enforced isolation depends on correct implementation.

| Dimension | Default Docker | With `--cap-add SYS_ADMIN` |
|---|---|---|
| Filesystem write containment | Supervisor-enforced (see below) | Supervisor-enforced (see below) |
| Cgroup isolation | **Kernel** (with `--security-opt writable-cgroups`) | **Kernel** |
| PID isolation | Supervisor-enforced | **Kernel** (`CLONE_NEWPID`) |
| UTS/hostname isolation | Supervisor-enforced | **Kernel** (`CLONE_NEWUTS`) |
| Network isolation | Supervisor-enforced (userspace stack) | **Kernel** (`CLONE_NEWNET`) |
| IPC isolation | Supervisor-enforced | **Kernel** (`CLONE_NEWIPC`) |
| Mount namespace | Supervisor-enforced | **Kernel** (`CLONE_NEWNS`) |
| Keyring isolation | Supervisor-enforced (ENOSYS; virtual keyring planned) | Supervisor-enforced |
| Credential (fakeroot) | Supervisor-enforced | Supervisor-enforced¹ |

¹ In bare-host deployment with `CLONE_NEWUSER` available, credential isolation can be made kernel-enforced via a real user namespace.  Docker blocks `CLONE_NEWUSER` via seccomp; this upgrade path applies to bare-host mode only and is tracked as future work.

**Filesystem write containment** is not enforced by the kernel: for ordinary opens the guest's own kernel opens a host path that the supervisor resolved (DESIGN.md, "The openat protocol").  The Landlock backstop (PHASES.md, Phase 5) is what would put the kernel behind it.  Overlay merging semantics (whiteouts, COW, upper/lower path resolution) are supervisor-enforced at all deployment levels.

For kernel-enforced dimensions, isolation holds even under supervisor bugs.  For supervisor-enforced dimensions, isolation depends on correct implementation.

For kernel-enforced dimensions, isolation is a structural property that holds even under supervisor bugs.  For supervisor-enforced dimensions, isolation is a correctness property of the implementation.

### Unknown syscall handling

From Phase 5, simulacra by default returns `ENOSYS` for syscalls not in its interception set or explicit allow list, and logs them (`--unknown-syscall=enosys+log`), so unknown syscalls fail visibly rather than silently reaching the real kernel.  Until then the default is `passthrough+log`: unknown syscalls reach the real kernel, and isolation cannot be relied upon.

`--unknown-syscall=passthrough+log` allows unrecognized syscalls to pass through to the real kernel.  This mode exists for compatibility exploration; it is not appropriate when isolation matters.

### Supervisor hardening

simulacra is designed to limit the blast radius of supervisor bugs as follows.  Neither measure is complete: no capability is dropped yet (PHASES.md, Phase 5), and the second does not reach the opens that the guest's own kernel performs.

- Dropping capabilities after setup that have no ongoing role.  The retention set is limited to `CAP_MKNOD` and `CAP_CHOWN`, and both are *opportunistic, not required*: when available (a root deployment), the supervisor prefers the real-kernel path -- a real device node in the overlay upper on `mknod()`, a real `lchown()` on guest ownership changes -- which shrinks Residual bookkeeping; when absent, virtual fallbacks (regular file + Residual entry; Residual-recorded ownership) preserve identical guest-visible behavior, which is why the non-root deployment form below retains nothing at all.  `CAP_NET_RAW` and `CAP_NET_ADMIN` are additionally retained only while virtual networking is active (native `AF_PACKET`/TUN instead of the socket-proxy tier).  `CAP_SYS_PTRACE` is not required -- `ptrace`/`process_vm_readv` are allowed unconditionally by Docker's seccomp on kernel ≥ 4.8, and `PTRACE_TRACEME` needs no capability from the parent (see deployment modes below for the minimal-capability form)
- Confining all filesystem operations derived from guest-provided paths to the simulation's upper layer using `openat2(RESOLVE_IN_ROOT)` -- enforced by the kernel, not just by code

These mitigations do not eliminate the supervisor-bug risk inherent to userspace kernel emulation, but they structurally constrain what a compromised supervisor can do.

### Implementation security invariants

These are hard correctness and security requirements for syscall handler code.  Violating them introduces TOCTOU vulnerabilities.

#### Copy-once for guest memory

All reads from guest process memory (`process_vm_readv` or equivalent) MUST happen exactly once per syscall dispatch, at entry, before any handling logic runs.  Work only from the resulting Go struct or byte slice -- never re-read from guest memory after the initial copy.

**Why:** the guest runs concurrently with the supervisor.  Memory that is read and validated may be modified by the guest before it is acted on.  This is the classic double-fetch / TOCTOU pattern and it is exploitable.

**API implication:** the syscall dispatcher must pass pre-copied argument structs to handlers, not raw guest addresses.  A handler receiving a `SyscallArgs` struct cannot accidentally re-read guest memory because the interface provides no way to do so.  Additional memory reads within a handler (e.g. reading an `iovec` array pointed to by a register argument) must go through a single-use `GuestMemReader` that returns a copy and cannot be called again for the same dispatch.

#### All guest-derived paths must route through the overlay

Any supervisor file open where the path is derived from a guest-provided argument MUST be routed through the VFS overlay pipeline.  Direct host `open`/`openat` calls using guest-derived path strings are forbidden.

The VFS layer enforces this structurally via `os.Root` / `openat2(RESOLVE_IN_ROOT)`.  If a handler appears to need a host file open that bypasses the overlay, reconsider the design -- do not add a direct open with a comment.

Exceptions require an `// ISOLATION:` comment explaining which invariant was checked and why the bypass is safe.

### Deployment modes

`--privileged` is **never recommended**.  The following three forms cover the main deployment scenarios, from simplest to most hardened.

**Standard** (the form shown in README -- easy to get started):

```shell
docker run \
    --user 1000:1000 \
    --security-opt no-new-privileges \
    --mount type=bind,src="$PWD/simulacra",dst=/simulacra,ro \
    docker:dind \
    /simulacra run --user 0:0 --in-memory -- dockerd
```

**Maximal Docker lockdown** (non-root, no capabilities, read-only):

```shell
docker run \
    --user 1000:1000 \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --read-only \
    --tmpfs /tmp \
    --mount type=bind,src="$PWD/simulacra",dst=/simulacra,ro \
    docker:dind \
    /simulacra run --user 0:0 --overlay /tmp/simulacra -- dockerd
```

`--user 1000:1000` is an example: any non-root uid and gid work, and none may be assumed (CI runs this form as an arbitrary uid and gid of 65536 and up, a different pair on every run, so that nothing comes to depend on a particular one).

`CAP_SYS_PTRACE` is not required: `ptrace`, `process_vm_readv`, and `process_vm_writev` have an unconditional `SCMP_ACT_ALLOW` rule in Docker's default seccomp profile for kernel ≥ 4.8 (older than simulacra's minimum), and simulacra uses `PTRACE_TRACEME` (the child opts in) rather than `PTRACE_ATTACH`, which requires no capability from the parent.

No capabilities are required: fakeroot needs no effective capability -- file ownership is recorded in the Residual rather than via real `chown()`, and guest `mknod()` creates no real device node (a regular file plus a Residual entry), so this form runs the outer container non-root.  `--cap-drop ALL` then empties the bounding set, so no capability can ever be gained by any process in the container (e.g. via a setuid or file-capability binary); combined with `--user` and `--security-opt no-new-privileges`, nothing privileged remains available to the supervisor or its tooling.  (Both statements have root-deployment counterparts: when the supervisor runs as root, it attempts a real `lchown()` when it has an *effective* CAP_CHOWN, and a real `mknod()` in the upper when it has CAP_MKNOD -- each an accuracy/fidelity optimization that shrinks Residual bookkeeping, never a correctness requirement; the virtual fallbacks above are what make the non-root form fully functional -- see DESIGN.md "fakeroot and Permission Virtualization" and "Native capability detection and fallback" (the `RuntimeCaps` struct).)

`--read-only` + `--tmpfs /tmp` + `--overlay /tmp/simulacra`: the sealed container filesystem and the writable overlay layer are the *same* mechanism from two sides.  The simulation's implicit base passes the container's real `/` through as a read-only lower (the guest sees the full image -- dockerd, its libraries, `/etc`), and `--overlay /tmp/simulacra` supplies the writable upper, so every guest write COWs into `/tmp/simulacra` and nothing ever touches the container filesystem.  `/tmp/simulacra` needs no `mkdir`: a topmost writable overlay whose `src` does not exist is auto-created by the supervisor at setup (full path, mode 0700 -- see DESIGN.md "Topmost-overlay src auto-creation"), which is what makes the form a clean one-liner under a fresh `/tmp` tmpfs.  The upper lives on the `/tmp` tmpfs, so nothing persists: to persist simulation state across runs, bind-mount a host directory (e.g. `--mount type=bind,src=$PWD/simstate,dst=/simstate`) and point `--overlay` at it instead.  (`--in-memory` is the fully-volatile alternative -- no disk at all -- at the cost of the on-disk upper's inspectability.  The exceptions are few, and memory too under the `--tmpfs /tmp` of the form above: a program that a guest makes in an in-memory tree is run from a sealed memory file that the supervisor holds and gives the guest's kernel a description of (`execveat`), so that none of it is on a disk; except where the host will not run a memory file (`vm.memfd_noexec=2`), and for a program of another architecture, which an emulator is told the path of, where it is run from a copy in a private directory (0700, removed when the supervisor ends) of its own `$TMPDIR`, which holds the program's bytes for as long as the supervisor lives; the real FIFOs and sockets behind those of the tree, which hold no data, are in that directory too.)  None of the forms limit resource exhaustion (pids, memory, cpu) -- use `--pids-limit` / `--memory` / `--cpus` or host-level cgroups for that (see "What simulacra Does Not Provide").  Moby's default seccomp profile already applies to this form; a stricter custom profile is possible but fragile (the supervisor requires `ptrace`, `process_vm_*`, and the full Go runtime syscall set), so none of the documented forms ship one.

**Maximal simulation lockdown** (strongest isolation for the simulation):

```shell
docker run \
    --cap-add SYS_ADMIN \
    --cap-add NET_RAW \
    --security-opt seccomp=<(./simulacra operator seccomp-profile) \
    --mount type=bind,src="$PWD/simulacra",dst=/simulacra,ro \
    docker:dind \
    /simulacra run --user 0:0 --in-memory -- dockerd
```

With `--cap-add SYS_ADMIN`, Docker's built-in capability-gated seccomp rules allow all namespace creation syscalls -- PID, UTS, IPC, network, and mount namespace isolation all become kernel-enforced.  The simulacra seccomp profile additionally enables full Phase 5 interception (replacing Docker's ERRNO rules for `mount`, `unshare`, and hostname syscalls with `SECCOMP_RET_USER_NOTIF`) and restricts syscalls guests do not legitimately need.  Use `simulacra operator seccomp-profile` to inspect or extract the profile.

A host that runs Docker with AppArmor gives a container a profile that denies `mount(2)`, to a process that has `CAP_SYS_ADMIN` as well, and simulacra's own tmpfs mount (Phase 4.5's mount backend) is refused by it: the supervisor finds that out with a mount of a 1 KiB tmpfs, falls to a directory on a tmpfs of the host's or to the in-memory tree, and says so at debug level, which are the same to a guest.  The CI leg for this form turns AppArmor off (`--security-opt apparmor=unconfined`) to have the mount, and asks for it.

`--cap-add NET_RAW` enables `AF_PACKET` raw socket access for simulacra's virtual networking layer.  `CAP_NET_RAW` is in Docker's default capability set; this flag makes the requirement explicit.  Without it, virtual networking falls back to the socket-proxy backend (TCP/UDP only, no ICMP or guest raw socket external reach).

Note: `--cap-add SYS_ADMIN` causes Docker to compile a more permissive BPF filter at container startup -- the capability-gated ALLOW rules are included in the compiled program.  This is a startup-time effect.  Once running, simulacra cannot widen its own seccomp filter; seccomp filters are sealed and can only be made more restrictive.  The custom profile works the same way: it replaces Docker's default filter at startup, not at runtime.

This is also the recommended form for **nested simulation** (simulacra running inside simulacra): when the inner simulacra uses real kernel namespaces, the outer supervisor can classify namespace-creating syscalls as `SCMP_ACT_ALLOW` rather than intercepting and emulating them, reducing overhead from ~10–50µs per syscall to near-zero BPF filter cost at each nesting level.

**`--security-opt seccomp=unconfined` (auto-hardened):**

If you must disable Docker's seccomp entirely, simulacra detects the absence of an outer filter at startup (`prctl(PR_GET_SECCOMP) == 0`) and self-applies its embedded seccomp profile (source: `pkg/seccomp/seccomp.json`) automatically.  No operator action required -- the effect is the same as the Recommended form above.  Note: this is not a recommended deployment posture (prefer the Recommended form instead); it is a safety net for environments where `seccomp=unconfined` is required for other reasons.

**Bare host (simulacra as a better chroot):**

Running simulacra directly on the host -- not inside a Docker container -- positions it as a replacement for `chroot`: filesystem confinement plus syscall interception, virtual namespaces, and fakeroot, without requiring a privileged daemon or `CAP_SYS_CHROOT`.  `PTRACE_TRACEME` needs no capability, so simulacra can run as an unprivileged user.  With root or `CAP_SYS_ADMIN` available, all isolation dimensions become kernel-enforced and there are no outer seccomp constraints to work around.  Auto-application of the seccomp profile also applies here (bare-host has no outer filter by definition).

## Known Gaps and Limitations

See [DESIGN.md § Security Model](DESIGN.md#security-model) for the complete gap analysis, including severity ratings and implementation status for each known isolation gap.

The two most important gaps to understand before deploying:

- **`--unknown-syscall=passthrough+log`** causes unrecognized syscalls -- including kernel keyring operations -- to execute on the real kernel unmediated.  This is the default until Phase 5; from then the default (`enosys+log`) prevents it, and passthrough mode is an explicit opt-in.
- **Supervisor bugs break isolation.** simulacra is not designed to contain adversarial code in the way that hardware virtualization can.  A guest that exploits a supervisor bug can potentially break all isolation guarantees.

## What simulacra Does Not Provide

- **Containment against adversarial guests that exploit supervisor bugs.** The supervisor has full read/write access to guest process memory and is a large trusted computing base.
- **Protection when the outer container has `CAP_SYS_PTRACE`.** A process that can ptrace the supervisor can break all isolation.
- **Resource exhaustion limits.** simulacra virtualizes `setrlimit`/`getrlimit`/`prlimit64` so guests see correct virtual limits, but does not prevent guests from exhausting HOST resources (fork bombs, unbounded memory).  Use host-level cgroups or ulimits for containment.

## Plugins

The plugin API is explicitly experimental.  The security model for plugins -- including trust boundaries, isolation guarantees, and capability grants -- is not yet defined.  Vulnerability reports about plugin isolation are welcome but may be deferred while the interface stabilizes.
