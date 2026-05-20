# Security

## Reporting Vulnerabilities

Use GitHub's [private vulnerability reporting](https://github.com/values-conflict/simulacra/security/advisories/new)
to report security issues confidentially. We aim to acknowledge reports within 72 hours.

For reports that are clearly out of scope (see below), a public GitHub issue is fine.

## Security Model

simulacra is a **compatibility and capability-expansion tool** that also provides meaningful
isolation guarantees — but those guarantees are not uniform across all dimensions.

### The isolation invariant

simulacra will not modify any kernel resource that is shared outside the supervised process
tree. The outer container's UTS namespace, network namespace, cgroup hierarchy, kernel keyrings,
and system-wide kernel state are never written on behalf of a guest, regardless of what syscalls
the guest makes.

### Kernel-enforced vs supervisor-enforced isolation

Some isolation is structurally enforced by the kernel. Some is enforced by the supervisor's own
implementation. The distinction matters: kernel-enforced isolation holds even in the presence of
supervisor bugs; supervisor-enforced isolation depends on correct implementation.

| Dimension | Enforcement | Condition |
|---|---|---|
| Filesystem isolation | **Kernel** (overlayfs + `openat2(RESOLVE_IN_ROOT)`) | Always |
| Cgroup isolation | **Kernel** (real cgroup subtree) | `--security-opt writable-cgroups` |
| Network isolation | **Kernel** (real network namespace) | Virtual networking enabled (planned) |
| PID isolation | Supervisor-enforced | Always |
| UTS/hostname isolation | Supervisor-enforced | Always |
| IPC/keyring isolation | Supervisor-enforced | Always |
| Credential (fakeroot) isolation | Supervisor-enforced | Always |

For kernel-enforced dimensions, isolation is a structural property that holds even under
supervisor bugs. For supervisor-enforced dimensions, isolation is a correctness property of
the implementation.

### Unknown syscall handling

By default, simulacra returns `ENOSYS` for syscalls not in its interception set or explicit
allow list, and logs them (`--unknown-syscall=enosys+log`). Unknown syscalls fail visibly
rather than silently reaching the real kernel.

`--unknown-syscall=passthrough+log` allows unrecognized syscalls to pass through to the real
kernel. This mode exists for compatibility exploration; it is not appropriate when isolation
matters.

### Supervisor hardening

simulacra limits the blast radius of supervisor bugs by:

- Dropping all capabilities not needed for ongoing operation after setup (retaining only
  `CAP_SYS_PTRACE`, `CAP_MKNOD`, and `CAP_CHOWN`; `CAP_NET_ADMIN` is additionally retained
  when virtual networking is active)
- Confining all filesystem operations derived from guest-provided paths to the overlay using
  `openat2(RESOLVE_IN_ROOT)` — enforced by the kernel, not just by code

These mitigations do not eliminate the supervisor-bug risk inherent to userspace kernel
emulation, but they structurally constrain what a compromised supervisor can do.

## Known Gaps and Limitations

See [DESIGN.md § Security Model](DESIGN.md#security-model) for the complete gap analysis,
including severity ratings and implementation status for each known isolation gap.

The two most important gaps to understand before deploying:

- **`--unknown-syscall=passthrough+log`** causes unrecognized syscalls — including kernel
  keyring operations — to execute on the real kernel unmediated. The default (`enosys+log`)
  prevents this; passthrough mode is an explicit opt-in.
- **Supervisor bugs break isolation.** simulacra is not designed to contain adversarial code
  in the way that hardware virtualization can. A guest that exploits a supervisor bug can
  potentially break all isolation guarantees.

## What simulacra Does Not Provide

- **Containment against adversarial guests that exploit supervisor bugs.** The supervisor has
  full read/write access to guest process memory and is a large trusted computing base.
- **Protection when the outer container has `CAP_SYS_PTRACE`.** A process that can ptrace the
  supervisor can break all isolation.
- **Resource exhaustion limits.** simulacra does not prevent fork bombs or resource exhaustion.
  Use host-level cgroups or ulimits for this.

## Plugins

The plugin API is explicitly experimental. The security model for plugins — including trust
boundaries, isolation guarantees, and capability grants — is not yet defined. Vulnerability
reports about plugin isolation are welcome but may be deferred while the interface stabilizes.
