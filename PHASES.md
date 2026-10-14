# Implementation Phases

This document tracks simulacra's implementation roadmap -- what is delivered in each phase, in what order, and why that order was chosen.  It is a living document during implementation: phases get marked complete, notes get compressed, and deferred work gets re-evaluated.

Post-implementation it serves as architectural history: why this sequencing, what constraints drove it, what was deliberately deferred.  That context is not recoverable from the code alone.

See [DESIGN.md](DESIGN.md) for the architecture and design rationale.  See [Testing Strategy](DESIGN.md#testing-strategy) for the test tier model used across phases.

---

### ~~Phase 0: Skeleton~~

`main.go` shimFlag guard + `shimMain` stub; `Simulation` struct sketch; 24 package stubs with build-tag backends (`linux`/`!linux`/`posix_trap`).  GitHub Actions CI with `go tool` deps, coverage, and `posix-trap` job.  See §CI/CD §Platform in DESIGN.md.

---

### ~~Phase 1: Basic ptrace interception~~

`pkg/ptrace`: three-goroutine `PTRACE_SYSCALL` supervisor (T_ptrace/waitCollect/B_pid); startup invariants (umask, `RLIMIT_NOFILE`); virtual PID table + VirtualFD table (inherited 0/1/2); `prctl(pdeathsig)`, `SIGCHLD` synthesis, `clone` namespace rejection; cobra CLI; `posix_trap` ucontext64 skeleton.

**Deviation from spec:** `PTRACE_SYSEMU` for bootstrap then `PTRACE_SYSCALL` for passthrough fails on Linux 6.6 (`PTRACE_SYSCALL` from a `PTRACE_SYSEMU` stop does not execute the syscall; see `kernel/entry/common.c`).  Phase 1 uses `PTRACE_SYSCALL` throughout; intercepted syscalls redirect `ORIG_RAX` to `SYS_GETPID` at entry and rewrite `RAX` at exit.  Phase 3 switches to seccomp-unotify.

---

### Phase 2: VFS and fakeroot

**Goal:** `simulacra run --user 0:0 ls -la /` shows correct virtual filesystem with correct fake ownership.

All VFS syscalls are served through the existing Phase 1/2 ptrace supervisor (intercept at entry, respond via register rewrite at exit; I/O via `process_vm_readv`/`process_vm_writev`).  The seccomp-unotify fast path and its fd-injection machinery arrive in Phase 3.

**Key note:** when Phase 2 adds `clone()` support, MUST implement `CLONE_CHILD_SETTID`/`CLONE_PARENT_SETTID` virtualTID overwrite at `PTRACE_EVENT_CLONE` time.  Without this, `pthread_join` deadlocks.  See §Virtual Process Model for the protocol.

Implementation -- see DESIGN.md for full specification:

- VFS overlay (mount table, resolution order, UpperBackend, DirBackend/MemBackend): §Virtual Filesystem
- Residual (inode metadata, whiteouts, atomic writes): §Virtual Filesystem → The Residual
- COW atomicity/concurrency, virtual inode number stability: §Virtual Filesystem → Overlay filesystem
- fakeroot (virtual UID/GID, VFS permission checking, chmod/chown/mknod): §fakeroot and Permission Virtualization
- `Config.SupplementaryGroups` wiring into `sharedCreds.virtualGroups`; `getgroups`/`setgroups` interception: §fakeroot and Permission Virtualization

**Test coverage targets:**

- `pkg/vfs`, `pkg/vfs/inode`: 100% coverage; 30+ table-driven path-resolution cases
- Tier 2: `stat /`, `touch` + `stat` in overlay, `ls -la /dev` (synthetic devices)
- `compat` package: emulated vs HostNative stat results match
- CI backends: HostNative; add UML 5.15 at end of phase

---

### Phase 3: Interception v2 (seccomp-unotify)

**Goal:** `simulacra run --there-is-no-spoon ls -la /` behaves identically to Phase 2, faster -- USER_NOTIF passthrough replaces per-syscall `PTRACE_SYSCALL` stops.

Implementation -- see DESIGN.md for full specification:

- `--there-is-no-spoon` shim (re-exec, filter install before execve, bootstrap window): §The Shim → Phase 3 shim sequence
- seccomp-unotify fast path (BPF classification USER_NOTIF/ALLOW, notifier loop, `PTRACE_O_TRACESECCOMP`): §The Shim, §Security Model
- fd injection via `SECCOMP_IOCTL_NOTIF_ADDFD`; MemBackend I/O bypass (injected memfd fds): §Virtual Filesystem → Overlay filesystem
- `SECCOMP_ADDFD_FLAG_SEND` version gate (5.14+ required; fall back to two-step ADDFD+NOTIF_SEND on 5.9–5.13): §Security Model
- Abstract Unix socket isolation (per-Simulation name mangling in the bind/abstract-socket handlers, `--abstract-sockets` policy): §Security Model → Abstract Unix sockets

**Seccomp terminology note:** Phase 3 uses `SECCOMP_RET_USER_NOTIF`, NOT `SCMP_ACT_TRACE`.  They are different: `SCMP_ACT_TRACE` generates a ptrace stop (still slow); `SECCOMP_RET_USER_NOTIF` uses the notifier fd (faster, decoupled from ptrace).  Phase 3 uses USER_NOTIF for intercepted syscalls and `SCMP_ACT_ALLOW` for passthrough.

**Test coverage targets:**

- Tier 2: Phase 2's targets still pass under `--there-is-no-spoon`; performance benchmark (Phase 1/2 ptrace vs Phase 3 unotify) per §Performance benchmarking
- CI backends: HostNative + UML 5.15

---

### Phase 4: Process environment

**Goal:** `simulacra run --user 0:0 bash` works interactively.

**Outer-seccomp caveat (vanilla `docker run`):** `sethostname`, `mount`, `umount`, `unshare`, and `setns` are blocked by Moby's default seccomp profile with ERRNO before USER_NOTIF fires.  Interactive bash works fine; bash scripts calling `hostname -b` or `mount` will fail in vanilla mode.  Requires `--security-opt seccomp=<(simulacra operator seccomp-profile)` or `--security-opt seccomp=unconfined` for full Phase 4 syscall coverage.

Implementation -- see DESIGN.md for full specification:

- `uname()`, virtual kernel version, hostname: §Kernel Version Virtualization
- `clone(CLONE_NEWUTS)` / `unshare(CLONE_NEWUTS)` / `setns(fd, CLONE_NEWUTS)`: graduate Phase 4 per graduation table (§Virtual Process Model).  **Phase 4-specific:** implement minimal CLONE_NEWUTS flag-stripping (`regs.RDI &^= CLONE_NEWUTS` at clone() entry, resume PTRACE_SYSCALL) before Phase 7's generic CLONE_NEW* stripping exists.
- Module registry (`finit_module`/`init_module`): §Module System
- `capget()`/`capset()`: §fakeroot and Permission Virtualization
- `prctl()`, `PR_SET_PDEATHSIG` delivery: §Virtual Process Model.  Note: the `Process.pdeathsig` field is a Phase 1 addition (see Phase 1); Phase 4 completes the DELIVERY logic.
- Seccomp BPF rewriting (TSYNC flag stripping, KILL_THREAD rewrite, ERRNO→ALLOW downgrade): §Security Model
- Sessions/process groups (`setsid`, `setpgid`, `tcsetpgrp`): §Virtual Process Model
- PTY allocation (per-devpts-instance counter, `posix_openpt`, routing via devpts mount scan): §/sys and /dev Virtualization
- `/proc/self/status`, `/proc/self/mountinfo`, `/proc/PID/maps` path-rewriting: §/proc Virtualization
- `/proc/self/cgroup` placeholder (Phase 4: return minimal cgroup stub; full paths Phase 5): §Cgroup Virtualization.  cgroupV1HierarchyIDs canonical table MUST be consistent between `/proc/self/cgroup` and `/proc/self/mountinfo`.
- `gethostname()`/`sethostname()`: §Kernel Version Virtualization

**Test coverage targets:**

- `pkg/module`, `pkg/kernel`, `pkg/seccomp`, `pkg/proc`: 100% coverage
- Tier 2: `id` (fakeroot), `uname -r`, `modprobe overlay`, signal routing (virtual PID 1 SIGTERM immunity)
- CI backends: HostNative + UML 5.15 + UML 6.6

---

### Phase 5: Cgroup virtualization

**Goal:** dockerd starts without crashing on cgroup detection.

Implementation -- see DESIGN.md for full specification:

- Virtual cgroup tree (`CgroupNode`), `statfs` magic numbers, `/proc/self/cgroup`, `/proc/self/mountinfo` cgroup entries: §Cgroup Virtualization
- `lsmod`/`/sys/module/` from module registry: §Module System
- Resource limit enforcement via `prlimit(hostPID, ...)` in Phase 3+ (replaces PTRACE_SYSCALL injection): §Foundational Constraints

**Default cgroup mode:** v2 always, regardless of host version, unless `--cgroup-mode v1` is explicit.

**Test coverage targets:**

- `pkg/cgroup`: 100%; simulate Moby's exact cgroup detection sequence in unit tests
- Tier 2: statfs responses, v1/v2 `/proc/self/cgroup` format, full Moby detection sequence
- CI backends: HostNative + UML 5.15 + UML 6.6

---

### Phase 6: Networking

**Goal:** `simulacra curl https://example.com` works.

**Phase 6 prerequisites:**

- Link endpoint fallback hierarchy: `AF_PACKET` (`pkg/net/link/afpacket`; requires `CAP_NET_RAW` in effective set) → TUN/TAP (requires `CAP_NET_ADMIN`; not in Docker's default capability set) → socket-proxy (`pkg/net/link/proxy`; no caps; TCP/UDP only -- ICMP and guest raw socket traffic has no external reach).  Phase 6 implements all three tiers.
- Alpine Linux (musl 1.2.5) does NOT use clone3 -- valid Phase 6 validation target.
- `NETLINK_SOCK_DIAG` (protocol 4) MUST be implemented in Phase 6 -- return `NLMSG_DONE` with `nlmsg_flags=NLM_F_MULTI`, `nlmsg_seq=request.nlmsg_seq`, `nlmsg_pid=0`.  Without this, runc/containerd's libnetwork hangs indefinitely.

Implementation -- see DESIGN.md for full specification:

- AF_PACKET outgoing-frame suppression (`PACKET_IGNORE_OUTGOING`, dedicated MAC): §Networking → Architecture overview
- gVisor netstack (`gvisor.dev/gvisor/pkg/tcpip`), fdbased link endpoint: §Networking → gVisor netstack
- Netlink server (`NETLINK_ROUTE`, `RTM_GETLINK/GETADDR/GETROUTE/NEWLINK/DELLINK`): §Networking → Netlink server
- Passthrough and supervisor-created fd injection (`SECCOMP_IOCTL_NOTIF_ADDFD`): §Networking
- Virtual interfaces (`dummy`, `veth`), `/sys/class/net/` virtualization: §Networking
- Non-Linux `PacketLink` (`pkg/net/link/translate` TCP/UDP passthrough): §Side Quests / Future Work → Platform portability layer

**Test coverage targets:**

- `pkg/net/netlink`: 100%; table-driven RTM_ message parsing and round-trips
- Tier 2: `ip addr show`, `curl https://example.com`, dummy interface creation
- CI backends: HostNative + UML 5.15 + UML 6.6

---

### Phase 7: First dockerd run

**Goal:** `simulacra run dockerd` can pull an image and run a container.

**Phase 7 notes:**

- glibc-based images work under vanilla `docker run`; Alpine (musl) works without clone3 emulation.  runc 1.2+ CLONE_INTO_CGROUP requires clone3 emulation AND either `--security-opt seccomp=<(simulacra operator seccomp-profile)` or `seccomp=unconfined` (outer Moby seccomp returns ENOSYS for clone3 before USER_NOTIF fires under vanilla docker run).
- **Per-netNS socket dispatch required:** `socket()` handler must route by `Process.netNS` (root netNS → passthrough, nested netNS → gVisor).  See §Networking → Per-netNS socket dispatch.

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

---

### Phase 8: OCI runtime interface

**Goal:** `docker run --runtime simulacra ubuntu bash` works.

Phase 8 v1 uses a shell script (`contrib/oci-runtime/runc.sh`) for `create`/`start`/`state`/`kill`/`delete`.  State persisted to `$XDG_RUNTIME_DIR/simulacra/<id>/` (or `/run/simulacra/<id>/` fallback).  Graduate to Go when `exec` or production reliability is needed.

**`exec` deferred to daemon mode.** The `Container` abstraction is interface-shaped for future daemon-mode exec without redesign.

Implementation -- see DESIGN.md §OCI Runtime Interface for full specification:

- OCI `config.json` parsing (`github.com/opencontainers/runtime-spec/specs-go`)
- OCI state JSON (v1.2.0 §5.2): `ociVersion`, `id`, `status` (creating/created/running/stopped), `pid` (host TGID -- use `Process.hostTGID`, NOT virtualPID(1))
- State directory fallback: `$XDG_RUNTIME_DIR/simulacra/<id>/` → `/run/simulacra/<id>/` → `$TMPDIR/simulacra-<id>/`
- `runtimeArgs: ["oci-runtime"]` in Docker's `daemon.json`

**Test coverage targets:**

- `pkg/oci`: OCI config parsing, lifecycle transitions, state JSON format
- Tier 3: `docker run --runtime simulacra --rm alpine echo hello`, `docker run --user 1000:1000 alpine id`
- CI backends: HostNative + UML 6.6

---

### Phase 9: Plugin system

**Goal:** first external filesystem plugin (ext4) working; built-in plugins refactored to use the same interface.

Implementation -- see DESIGN.md §Plugin System for full specification:

- Plugin registry (priority system), subprocess and Unix socket transports, SCM_RIGHTS fd passing: §Plugin System → Plugin transport
- Feature detection handshake flags (`readonly-exempt`, `supports-writes`, etc.): §Plugin System → Plugin feature detection handshake
- Plugin logging via injected `*slog.Logger` (built-in: direct slog; external: serialized over protocol socket)
- ext4 plugin via `go-diskfs` as first built-in external plugin example
- TCP transport explicitly NOT supported (fd passing is fundamental to the plugin model)

**Test coverage targets:**

- `pkg/plugin`: 100%; registry priority, handshake, capability dispatch, SCM_RIGHTS round-trip
- Tier 2: mount ext4 image, read/write files, plugin priority shadowing

**Note on `--there-is-no-spoon` (Tier 3):** the shim re-exec path requires binary-level testing and is explicitly excluded from Tier 2 coverage.  Tested via Tier 3 only.
