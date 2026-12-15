# simulacra-gvx

A prototype of the simulacra CLI UX on top of [gvx](https://github.com/gfire-sigs/gvx) (a gVisor-derived Go kernel with an embeddable SDK) instead of simulacra's own ptrace supervisor.  It is a separate Go module on purpose: gvx pulls in a very large dependency tree (containerd, wireguard, cilium/ebpf, ...) that must not leak into simulacra's own `go.mod`.

```shell
CGO_ENABLED=0 go build -o simulacra-gvx .
./simulacra-gvx run --in-memory -- sh -c 'uname -sr; id'
```

## What was verified (inside the target environment)

All of this ran inside `docker run --user ... --security-opt no-new-privileges` with the default seccomp profile, no capabilities, and no `/dev/kvm` -- i.e. the environment simulacra targets.  gvx's `systrap` backend works there, and its host self-lockdown (Landlock + seccomp) is on by default.

- `simulacra-gvx run -- CMD` with the host `/` as the guest root, host cwd, host hostname, guest writes passing through to the host, exit codes 125/126/127 and guest exit status propagated.
- `--in-memory` (writes vanish), `--overlay DIR` (writes persist across processes as gvx ext4lite images; the host stays untouched), `--read-only` (EROFS), `--mount type=bind|tmpfs`, `--tmpfs`, `--user UID:GID` (resolves names against the guest's `/etc/passwd`), `--env/--env-unset/--env-clear`, `--network nat|none` (NAT reaches the real internet), `--cap-add/--cap-drop` grammar and conflict rules.  Host unix sockets bind-mounted into the guest (`--mount type=bind,src=SOCKET,...`) connect through to the host.
- **`dockerd` runs unprivileged**, with a plain extracted `docker:dind` rootfs directory as `--root`, and a nested `docker run alpine` works:

  ```shell
  simulacra-gvx run --root ./root --in-memory --user 0:0 --env IPTABLES_MODE=legacy \
      --mount type=tmpfs,dst=/var/lib/docker -- dockerd-entrypoint.sh dockerd
  ```

  gvx's own `rungvx run docker:dind dockerd` also works here, so this is the sandbox's capability and not an artifact of the translation layer.

## How the layers map

gvx has no "host directory as guest `/`" (its root is an empty tmpfs, or an OCI-image overlay) and `Mount.GuestPath` may not be `/`.  `layers.go` therefore expands the `dst=/` stack into one gvx mount per top-level directory of the base (merged-`/usr` symlinks like `/bin -> usr/bin` are resolved lexically inside the base; `/proc`, `/sys`, `/dev` are never mounted from the host because gvx owns them).

| simulacra | gvx |
| :--- | :--- |
| implicit `src=/,dst=/` or `--root DIR` | per-top-level `MountBind`, `perms=host`, `symlinks=host` (writes reach the host) |
| `--in-memory` | per-top-level `MountOverlay`, host dir as read-only lower, tmpfs upper |
| `--overlay DIR` | per-top-level `MountOverlay` with an ext4lite upper image `DIR/<name>.ext4`; DIR itself is carved out of the lowers (gvx refuses an upper inside a lower) so the guest cannot see its own upper |
| `--mount type=bind\|tmpfs` below `/` | `MountBind` / `MountTmpfs` |
| `--read-only`, `:ro` | `ReadOnly` |
| `--mount type=bind,src=SOCKET,dst=PATH` (a host unix socket) | `UnixForward` (guest to host only) served by a pre-lockdown helper process; see "Unix sockets" |
| `--user`, `--env*`, `--hostname`, `--workdir`, `--network` | `User`, `Envv`, `Hostname`, `WorkDir`, `NetworkMode` |
| `--cap-add/--cap-drop NET_RAW` | `NetRaw` + `AllowPacketSocketWrite` |

## Known gaps versus DESIGN.md

Each of these is a startup error or a WARN, never a silent approximation, unless marked otherwise.

- **Directory-shaped, live overlay upper.**  simulacra's `--overlay DIR` is a plain tree plus a Residual that the host can watch; gvx persists an upper only as an ext4lite image, one per top-level mount, so `DIR` holds opaque images instead.  See "A directory-shaped overlay upper is not reachable from outside gvx" below.
- **No read-only persistent overlay.**  `--overlay DIR:ro`, and `--read-only` together with `--overlay`, are startup errors: gvx refuses a read-only overlay that has an upper volume.
- **Only one layer above the base at `/`.**  gvx overlays take one lower and one upper, so multiple `--overlay`s, or `--overlay` combined with `--in-memory`, are errors.
- **`--mount ...,overlay` below `/`.**  simulacra writes into `src`; gvx treats the host directory as an immutable lower.  Inverted semantics, so it is an error.
- **Loose files beside a carved-out upper are invisible.**  Only directories can be mounted, so with `--overlay` the files sitting next to the upper's path (and next to its ancestors) disappear from the guest.
- **Mountpoints inside passthrough host dirs.**  gvx creates a missing mountpoint on the real host (EACCES on root-owned dirs, litter in writable ones); the spec says to synthesize it virtually.  Under a passthrough root this is an explicit error; with `--in-memory`/`--overlay` it works because the tmpfs upper makes it virtual.
- **Capabilities.**  gvx has no per-capability model.  `NET_RAW` is honoured; any other change from the baseline logs a WARN and is not enforced.
- **Not implemented in the prototype**: `--kernel-version` (gvx presents `4.19.0-gvisor` unconditionally), `--uname-machine`, `--time*`, `--pid`, `--cgroup-mode`, `--abstract-sockets`, `--unknown-syscall`, `--plugin`, `--ulimit`, `--no-new-privileges`, `--color`, `--log-output` runtime-failure semantics, the `--` shorthand, and the Residual (`perms=virtual` + `.gvx_meta` is the nearest analogue, but it writes into the host directory).
- **`--env-clear`** still leaves gvx's own `PATH`, `HOME`, `HOSTNAME`.
- **Hostname** is a start-time snapshot of the host's, not live delegation.
- **TTY** is all-or-nothing in gvx (stdin and stdout both a terminal), not per-fd; `tty(1)` does not resolve inside the guest.
- **Exit-code classification** matches gvx's error text (`not found in guest rootfs`, `permission denied`) because the SDK has no sentinel for exec-resolution failures.
- **Spec mismatch found along the way**: DESIGN.md's `--mount` quoting example `label="my,label"` does not parse with Go's `encoding/csv` (a quote cannot start mid-field); Docker-style whole-field quoting (`"label=my,label"`) does, and is what the tests use.  See TODO.md.

## Shaving gaps without forking gvx

gvx is a library linked into this binary, and most of its packages are importable, so "without forking" has three tiers: call something exported, carry a small build-time patch (`go mod vendor` into a scratch directory plus a patch file; `go build -overlay` is refused for anything under `GOMODCACHE`), or fork.  Everything below is tier one.

- **Signals** (`signals.go`): host SIGHUP/SIGINT/SIGQUIT/SIGTERM/SIGUSR1/SIGUSR2/SIGALRM/SIGCONT are proxied to the guest's PID 1 over gvx's own `proc.signal` control RPC.  The control channel is an in-process `net.Pipe` behind a custom `net.Listener` (`Config.ControlListener`), so there is no socket for host lockdown to object to and nothing outside the process can reach it.  If the proxy itself breaks, terminating signals fall back to cancelling the run.  One divergence from real PID 1 semantics: gvx delivers an external SIGTERM to a handler-less PID 1 as a kill (exit 143) where Linux would ignore it.
- **nftables** (`--experimental-nftables`): gvx's docs say nftables is unavailable, but it inherits upstream gVisor's whole nftables netlink front-end and rule interpreter (`pkg/tcpip/nftables`, roughly 12k lines) and only gates it behind the package-level switch `nftables.EnableNFTables()`, which `runsc` flips for its `--TESTONLY-nftables` flag.  That switch is read when the guest netstack is built, so the flag calls it before `gvx.New`.  Upstream marks the package test-only and not thread-safe, so it is off by default and the flag is explicitly experimental.

### What the enabled nftables engine does (measured with a real `nft` v1.1.7 in the guest)

- Tables, chains, and rules round-trip through `nft list ruleset`; `drop` and `accept` verdicts are enforced on real traffic (per-port, per-source-address, IPv4 and IPv6, TCP/UDP/ICMP), counters count real packets, and `flush` takes effect.  `ct state`, `meta l4proto`, and `iifname` match.
- Docker's own `--firewall-backend=nftables` runs end to end: container start, embedded DNS (a DNAT), outbound masquerade, and a published port (`-p 8088:80`).  It needs `net.ipv4.ip_forward=1` set first.
- Legacy-iptables `dockerd` still works with the flag on, so enabling it does not regress the supported path.

### What it does not do, and why that is a wall from the outside

- **Missing expressions**: `reject`, `limit`, `log`, `quota`, `queue`, `redirect`, `meta mark set`, and anonymous sets such as `tcp dport { 22, 80 }` all fail (`ENOENT`/`Not supported`).  The `operation` interface in `pkg/tcpip/nftables` has unexported methods and there is no registry, so no package outside it can add an expression type.  Adding them means a patch to gvx (or an upstream gVisor contribution, which gvx's weekly sync would then deliver for free).
- **Both engines at once panics**: when legacy-iptables NAT rules and nftables NAT rules coexist in one guest, a packet is NAT-ed by both and gvx panics with `packet already had NAT` (this took down the whole process).  A guest that uses one engine is fine; Docker with the nftables backend alone was verified with and without a patch for this panic, and works unpatched.  Do not mix `iptables` and `nft` NAT in one simulation.
- **Process-global**: the switch affects every sandbox in the process.  Fine for this one-sandbox CLI, not for an embedder running several.

## A directory-shaped overlay upper is not reachable from outside gvx

simulacra's `--overlay DIR` is a live, host-visible directory: a host-side editor or watcher sees the guest's writes as they happen.  gvx can only keep an overlay upper in an ext4lite image, one per top-level mount, so `--overlay DIR` here holds those images (fine for persistence across runs, opaque from the host, and mounted exclusively while a guest runs).  Three seams in gvx's public surface looked like they might close the gap, and none does:

- `fs.export` with `upper_only` exports exactly the upper as a tar stream (whiteouts become `.wh.` entries), but it addresses the *root* filesystem's upper, and here the root is a tmpfs with one overlay per top-level directory (`withExportVFS` returns "root filesystem is not an overlay").
- The `Extension` SPI hands an extension the `*vfs.VirtualFilesystem` at kernel attach time, but no mount namespace, credentials, or root dentry, and gvx mounts only filesystems it names itself, so an extension cannot add a guest mount.
- `mount.serve` (a client-served rpcfs) can only attach after boot, over an RPC, and is a bad fit for `/usr`.

### What was tried and removed

An overlay upper image is an ordinary ext4 volume laid out like Linux overlayfs (`upper/` holds the tree, whiteouts are character devices 0:0, replaced directories carry `trusted.overlay.opaque`), so a translator is possible: a short helper gvx sandbox can convert `DIR`'s plain tree plus a `.simulacra-residual.json` into fresh images before a run and back after it.  It was built and it round-tripped ownership, setuid modes, mtimes, whiteouts, opaque directories, symlinks, and device nodes, and survived a SIGKILL of the supervisor.  It was removed anyway: the state is only converted at the edges of a run, never live, which is the one property that makes an overlay an overlay, and it costs O(state) per run (about 1 s for 300 MB) plus several hundred lines and three cooperating processes.  Measured side findings worth keeping:

- gvx's host lockdown (Landlock plus a seccomp allowlist) is irreversible and process-wide.  After the guest's sandbox exists, that process cannot boot a second sandbox (SIGSYS), cannot touch directories that were not mounted into the guest, and cannot even reap an ordinary child (`waitid`/`wait4` are allowed only for children gvx registered).  Any "do something after the guest" step needs a helper process spawned beforehand, which can use a pipe as both its go signal and a dead-man's switch (EOF on the pipe means the supervisor died).
- A FIFO cannot be created on a gvx hostfs bind (`ENOTSUP`).

### FUSE

The guest has `/dev/fuse` and gvx ships a Sentry FUSE driver, so a FUSE server can run inside the guest with no gvx hook, which would otherwise be the one way to serve overlay semantics (lower plus a hostfs-backed upper) live.  Measured with a go-fuse loopback of `/usr`: mount, `readdir`, reads, and writes work, but `exec` of any file on the mount fails with `ENOSYS`, even a static binary, because gvx's `regularFileFD.ConfigureMMap` returns `ENOSYS` (`pkg/sentry/fsimpl/fuse/regular_file.go`); a FUSE mount cannot be the guest's `/`, or contain anything the guest runs.  It is also slow: statting 3000 files took 473 ms against 44 ms on the plain mount, and reading 300 files 261 ms against 53 ms.  `mmap` support in gvx's FUSE driver would make this route viable, at that metadata cost.

### Unix sockets

A guest cannot `bind` a unix socket on a bind-mounted host directory at all (`bind: operation not supported`), even in plain passthrough mode, so sharing sockets through the filesystem does not work in any gvx mode.  What does work is gvx's `UnixForward`, which this binary maps `--mount type=bind,src=HOST_SOCKET,dst=GUEST_PATH` onto automatically (`sockets.go`): gvx binds a listening socket at `dst` in the guest, and each guest `connect()` is relayed to a fresh connection to the host socket.  Verified with 20 concurrent connections, and a vanished host listener fails the guest's connect promptly instead of hanging.

- **One direction only**: guest to host.  A host client cannot connect to a socket the guest listens on.
- **`dst` must be virtual**: gvx creates the guest socket node in its VFS, so under a passthrough host directory (hostfs cannot create socket nodes) it is a startup error naming the directory; `--in-memory`, `--overlay`, or a `dst` under a `--tmpfs` work.
- **The dial runs in a helper process.**  gvx's host lockdown forbids `socket(2)` once the guest's sandbox exists, so a child is spawned beforehand and told the exact set of host paths it may dial (the child side is `rungvx.Main`'s own `__unix-forward-helper`, reused unchanged; the parent side is about 100 lines of control-protocol glue).  The helper cannot be reaped afterwards (`wait4` is also forbidden), so it exits on EOF when the supervisor goes away.

A live overlay upper needs a change inside gvx: a hostfs-backed upper for its overlay driver (whiteouts and opaque flags could live in the hostfs `.gvx_meta` that already stores virtual ownership), `mmap` for its FUSE driver, or a fork.  See TODO.md.

## Next steps if this direction is pursued

- Decide the backend question in TODO.md first; most of the gaps above are either gvx limitations or places where the spec would have to bend.
- Upstream (to gVisor) the missing nftables expressions, starting with `reject` and anonymous sets; gvx picks them up through its weekly sync.
- Replace the string-matching exit-code classification with an upstream sentinel error (a small PR to gvx).
- Make the overlay upper live: an upstream hostfs-backed upper for gvx's overlay driver, `mmap` for its FUSE driver (which would make an in-guest FUSE overlay viable, if slow), or a fork; the `Extension` SPI cannot add a guest mount.
