# simulacra

> "You take the red pill -- you stay in userspace and I show you how deep the overlay goes."

A userspace Linux kernel emulator.  simulacra intercepts every syscall a guest process makes and services them from userspace, constructing a convincing but entirely fake Linux environment -- a simulacrum whose original (a real privileged kernel) no longer needs to exist.

**Pronunciation:** *sim-yoo-LAH-kra* ('a' as in "father", stress on the third syllable).  Latin plural of *simulacrum* (*sim-yoo-LAH-krum*).

The goal is to make this work correctly, with no special outer privileges, no host kernel cooperation, no `--privileged` -- see [DESIGN.md § Problem Statement](DESIGN.md#problem-statement) for why existing approaches fall short:

```shell
docker run --user 1000:1000 --security-opt no-new-privileges \
    --mount type=bind,src="$PWD/simulacra",dst=/simulacra,ro \
    docker:dind \
    /simulacra run --user 0:0 -- dockerd
```

## Library API

simulacra is library-first.  The Go API is the primary interface; the CLI is a thin layer on top.  Every CLI flag that affects simulation behaviour has a corresponding `SimulationOption`.  See `coding-standards-go.md` for the library-first implementation rules (testability, `os.Exit`/`io.Writer` conventions, separation of UI from library logic).

```go
import "github.com/values-conflict/simulacra/runtime"

rt := runtime.New(
    runtime.WithUser(0, 0),
    runtime.WithOverlay(overlayDir),
)
defer rt.Close()

out, err := rt.Run(ctx, "dockerd")
```

## Requirements

- Linux kernel 5.9+
- Docker 23.0+ (unconditional `ptrace` allow in the default seccomp profile)
- Go 1.25+ to build

---

- [specification (living document)](DESIGN.md)
- [security model and vulnerability reporting](SECURITY.md)
