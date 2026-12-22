//go:build linux && !posix_trap

package compat

import (
	"os"
	"sync"

	"github.com/values-conflict/simulacra/pkg/simulation"
	"golang.org/x/sys/unix"
)

// hostTmpfs is a tmpfs of the host's that a directory can be made in, for the backend "directory" (a directory that programs run from is the first choice), and whether programs do not run from it, which /dev/shm is not in most containers.  It is "" where the host has none.
var hostTmpfs = sync.OnceValues(func() (dir string, noexec bool) {
	for _, d := range []string{os.Getenv("TMPDIR"), "/tmp", "/dev/shm", os.Getenv("XDG_RUNTIME_DIR")} {
		var st unix.Statfs_t
		if d == "" || unix.Statfs(d, &st) != nil || int64(st.Type) != unix.TMPFS_MAGIC || unix.Access(d, unix.W_OK) != nil {
			continue
		}
		if st.Flags&unix.ST_NOEXEC == 0 {
			return d, false
		}
		if dir == "" {
			dir, noexec = d, true
		}
	}
	return dir, noexec
})

// hostMounts says whether the supervisor, as it is run here, can mount a tmpfs, for the backend "mount": it needs CAP_SYS_ADMIN, and a host that allows it (a container's profile may not).
var hostMounts = sync.OnceValue(func() bool {
	if !simulation.DetectRuntimeCaps().HasSysAdmin {
		return false
	}
	v, err := simulation.BuildVFS(simulation.Config{ReadOnly: true, TmpfsBackend: simulation.TmpfsBackendMount, Mounts: []simulation.MountSpec{simulation.TmpfsMount("/probe")}})
	if err != nil {
		return false
	}
	v.Close() //nolint:errcheck // only the probe was wanted
	return true
})

// tmpfsBackends are the in-memory layer with its tmpfs in each of the backends that the host has beside the tree, which is the backend that has none of them.  What they are compared with is the host's kernel, as the others are, and a tmpfs that the kernel keeps is one that a guest cannot tell from the host's: so they are expected to differ as a directory layer does, which is what they are.
func tmpfsBackends(command, base, program string) []Backend {
	var backends []Backend
	if dir, noexec := hostTmpfs(); dir != "" && !(noexec && runsWhatItBuilds[program]) {
		backends = append(backends, Simulacra{Binary: command, Layer: InMemory, Base: base, TmpfsBackend: "directory", TmpfsDir: dir})
	}
	if hostMounts() {
		backends = append(backends, Simulacra{Binary: command, Layer: InMemory, Base: base, TmpfsBackend: "mount"})
	}
	return backends
}

// runsWhatItBuilds are the programs that run what they make in the layer, which a tmpfs that programs do not run from cannot do.
var runsWhatItBuilds = map[string]bool{"dev": true, "par": true}

// ledgerFor is what is known to differ for the backend: a backend that is the host's is a directory layer over a tmpfs, so it differs as that does.
func ledgerFor(program string, backend Backend) map[string]string {
	if s, ok := backend.(Simulacra); ok && s.Layer == InMemory && s.TmpfsBackend != "" {
		return knownDifferences[program]["directory-layer"]
	}
	return knownDifferences[program][backend.Name()]
}
