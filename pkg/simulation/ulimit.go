package simulation

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// UlimitResource identifies a resource limit by its kernel RLIMIT_* code.
type UlimitResource int

// The Linux resource limits, with their kernel values.
const (
	RLIMIT_CPU UlimitResource = iota
	RLIMIT_FSIZE
	RLIMIT_DATA
	RLIMIT_STACK
	RLIMIT_CORE
	RLIMIT_RSS
	RLIMIT_NPROC
	RLIMIT_NOFILE
	RLIMIT_MEMLOCK
	RLIMIT_AS
	RLIMIT_LOCKS
	RLIMIT_SIGPENDING
	RLIMIT_MSGQUEUE
	RLIMIT_NICE
	RLIMIT_RTPRIO
	RLIMIT_RTTIME
)

// ulimitNames are the Docker-compatible resource names, indexed by UlimitResource.
var ulimitNames = []string{"cpu", "fsize", "data", "stack", "core", "rss", "nproc", "nofile", "memlock", "as", "locks", "sigpending", "msgqueue", "nice", "rtprio", "rttime"}

// String returns the Docker-compatible name of r.
func (r UlimitResource) String() string {
	if r < 0 || int(r) >= len(ulimitNames) {
		return fmt.Sprintf("unknown(%d)", int(r))
	}
	return ulimitNames[r]
}

// VirtualOnly reports whether r is tracked only in the simulation and never applied to a real process: RLIMIT_NPROC is accounted per host user (applying it would affect processes outside the simulation), and enforcement of RLIMIT_SIGPENDING and RLIMIT_MSGQUEUE is not yet specified.
func (r UlimitResource) VirtualOnly() bool {
	return r == RLIMIT_NPROC || r == RLIMIT_SIGPENDING || r == RLIMIT_MSGQUEUE
}

// ParseUlimitResource converts a Docker-compatible resource name such as "nofile".
func ParseUlimitResource(s string) (UlimitResource, error) {
	if i := slices.Index(ulimitNames, s); i >= 0 {
		return UlimitResource(i), nil
	}
	return 0, fmt.Errorf("unknown ulimit resource %q; valid: %s", s, strings.Join(ulimitNames, ", "))
}

// UlimitEntry is one initial resource limit in [Config.Ulimits].  Use math.MaxUint64 for RLIM_INFINITY.
type UlimitEntry struct {
	Resource UlimitResource
	Soft     uint64
	Hard     uint64
}

// ParseUlimit parses "name=soft[:hard]" in Docker's syntax: a single value sets both limits, and -1 means unlimited.
func ParseUlimit(s string) (UlimitEntry, error) {
	var e UlimitEntry
	name, values, ok := strings.Cut(s, "=")
	if !ok {
		return e, fmt.Errorf("ulimit %q: want name=soft[:hard]", s)
	}
	resource, err := ParseUlimitResource(name)
	if err != nil {
		return e, fmt.Errorf("ulimit %q: %w", s, err)
	}
	soft, hard, ok := strings.Cut(values, ":")
	if !ok {
		hard = soft
	}
	e.Resource = resource
	if e.Soft, err = parseLimit(soft); err != nil {
		return e, fmt.Errorf("ulimit %q: %w", s, err)
	}
	if e.Hard, err = parseLimit(hard); err != nil {
		return e, fmt.Errorf("ulimit %q: %w", s, err)
	}
	return e, e.validate()
}

func parseLimit(s string) (uint64, error) {
	if s == "-1" {
		return math.MaxUint64, nil
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("limit %q is neither a non-negative integer nor -1", s)
	}
	return v, nil
}

func (e UlimitEntry) validate() error {
	if e.Resource < 0 || int(e.Resource) >= len(ulimitNames) {
		return fmt.Errorf("ulimit resource %d out of range", int(e.Resource))
	}
	if e.Soft > e.Hard {
		return fmt.Errorf("ulimit %s: soft limit exceeds hard limit", e.Resource)
	}
	return nil
}
