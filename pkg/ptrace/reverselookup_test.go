//go:build linux

package ptrace

import (
	"testing"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// The guest starts where the host's directory is in its tree: the longest source that holds it wins, whether the layer is a root, a mount elsewhere, or an overlay, and the host's own path is the last resort.
func TestReverseLookupCWD(t *testing.T) {
	bind := func(src, dst string, overlay bool) simulation.MountSpec {
		return simulation.MountSpec{Type: "bind", Source: src, Destination: dst, Overlay: overlay}
	}
	for _, tt := range []struct {
		name   string
		mounts []simulation.MountSpec
		cwd    string
		want   string
	}{
		{"no layer: the host's path", nil, "/home/me/proj", "/home/me/proj"},
		{"a root holds it", []simulation.MountSpec{bind("/foo", "/", false)}, "/foo/bar", "/bar"},
		{"the root itself", []simulation.MountSpec{bind("/foo", "/", false)}, "/foo", "/"},
		{"a mount elsewhere holds it", []simulation.MountSpec{bind("/home/me/proj", "/work", false)}, "/home/me/proj/sub", "/work/sub"},
		{"an overlay holds it", []simulation.MountSpec{bind("/srv/world", "/", true)}, "/srv/world/home/me", "/home/me"},
		{"the overlay's own directory is its root", []simulation.MountSpec{bind("/srv/world", "/", true)}, "/srv/world", "/"},
		{"an overlay at a destination", []simulation.MountSpec{bind("/srv/up", "/opt", true)}, "/srv/up/bin", "/opt/bin"},
		{"the longest source wins over a shorter one", []simulation.MountSpec{bind("/srv", "/", false), bind("/srv/world", "/w", true)}, "/srv/world/x", "/w/x"},
		{"a later layer of the same source wins", []simulation.MountSpec{bind("/srv/world", "/a", false), bind("/srv/world", "/b", true)}, "/srv/world/x", "/b/x"},
		{"a name that only starts like a source is not inside it", []simulation.MountSpec{bind("/srv/world", "/", true)}, "/srv/worldwide/x", "/srv/worldwide/x"},
		{"a tmpfs has no source to hold anything", []simulation.MountSpec{{Type: "tmpfs", Destination: "/tmp"}}, "/tmp/x", "/tmp/x"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &supervisor{sim: &simulation.Simulation{Mounts: tt.mounts}}
			if got := s.reverseLookupCWD(tt.cwd); got != tt.want {
				t.Errorf("reverseLookupCWD(%q) = %q, want %q", tt.cwd, got, tt.want)
			}
		})
	}
}
