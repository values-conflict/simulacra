package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx"
)

func TestValidPath(t *testing.T) {
	for _, ok := range []string{".", "..", "/a", "./a", "../a"} {
		if err := validPath(ok); err != nil {
			t.Errorf("validPath(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"a/b", ".hidden", ""} {
		if err := validPath(bad); err == nil {
			t.Errorf("validPath(%q) = nil, want error", bad)
		}
	}
}

func TestAddMount(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		wantErr string
		check   func(t *testing.T, l *layerSpec)
	}{
		{name: "bind", in: "type=bind,src=/x,dst=/y,ro", check: func(t *testing.T, l *layerSpec) {
			if len(l.mounts) != 1 || !l.mounts[0].readOnly || l.mounts[0].src != "/x" || l.mounts[0].dst != "/y" {
				t.Errorf("mounts = %+v", l.mounts)
			}
		}},
		{name: "aliases", in: "type=bind,source=/x,target=/y", check: func(t *testing.T, l *layerSpec) {
			if len(l.mounts) != 1 {
				t.Errorf("mounts = %+v", l.mounts)
			}
		}},
		{name: "whole-field CSV quoting (Docker style) keeps a comma in a path", in: `type=tmpfs,"dst=/a,b",size=2MiB`, check: func(t *testing.T, l *layerSpec) {
			if l.mounts[0].dst != "/a,b" || l.mounts[0].size != 2<<20 {
				t.Errorf("mount = %+v", l.mounts[0])
			}
		}},
		{name: "dst=/ bind is root", in: "type=bind,src=/r,dst=/", check: func(t *testing.T, l *layerSpec) {
			if l.root != "/r" || len(l.mounts) != 0 {
				t.Errorf("root = %q mounts = %+v", l.root, l.mounts)
			}
		}},
		{name: "dst=/ bind overlay is an overlay layer", in: "type=bind,src=/o,dst=/,overlay,ro", check: func(t *testing.T, l *layerSpec) {
			if len(l.overlays) != 1 || !l.overlays[0].readOnly {
				t.Errorf("overlays = %+v", l.overlays)
			}
		}},
		{name: "dst=/ tmpfs overlay is --in-memory", in: "type=tmpfs,dst=/,overlay", check: func(t *testing.T, l *layerSpec) {
			if !l.inMemory {
				t.Error("inMemory not set")
			}
		}},
		{name: "ro+rw", in: "type=bind,src=/x,dst=/y,ro,rw", wantErr: "mutually exclusive"},
		{name: "tmpfs src", in: "type=tmpfs,src=/x,dst=/y", wantErr: "not valid for type=tmpfs"},
		{name: "bind no src", in: "type=bind,dst=/y", wantErr: "src= is required"},
		{name: "bare relative", in: "type=bind,src=x,dst=/y", wantErr: "ambiguous path"},
		{name: "unknown type", in: "type=devtmpfs,dst=/y", wantErr: "unknown mount type"},
		{name: "unknown option", in: "type=bind,src=/x,dst=/y,frobnicate", wantErr: "unknown option"},
		{name: "unmodelled option is unsupported", in: "type=bind,src=/x,dst=/y,noexec", wantErr: errUnsupported.Error()},
		{name: "overlay below / is unsupported", in: "type=bind,src=/x,dst=/y,overlay", wantErr: errUnsupported.Error()},
		{name: "bad size suffix", in: "type=tmpfs,dst=/y,size=1T", wantErr: "unrecognized size"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var l layerSpec
			err := l.addMount(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("addMount(%q) = %v, want error containing %q", tt.in, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("addMount(%q) = %v", tt.in, err)
			}
			tt.check(t, &l)
		})
	}
}

func TestDuplicateBase(t *testing.T) {
	var l layerSpec
	if err := l.addRoot("/a"); err != nil {
		t.Fatal(err)
	}
	if err := l.addMount("type=bind,src=/b,dst=/"); err == nil || !strings.Contains(err.Error(), "duplicate base mount") {
		t.Fatalf("second base = %v, want duplicate base error", err)
	}
}

func TestParseUser(t *testing.T) {
	for in, want := range map[string]string{"0:0": "", "1000:1000": "", "1000": "GID is required", "root:root": "username lookup", "-1:0": "non-negative", "99999999999:0": "exceeds uint32"} {
		_, _, err := parseUser(in)
		switch {
		case want == "" && err != nil:
			t.Errorf("parseUser(%q) = %v", in, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("parseUser(%q) = %v, want %q", in, err, want)
		}
	}
}

func TestBuildEnv(t *testing.T) {
	t.Setenv("SIMGVX_KEEP", "1")
	t.Setenv("SIMGVX_DROP", "1")
	got := buildEnv(&runFlags{envUnset: []string{"SIMGVX_DROP"}, envs: []string{"SIMGVX_NEW=2"}})
	has := func(kv string) bool {
		for _, e := range got {
			if e == kv {
				return true
			}
		}
		return false
	}
	if !has("SIMGVX_KEEP=1") || has("SIMGVX_DROP=1") || !has("SIMGVX_NEW=2") {
		t.Errorf("env = %v", got)
	}
	if clear := buildEnv(&runFlags{envClear: true, envs: []string{"A=b"}}); len(clear) != 1 || clear[0] != "A=b" {
		t.Errorf("env-clear = %v", clear)
	}
}

// fakeRoot builds a merged-/usr style tree: usr/bin, bin -> usr/bin, lib -> /usr/lib (absolute link, must be re-rooted), plus proc/sys/dev that must be skipped.
func fakeRoot(t *testing.T) string {
	t.Helper()
	r := t.TempDir()
	for _, d := range []string{"usr/bin", "usr/lib", "etc", "proc", "sys", "dev", "var/lib"} {
		if err := os.MkdirAll(filepath.Join(r, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("usr/bin", filepath.Join(r, "bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/lib", filepath.Join(r, "lib")); err != nil {
		t.Fatal(err)
	}
	// escapes the root lexically: must be skipped, not followed
	if err := os.Symlink("/nonexistent-elsewhere", filepath.Join(r, "dangling")); err != nil {
		t.Fatal(err)
	}
	return r
}

func byDst(ms []gvx.Mount) map[string]gvx.Mount {
	out := map[string]gvx.Mount{}
	for _, m := range ms {
		out[m.GuestPath] = m
	}
	return out
}

func TestRootMountsPassthrough(t *testing.T) {
	r := fakeRoot(t)
	l := layerSpec{root: r}
	ms, err := l.gvxMounts(slogCtx{})
	if err != nil {
		t.Fatal(err)
	}
	got := byDst(ms)
	for _, want := range []string{"/usr", "/etc", "/var", "/bin", "/lib"} {
		m, ok := got[want]
		if !ok {
			t.Fatalf("missing mount %s in %v", want, ms)
		}
		if m.Kind != gvx.MountBind || m.PermMode != gvx.HostPermHost || m.SymlinkMode != gvx.SymlinkHost {
			t.Errorf("%s = %+v, want host-mode bind", want, m)
		}
	}
	for _, skipped := range []string{"/proc", "/sys", "/dev", "/dangling"} {
		if _, ok := got[skipped]; ok {
			t.Errorf("%s must not be mounted", skipped)
		}
	}
	if got["/bin"].HostPath != filepath.Join(r, "usr/bin") {
		t.Errorf("/bin resolves to %q", got["/bin"].HostPath)
	}
	if got["/lib"].HostPath != filepath.Join(r, "usr/lib") {
		t.Errorf("absolute link /lib resolves to %q, want it re-rooted at the base", got["/lib"].HostPath)
	}
}

func TestRootMountsInMemoryAndReadOnly(t *testing.T) {
	r := fakeRoot(t)
	l := layerSpec{root: r, inMemory: true, readOnly: true}
	ms, err := l.gvxMounts(slogCtx{})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if m.Kind != gvx.MountOverlay || m.UpperImagePath != "" || !m.ReadOnly {
			t.Errorf("%s = %+v, want ephemeral read-only overlay", m.GuestPath, m)
		}
	}
}

func TestOverlayUpperIsCarvedOut(t *testing.T) {
	r := fakeRoot(t)
	// upper lives inside the root it overlays -- the implicit-/ situation
	upper := filepath.Join(r, "var", "lib", "state")
	l := layerSpec{root: r, overlays: []overlayLayer{{path: upper}}}
	ms, err := l.gvxMounts(slogCtx{})
	if err != nil {
		t.Fatal(err)
	}
	got := byDst(ms)
	if _, ok := got["/var"]; ok {
		t.Error("/var must be expanded, not mounted whole, so the upper is not inside a lower")
	}
	for _, m := range ms {
		if within(m.HostPath, upper) {
			t.Errorf("mount %s lower %q contains the upper %q", m.GuestPath, m.HostPath, upper)
		}
		if m.Kind == gvx.MountOverlay && !strings.HasPrefix(m.UpperImagePath, upper) {
			t.Errorf("%s upper image %q not under %q", m.GuestPath, m.UpperImagePath, upper)
		}
	}
	if _, err := os.Stat(upper); err != nil {
		t.Errorf("topmost writable overlay dir must be auto-created: %v", err)
	}
}

func TestUnsupportedLayerStacks(t *testing.T) {
	r := fakeRoot(t)
	for name, l := range map[string]layerSpec{
		"two overlays":        {root: r, overlays: []overlayLayer{{path: "/a"}, {path: "/b"}}},
		"overlay + in-memory": {root: r, overlays: []overlayLayer{{path: "/a"}}, inMemory: true},
		"read-only overlay":   {root: r, overlays: []overlayLayer{{path: "/a", readOnly: true}}},
		"--read-only overlay": {root: r, overlays: []overlayLayer{{path: "/a"}}, readOnly: true},
	} {
		if _, err := l.gvxMounts(slogCtx{}); !errors.Is(err, errUnsupported) {
			t.Errorf("%s: err = %v, want errUnsupported", name, err)
		}
	}
}

func TestExplicitMountReplacesRootDerivedAndChecksMountpoint(t *testing.T) {
	r := fakeRoot(t)
	src := t.TempDir()

	l := layerSpec{root: r, mounts: []mountEntry{{kind: "bind", src: src, dst: "/etc"}}}
	ms, err := l.gvxMounts(slogCtx{})
	if err != nil {
		t.Fatal(err)
	}
	if m := byDst(ms)["/etc"]; m.HostPath != src {
		t.Errorf("/etc = %+v, want the explicit mount to replace the root-derived one", m)
	}

	// missing mountpoint under a passthrough bind: error, not a host-side mkdir
	l = layerSpec{root: r, mounts: []mountEntry{{kind: "bind", src: src, dst: "/etc/nope"}}}
	if _, err := l.gvxMounts(slogCtx{}); err == nil || !strings.Contains(err.Error(), "does not exist on the host") {
		t.Errorf("missing mountpoint err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(r, "etc", "nope")); err == nil {
		t.Error("translator must never create the mountpoint on the host")
	}

	// same dst under --in-memory is fine: the tmpfs upper makes it virtual
	l = layerSpec{root: r, inMemory: true, mounts: []mountEntry{{kind: "bind", src: src, dst: "/etc/nope"}}}
	if _, err := l.gvxMounts(slogCtx{}); err != nil {
		t.Errorf("in-memory mountpoint err = %v", err)
	}
}

func TestResolveCaps(t *testing.T) {
	has := func(m map[string]bool, c string) bool { return m[c] }

	root, err := resolveCaps(nil, nil, true)
	if err != nil || !has(root, "NET_RAW") || len(root) != len(capNames) {
		t.Fatalf("virtual root default = %d caps, %v; want all %d", len(root), err, len(capNames))
	}
	nonroot, err := resolveCaps(nil, nil, false)
	if err != nil || len(nonroot) != 0 {
		t.Fatalf("non-root default = %v, %v; want empty", nonroot, err)
	}
	dropRaw, _ := resolveCaps([]string{"cap_net_raw"}, nil, true)
	if has(dropRaw, "NET_RAW") || !has(dropRaw, "NET_ADMIN") {
		t.Errorf("--cap-drop NET_RAW = %v", dropRaw)
	}
	fromEmpty, _ := resolveCaps([]string{"ALL"}, []string{"NET_RAW"}, true)
	if len(fromEmpty) != 1 || !has(fromEmpty, "NET_RAW") {
		t.Errorf("--cap-drop ALL --cap-add NET_RAW = %v", fromEmpty)
	}

	for name, in := range map[string][2][]string{
		"drop ALL + add ALL": {{"ALL"}, {"ALL"}},
		"redundant drop":     {{"ALL", "KILL"}, nil},
		"redundant add":      {nil, {"ALL", "KILL"}},
		"same cap both ways": {{"KILL"}, {"KILL"}},
		"unknown capability": {nil, {"CAP_FROBNICATE"}},
	} {
		if _, err := resolveCaps(in[0], in[1], true); err == nil {
			t.Errorf("%s: want a startup error", name)
		}
	}
}

// hostSocket makes a real unix socket node, which is what a `--mount type=bind,src=SOCKET` source looks like on the host.
func hostSocket(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", p)
	if err != nil {
		t.Skipf("cannot create a unix socket here: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	return p
}

func TestSocketBindBecomesForward(t *testing.T) {
	r, sock := fakeRoot(t), hostSocket(t)
	l := layerSpec{root: r, inMemory: true, mounts: []mountEntry{{kind: "bind", src: sock, dst: "/run/fwd.sock"}}}
	ms, err := l.gvxMounts(slogCtx{})
	if err != nil {
		t.Fatal(err)
	}
	if len(l.forwards) != 1 || l.forwards[0].GuestPath != "/run/fwd.sock" || l.forwards[0].HostSocket != sock {
		t.Fatalf("forwards = %+v, want one forward /run/fwd.sock -> %s", l.forwards, sock)
	}
	for _, m := range ms {
		if m.GuestPath == "/run/fwd.sock" {
			t.Errorf("a socket must not also be mounted: %+v", m)
		}
	}
}

func TestSocketForwardNeedsAVirtualPlace(t *testing.T) {
	r, sock := fakeRoot(t), hostSocket(t)

	// passthrough root: the guest node would be a socket inode on hostfs, which hostfs cannot create
	l := layerSpec{root: r, mounts: []mountEntry{{kind: "bind", src: sock, dst: "/etc/fwd.sock"}}}
	if _, err := l.gvxMounts(slogCtx{}); err == nil || !strings.Contains(err.Error(), "passthrough") {
		t.Errorf("passthrough: err = %v, want a startup error naming the passthrough directory", err)
	}

	// a --tmpfs is virtual, whichever order the two mounts were declared in
	for name, ms := range map[string][]mountEntry{
		"socket first": {{kind: "bind", src: sock, dst: "/sockets/s"}, {kind: "tmpfs", dst: "/sockets"}},
		"tmpfs first":  {{kind: "tmpfs", dst: "/sockets"}, {kind: "bind", src: sock, dst: "/sockets/s"}},
	} {
		l := layerSpec{root: r, mounts: ms}
		if _, err := l.gvxMounts(slogCtx{}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
