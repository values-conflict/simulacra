package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/values-conflict/simulacra/pkg/simulation"
)

func TestParseMountFlag(t *testing.T) {
	dir := t.TempDir()
	mode, uid, gid := uint32(0o1777), uint32(1000), uint32(2000)
	tests := []struct {
		value string
		check func(t *testing.T, ms simulation.MountSpec)
		fail  string // what the error says, or "" for none
	}{
		{value: "type=tmpfs,dst=/tmp", check: func(t *testing.T, ms simulation.MountSpec) {
			if ms.Type != "tmpfs" || ms.Destination != "/tmp" || ms.Overlay || ms.ReadOnly != nil || ms.Size != 0 {
				t.Errorf("%+v", ms)
			}
		}},
		{value: "type=tmpfs,destination=/tmp/,size=64MiB,mode=1777,uid=1000,gid=2000,overlay,nosuid,noexec,nodev,ro,noatime", check: func(t *testing.T, ms simulation.MountSpec) {
			if ms.Destination != "/tmp" || ms.Size != 64<<20 || *ms.Mode != mode || *ms.UID != uid || *ms.GID != gid || !ms.Overlay || !ms.NoSUID || !ms.NoExec || !ms.NoDev || ms.ReadOnly == nil || !*ms.ReadOnly || !ms.NoAtime {
				t.Errorf("%+v", ms)
			}
		}},
		{value: "type=tmpfs,target=/t,rw,relatime,strictatime,residual=off,size=1k", check: func(t *testing.T, ms simulation.MountSpec) {
			if ms.ReadOnly == nil || *ms.ReadOnly || !ms.Relatime || ms.Size != 1024 {
				t.Errorf("%+v", ms)
			}
		}},
		{value: "type=tmpfs,dst=/t,nr_inodes=2k", check: func(t *testing.T, ms simulation.MountSpec) {
			if ms.Inodes != 2048 {
				t.Errorf("%+v", ms)
			}
		}},
		{value: "type=tmpfs,dst=/t,uid=5", check: func(t *testing.T, ms simulation.MountSpec) {
			if *ms.UID != 5 || *ms.GID != 0 {
				t.Errorf("uid alone: %d:%d", *ms.UID, *ms.GID)
			}
		}},
		// a bind's dst is its src, as an absolute path, where it says none
		{value: "type=bind,src=" + dir, check: func(t *testing.T, ms simulation.MountSpec) {
			if ms.Source != dir || ms.Destination != dir {
				t.Errorf("src alone: %q at %q, want %q at the same", ms.Source, ms.Destination, dir)
			}
		}},
		{value: "type=bind,src=" + dir + "/../" + filepath.Base(dir) + "/,ro", check: func(t *testing.T, ms simulation.MountSpec) {
			if ms.Source != dir || ms.Destination != dir || ms.ReadOnly == nil || !*ms.ReadOnly {
				t.Errorf("src with dots: %q at %q, want %q at the same", ms.Source, ms.Destination, dir)
			}
		}},
		{value: "type=bind,src=./", check: func(t *testing.T, ms simulation.MountSpec) {
			if wd, _ := os.Getwd(); ms.Source != wd || ms.Destination != wd {
				t.Errorf("src=./: %q at %q, want the working directory at the same", ms.Source, ms.Destination)
			}
		}},
		{value: "type=bind", fail: "src= is required"},
		{value: "type=bind,source=" + dir + ",dst=/b,ro,residual=ro,overlay", check: func(t *testing.T, ms simulation.MountSpec) {
			if ms.Type != "bind" || ms.Source != dir || ms.Destination != "/b" || ms.Residual != simulation.ResidualModeRO || !ms.Overlay || !*ms.ReadOnly {
				t.Errorf("%+v", ms)
			}
		}},
		{value: "type=tmpfs,dst=/t,mpol=interleave:0-3,huge=within_size", check: func(t *testing.T, ms simulation.MountSpec) {
			if ms.Mpol != "interleave:0-3" || ms.Huge != "within_size" {
				t.Errorf("mpol=%q huge=%q", ms.Mpol, ms.Huge)
			}
		}},
		{value: `type=tmpfs,"dst=/a,b"`, check: func(t *testing.T, ms simulation.MountSpec) {
			if ms.Destination != "/a,b" {
				t.Errorf("a quoted field: %q", ms.Destination)
			}
		}},
		{value: "type=bind,src=" + dir + ",dst=/b,residual=false", check: func(t *testing.T, ms simulation.MountSpec) {
			if ms.Residual != simulation.ResidualModeOff {
				t.Errorf("residual = %v", ms.Residual)
			}
		}},

		{value: `type=tmpfs,"dst=/x`, fail: "extraneous or missing"},
		{value: "type=devtmpfs,dst=/dev", fail: "unknown mount type 'devtmpfs'; valid types are bind, tmpfs, and registered plugin names"},
		{value: "dst=/x", fail: "unknown mount type ''"},
		{value: "type=tmpfs", fail: "dst= is required"},
		{value: "type=tmpfs,dst=x", fail: "absolute path"},
		{value: "type=tmpfs,dst=/x,dst=/y", fail: "duplicate option 'dst'"},
		{value: "type=tmpfs,dst=/x,target=/y", fail: "duplicate option 'dst'"},
		{value: "type=tmpfs,dst=/x,ro,rw", fail: "contradict"},
		{value: "type=tmpfs,dst=/x,ro=1", fail: "takes no value"},
		{value: "type=tmpfs,src=/foo,dst=/x", fail: "src= is not valid for type=tmpfs; tmpfs mounts have no source path"},
		{value: "type=bind,dst=/x", fail: "src= is required"},
		{value: "type=bind,src=foo,dst=/x", fail: "ambiguous path"},
		{value: "type=bind,src=/nonexistent-dir-for-test,dst=/x", fail: "not a directory"},
		{value: "type=bind,src=" + dir + ",dst=/x,size=5", fail: "unknown option 'size' for type=bind"},
		{value: "type=bind,src=" + dir + ",dst=/x,residual=recursive", fail: "invalid residual= value"},
		{value: "type=bind,src=" + dir + ",dst=/x,residual", fail: "needs a value"},
		{value: "type=tmpfs,dst=/x,residual=on", fail: "only residual=off is accepted on tmpfs mounts"},
		{value: "type=tmpfs,dst=/x,residual=ro", fail: "only residual=off is accepted on tmpfs mounts"},
		{value: "type=tmpfs,dst=/x,size", fail: "needs a value"},
		{value: "type=tmpfs,dst=/x,size=5T", fail: "unrecognized suffix 'T'"},
		{value: "type=tmpfs,dst=/x,size=abc", fail: "want a number of bytes"},
		{value: "type=tmpfs,dst=/x,size=9223372036854775807GiB", fail: "too large"},
		{value: "type=tmpfs,dst=/x,mode=9", fail: "invalid mode="},
		{value: "type=tmpfs,dst=/x,mode=10000", fail: "invalid mode="},
		{value: "type=tmpfs,dst=/x,mode", fail: "needs a value"},
		{value: "type=tmpfs,dst=/x,uid=-1", fail: "invalid uid="},
		{value: "type=tmpfs,dst=/x,gid=x", fail: "invalid gid="},
		{value: "type=tmpfs,dst=/x,gid", fail: "needs a value"},
		{value: "type=tmpfs,dst=/x,nr_inodes=x", fail: "invalid nr_inodes="},
		{value: "type=tmpfs,dst=/x,nr_inodes", fail: "needs a value"},
		{value: "type=tmpfs,dst=/x,mpol", fail: "needs a value"},
		{value: "type=tmpfs,dst=/x,huge", fail: "needs a value"},
		{value: "type=tmpfs,dst=/x,huge=sometimes", fail: "invalid huge= value"},
		{value: "type=tmpfs,dst=/x,foo", fail: "unknown option 'foo' for type=tmpfs"},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			ms, err := parseMountFlag(tt.value)
			if tt.fail != "" {
				if err == nil || !strings.Contains(err.Error(), tt.fail) {
					t.Fatalf("error = %v, want one saying %q", err, tt.fail)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tt.check(t, ms)
		})
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int64{"0": 0, "4096": 4096, "1k": 1024, "1K": 1024, "2m": 2 << 20, "2M": 2 << 20, "3g": 3 << 30, "3G": 3 << 30, "1KiB": 1024, "5MiB": 5 << 20, "1GiB": 1 << 30, "2TiB": 2 << 40} {
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("parseSize(%q) = %d, %v, want %d", in, got, err, want)
		}
	}
}

func TestParseTmpfsFlag(t *testing.T) {
	ms, err := parseTmpfsFlag("/tmp")
	if err != nil || ms.Type != "tmpfs" || ms.Destination != "/tmp" || ms.Overlay {
		t.Errorf("--tmpfs /tmp = %+v, %v", ms, err)
	}
	ms, err = parseTmpfsFlag("/tmp:overlay,ro,size=1MiB")
	if err != nil || !ms.Overlay || ms.ReadOnly == nil || !*ms.ReadOnly || ms.Size != 1<<20 {
		t.Errorf("--tmpfs /tmp:overlay,ro,size=1MiB = %+v, %v", ms, err)
	}
	ms, err = parseTmpfsFlag("/tmp:rw")
	if err != nil || ms.ReadOnly == nil || *ms.ReadOnly {
		t.Errorf("--tmpfs /tmp:rw = %+v, %v", ms, err)
	}
	for _, bad := range []string{"/tmp:ro,rw", "/tmp:overlay,overlay", "/tmp:bogus", "tmp", "/tmp:size=1T"} {
		if _, err := parseTmpfsFlag(bad); err == nil || !strings.HasPrefix(err.Error(), "--tmpfs "+bad+": ") {
			t.Errorf("--tmpfs %s: error = %v", bad, err)
		}
	}
}

// The four mount flags are one list, in the order they were given, which is the order of the layers.
func TestMountFlagsKeepTheirOrder(t *testing.T) {
	var f runFlags
	flags := pflag.NewFlagSet("run", pflag.ContinueOnError)
	f.register(flags)
	args := []string{"--tmpfs", "/a", "--overlay", "/o1", "--mount", "type=tmpfs,dst=/b", "--root", "/r", "--tmpfs", "/c:ro"}
	if err := flags.Parse(args); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range f.mounts {
		got = append(got, m.flag+" "+m.value)
	}
	want := "--tmpfs /a|--overlay /o1|--mount type=tmpfs,dst=/b|--root /r|--tmpfs /c:ro"
	if strings.Join(got, "|") != want {
		t.Errorf("mounts = %v, want %s", got, want)
	}
	for _, name := range []string{"root", "overlay", "mount", "tmpfs"} {
		if v := flags.Lookup(name).Value; v.String() != "" || v.Type() == "" {
			t.Errorf("--%s has value %q, type %q", name, v.String(), v.Type())
		}
	}
}

// A missing --overlay directory is the upper layer's starting state, and is let through to simulation.BuildVFS (which makes it) only where nothing is over it and the guest may write to it; anywhere else it is the mistake it looks like.
func TestRootMountLetsAMissingUpperLayerThrough(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "upper")
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		flag     string
		value    string
		upper    bool
		readOnly bool
		fail     bool
	}{
		{name: "the topmost overlay", flag: "--overlay", value: missing, upper: true},
		{name: "the topmost overlay, rw", flag: "--overlay", value: missing + ":rw", upper: true},
		{name: "the topmost overlay under --read-only, rw", flag: "--overlay", value: missing + ":rw", upper: true, readOnly: true},
		{name: "the topmost overlay, ro", flag: "--overlay", value: missing + ":ro", upper: true, fail: true},
		{name: "the topmost overlay under --read-only", flag: "--overlay", value: missing, upper: true, readOnly: true, fail: true},
		{name: "an overlay with another over it", flag: "--overlay", value: missing, fail: true},
		{name: "a root", flag: "--root", value: missing, fail: true},
		{name: "a file", flag: "--overlay", value: file, upper: true, fail: true},
	} {
		_, err := rootMount(tc.flag, tc.value, tc.upper, tc.readOnly)
		switch {
		case tc.fail && (err == nil || !strings.Contains(err.Error(), "not a directory")):
			t.Errorf("%s: got %v, want a not-a-directory error", tc.name, err)
		case !tc.fail && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if _, err := os.Stat(missing); err == nil {
		t.Error("parsing the flag made the directory: that is BuildVFS's")
	}
}
