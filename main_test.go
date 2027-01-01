package main

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/values-conflict/simulacra/pkg/simulation"
)

// execute runs the command tree with args, returning its output.  The run subcommand is stubbed to record the guest command line instead of launching it.
func execute(t *testing.T, args ...string) (out string, guest []string) {
	t.Helper()
	root := newRootCmd()
	run, _, err := root.Find([]string{"run"})
	if err != nil {
		t.Fatal(err)
	}
	run.RunE = func(_ *cobra.Command, a []string) error {
		guest = a
		return nil
	}
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetArgs(args)
	if err := root.Execute(); err != nil {
		t.Fatalf("simulacra %s: %v", strings.Join(args, " "), err)
	}
	return buf.String(), guest
}

func TestHelpForms(t *testing.T) {
	rootHelp, _ := execute(t, "--help")
	runHelp, _ := execute(t, "run", "--help")
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"-h"}, rootHelp},
		{[]string{"-?"}, rootHelp},
		{[]string{"help"}, rootHelp},
		{[]string{"help", "run"}, runHelp},
		{[]string{"run", "-h"}, runHelp},
		{[]string{"run", "-?"}, runHelp},
		{[]string{"-?", "run"}, runHelp},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			got, guest := execute(t, tt.args...)
			if got != tt.want {
				t.Errorf("output:\n%s\nwant:\n%s", got, tt.want)
			}
			if guest != nil {
				t.Errorf("guest launched with %q, want help only", guest)
			}
		})
	}
	if strings.Contains(runHelp, "-?") {
		t.Errorf("the -? alias must stay out of flag listings:\n%s", runHelp)
	}
}

// "--" stands in for "run", with only the global flags before it
func TestDashShorthand(t *testing.T) {
	tests := []struct {
		args  []string
		guest []string // nil = expect an error
	}{
		{[]string{"--", "ls", "-?", "--version"}, []string{"ls", "-?", "--version"}},
		{[]string{"--log-level", "info", "--debug", "--", "ls"}, []string{"ls"}},
		{[]string{"--", "run"}, []string{"run"}},
		{[]string{"run", "--log-level", "info", "ls"}, []string{"ls"}},
		{[]string{"--"}, nil},
		{[]string{"ls"}, nil},
		{[]string{"ls", "--", "ls"}, nil},
		{[]string{"--ulimit", "nofile=1", "--", "ls"}, nil},
		{[]string{"--log-level", "info", "--log-level", "debug", "--", "ls"}, nil},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			root := newRootCmd()
			run, _, err := root.Find([]string{"run"})
			if err != nil {
				t.Fatal(err)
			}
			var guest []string
			run.RunE = func(_ *cobra.Command, a []string) error {
				guest = a
				return nil
			}
			root.SetArgs(tt.args)
			err = root.Execute()
			if (err != nil) != (tt.guest == nil) || !slices.Equal(guest, tt.guest) {
				t.Errorf("guest command = %q, error = %v; want %q", guest, err, tt.guest)
			}
		})
	}
}

// help flags after the guest command belong to the guest
func TestHelpFlagsPassToGuest(t *testing.T) {
	_, guest := execute(t, "run", "ls", "-?", "-h", "--version")
	if want := []string{"ls", "-?", "-h", "--version"}; !slices.Equal(guest, want) {
		t.Errorf("guest command = %q, want %q", guest, want)
	}
}

func TestVersionForms(t *testing.T) {
	want, _ := execute(t, "version")
	if !strings.HasPrefix(want, "simulacra version ") {
		t.Fatalf("version output = %q", want)
	}
	for _, flag := range []string{"--version", "-v"} {
		if got, _ := execute(t, flag); got != want {
			t.Errorf("simulacra %s = %q, want %q", flag, got, want)
		}
	}
}

func TestUserFlag(t *testing.T) {
	tests := []struct {
		args     []string
		uid, gid uint32
	}{
		{nil, uint32(os.Geteuid()), uint32(os.Getegid())}, // the host's own, whoever runs simulacra
		{[]string{"--user", "1000:1001"}, 1000, 1001},
		{[]string{"--user", "4294967295:0"}, 4294967295, 0},
	}
	for _, tt := range tests {
		var f runFlags
		flags := pflag.NewFlagSet("run", pflag.ContinueOnError)
		f.register(flags)
		var cfg simulation.Config
		if err := flags.Parse(tt.args); err != nil {
			t.Fatal(err)
		}
		if err := f.apply(&cfg, nil); err != nil {
			t.Fatal(err)
		}
		if cfg.VirtualUID != tt.uid || cfg.VirtualGID != tt.gid {
			t.Errorf("%q: identity %d:%d, want %d:%d", tt.args, cfg.VirtualUID, cfg.VirtualGID, tt.uid, tt.gid)
		}
	}
}

// The names that uname reports are the simulation's when the flags give them, and left to the host's when they do not.
func TestHostnameAndUnameMachineFlags(t *testing.T) {
	tests := []struct {
		args              []string
		hostname, machine string
	}{
		{nil, "", ""},
		{[]string{"--hostname", "spoon"}, "spoon", ""},
		{[]string{"--uname-machine", "aarch64"}, "", "aarch64"},
		{[]string{"--hostname", "spoon", "--uname-machine", "armv7l"}, "spoon", "armv7l"},
	}
	for _, tt := range tests {
		var f runFlags
		flags := pflag.NewFlagSet("run", pflag.ContinueOnError)
		f.register(flags)
		var cfg simulation.Config
		if err := flags.Parse(tt.args); err != nil {
			t.Fatal(err)
		}
		if err := f.apply(&cfg, nil); err != nil {
			t.Fatal(err)
		}
		if cfg.Hostname != tt.hostname || cfg.UnameMachine != tt.machine {
			t.Errorf("%q: hostname %q and machine %q, want %q and %q", tt.args, cfg.Hostname, cfg.UnameMachine, tt.hostname, tt.machine)
		}
	}
}

// The capability flags are repeatable and reach the configuration as they were given, which is where their names are checked, and a run whose flags conflict does not start.
func TestCapabilityFlags(t *testing.T) {
	var f runFlags
	flags := pflag.NewFlagSet("run", pflag.ContinueOnError)
	f.register(flags)
	var cfg simulation.Config
	if err := flags.Parse([]string{"--cap-drop", "ALL", "--cap-add", "net_admin", "--cap-add", "CAP_CHOWN"}); err != nil {
		t.Fatal(err)
	}
	if err := f.apply(&cfg, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.CapAdd, []string{"net_admin", "CAP_CHOWN"}) || !slices.Equal(cfg.CapDrop, []string{"ALL"}) {
		t.Errorf("added %q and dropped %q", cfg.CapAdd, cfg.CapDrop)
	}
	if sim, err := simulation.NewSimulation(cfg); err != nil {
		t.Errorf("a configuration that drops every capability and adds two was refused: %v", err)
	} else {
		sim.Close()
	}

	cfg.CapDrop = []string{"chown"}
	if sim, err := simulation.NewSimulation(cfg); err == nil {
		sim.Close()
		t.Error("a capability that is added and dropped was taken")
	}
}

// --no-new-privileges is a flag with an alias, and the guest is the one that has it.
func TestNoNewPrivilegesFlag(t *testing.T) {
	for _, args := range [][]string{nil, {"--no-new-privileges"}, {"--nnp"}} {
		var f runFlags
		flags := pflag.NewFlagSet("run", pflag.ContinueOnError)
		f.register(flags)
		var cfg simulation.Config
		if err := flags.Parse(args); err != nil {
			t.Fatal(err)
		}
		if err := f.apply(&cfg, nil); err != nil {
			t.Fatal(err)
		}
		if want := len(args) > 0; cfg.NoNewPrivileges != want {
			t.Errorf("%q: NoNewPrivileges = %v, want %v", args, cfg.NoNewPrivileges, want)
		}
	}
}

func TestRunFlags(t *testing.T) {
	host := []string{"HOME=/h", "TERM=t"}
	tests := []struct {
		name    string
		args    []string
		environ []string // nil = expect an error
	}{
		{"inherit", nil, host},
		{"clear", []string{"--env-clear"}, []string{}},
		{"in-memory", []string{"--in-memory"}, host},
		{"clear applies before edits wherever it appears", []string{"--env", "A=1", "--env-clear", "--env", "TERM"}, []string{"A=1", "TERM=t"}},
		{"env and env-unset keep their relative order", []string{"--env-clear", "--env", "A=1", "--env-unset", "A", "--env", "B=2"}, []string{"B=2"}},
		{"env-unset with a value", []string{"--env-unset", "A=1"}, nil},
		{"duplicate ulimit resource", []string{"--ulimit", "nofile=1", "--ulimit", "nofile=2"}, nil},
		{"soft limit above hard", []string{"--ulimit", "nofile=2:1"}, nil},
		{"unknown pid mode", []string{"--pid", "private"}, nil},
		{"single-valued flag twice", []string{"--unknown-syscall", "enosys", "--unknown-syscall", "enosys"}, nil},
		{"workdir twice", []string{"--workdir", "/a", "--workdir", "/b"}, nil},
		{"workdir under two names", []string{"-w", "/a", "--chdir", "/b"}, nil},
		{"hostname twice", []string{"--hostname", "a", "--hostname", "b"}, nil},
		{"uname-machine twice", []string{"--uname-machine", "a", "--uname-machine", "b"}, nil},
		{"user without a GID", []string{"--user", "1000"}, nil},
		{"user by name", []string{"--user", "root:root"}, nil},
		{"negative user", []string{"--user", "-1:0"}, nil},
		{"user beyond uint32", []string{"--user", "4294967296:0"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var f runFlags
			flags := pflag.NewFlagSet("run", pflag.ContinueOnError)
			f.register(flags)
			var cfg simulation.Config
			err := flags.Parse(tt.args)
			if err == nil {
				err = f.apply(&cfg, host)
			}
			if tt.environ == nil {
				if err == nil {
					t.Fatal("want an error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(cfg.Environ, tt.environ) {
				t.Errorf("environment = %q, want %q", cfg.Environ, tt.environ)
			}
		})
	}
}

// --in-memory is the simulation's InMemory option.
func TestInMemoryFlag(t *testing.T) {
	var f runFlags
	flags := pflag.NewFlagSet("run", pflag.ContinueOnError)
	f.register(flags)
	if err := flags.Parse([]string{"--in-memory"}); err != nil {
		t.Fatal(err)
	}
	var cfg simulation.Config
	if err := f.apply(&cfg, nil); err != nil {
		t.Fatal(err)
	}
	if !cfg.InMemory {
		t.Error("--in-memory did not set Config.InMemory")
	}
}
