package simulation

import (
	"math"
	"syscall"
	"testing"
)

// spawn forks a child of parent and registers it.
func spawn(sim *Simulation, parent *Process, hostPID int) *Process {
	vpid, _ := sim.RootPIDNS.Assign(hostPID) // cannot fail this early
	child := NewChildProcess(hostPID, parent, vpid, 0)
	sim.AddProcess(hostPID, child)
	return child
}

func TestReparenting(t *testing.T) {
	tests := []struct {
		name      string
		adopts    bool // the initial process is the kernel's subreaper
		subreaper bool // the grandparent declares itself one
		want      string
	}{
		{"to the initial process", true, false, "init"},
		{"to a declared subreaper", true, true, "grandparent"},
		{"to nobody", false, false, "nobody"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sim, init := newTestParent(t)
			if tt.adopts {
				sim.SetInitAdoptsOrphans()
			}
			grandparent := spawn(sim, init, 200)
			grandparent.SetSubreaper(tt.subreaper)
			parent := spawn(sim, grandparent, 300)
			orphan := spawn(sim, parent, 400)
			sim.RemoveProcess(300, parent, syscall.Rusage{})

			want := map[string]*Process{"init": init, "grandparent": grandparent, "nobody": nil}[tt.want]
			if got := orphan.Parent(); got != want {
				t.Errorf("parent after reparenting = %v, want %s", got, tt.want)
			}
			if _, ok := sim.RootPIDNS.WaitableHostPID(orphan.VirtualPID()); ok != (want != nil) {
				t.Errorf("orphan waitable = %v, want %v", ok, want != nil)
			}
		})
	}
}

// a thread's children belong to its process
func TestForkFromThread(t *testing.T) {
	sim, init := newTestParent(t)
	thread := NewThreadEntry(101, init, 2, 0)
	child := spawn(sim, thread, 200)
	if child.Parent() != init || child.VirtualPPID() != init.VirtualPID() {
		t.Errorf("child of a thread has parent %v, want the thread group leader", child.Parent())
	}
	sim.RemoveThread(thread)
	if sim.LookupByVirtualTID(2) != nil {
		t.Error("exited thread's TID still resolves")
	}
}

func TestTranslation(t *testing.T) {
	sim, init := newTestParent(t)
	child := spawn(sim, init, 200)
	vpid := child.VirtualPID()
	sim.RemoveProcess(200, child, syscall.Rusage{})
	ns := sim.RootPIDNS
	if host, ok := ns.HostTID(vpid); !ok || host != 200 {
		t.Errorf("zombie: HostTID = %d, %v; want 200", host, ok)
	}
	ns.Reaped(200)
	if _, ok := ns.HostTID(vpid); ok {
		t.Error("reaped child still resolves")
	}
	if got, ok := ns.VirtualID(200); !ok || got != vpid {
		t.Errorf("VirtualID of an exited task = %d, %v; want %d for late signals", got, ok, vpid)
	}
}

func TestIdentityNamespace(t *testing.T) {
	sim, err := NewSimulation(Config{ReadOnly: true, PIDHost: true})
	if err != nil {
		t.Fatal(err)
	}
	ns := sim.RootPIDNS
	if vid, err := ns.Assign(4242); err != nil || vid != 4242 {
		t.Errorf("Assign = %d, %v; want the host ID", vid, err)
	}
	if host, ok := ns.HostTID(999); !ok || host != 999 {
		t.Errorf("HostTID of an unsupervised PID = %d, %v; want it unchanged", host, ok)
	}
	if vid, ok := ns.VirtualID(77); !ok || vid != 77 {
		t.Errorf("VirtualID of a host ID = %d, %v; want it unchanged", vid, ok)
	}
	if _, ok := ns.VirtualID(0); ok {
		t.Error("VirtualID of ID 0 is known, which is no task's")
	}
}

func TestAddOverlayLayersAHostPathOverTheRoot(t *testing.T) {
	var c Config
	c.AddOverlay("/some/where")
	if len(c.Mounts) != 1 {
		t.Fatalf("mounts = %v", c.Mounts)
	}
	if m := c.Mounts[0]; m.Type != "bind" || m.Source != "/some/where" || m.Destination != "/" || !m.Overlay {
		t.Errorf("the mount is %+v, want an overlay of /some/where on /", m)
	}
}

func TestParseUlimit(t *testing.T) {
	tests := []struct {
		in      string
		want    UlimitEntry
		wantErr bool
	}{
		{in: "nofile=10:20", want: UlimitEntry{RLIMIT_NOFILE, 10, 20}},
		{in: "nproc=5", want: UlimitEntry{RLIMIT_NPROC, 5, 5}},
		{in: "core=0:-1", want: UlimitEntry{RLIMIT_CORE, 0, math.MaxUint64}},
		{in: "nofile=20:10", wantErr: true},
		{in: "nofile=-1:10", wantErr: true},
		{in: "nofile", wantErr: true},
		{in: "files=1", wantErr: true},
		{in: "nofile=-2", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParseUlimit(tt.in)
			if (err != nil) != tt.wantErr || (!tt.wantErr && got != tt.want) {
				t.Errorf("ParseUlimit(%q) = %+v, %v; want %+v, error %v", tt.in, got, err, tt.want, tt.wantErr)
			}
		})
	}
}
