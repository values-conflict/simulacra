//go:build linux

package simulation

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRuntimeCapsSaysWhatTheSupervisorHas(t *testing.T) {
	c := DetectRuntimeCaps()
	if c.IsUID0 != (os.Geteuid() == 0) {
		t.Errorf("IsUID0 = %t for uid %d", c.IsUID0, os.Geteuid())
	}
	if c.HasSysAdmin != c.Has(unix.CAP_SYS_ADMIN) || c.HasMknod != c.Has(unix.CAP_MKNOD) || c.HasNetAdmin != c.Has(unix.CAP_NET_ADMIN) {
		t.Errorf("the named capabilities and Has disagree: %+v", c)
	}
	if os.Geteuid() != 0 && c.Effective != 0 && !c.Has(unix.CAP_CHOWN) {
		t.Logf("capabilities of a user that is not root: %#x", c.Effective)
	}
	// Has is for capabilities of the kernel's: nothing outside them
	all := RuntimeCaps{Effective: ^uint64(0)}
	if !all.Has(0) || !all.Has(63) || all.Has(64) || all.Has(-1) {
		t.Error("Has answers for a capability that does not exist, or not for one that does")
	}
	if (RuntimeCaps{}).Has(unix.CAP_CHOWN) {
		t.Error("a supervisor that was given nothing has CAP_CHOWN")
	}
}

func TestForceCapsIsWhatTheSimulationHas(t *testing.T) {
	forced := RuntimeCaps{IsUID0: true, Effective: 1 << unix.CAP_CHOWN}
	sim, err := NewSimulation(Config{ReadOnly: true, ForceCaps: &forced})
	if err != nil {
		t.Fatal(err)
	}
	defer sim.Close()
	if sim.Caps != forced || !sim.Caps.Has(unix.CAP_CHOWN) || sim.Caps.Has(unix.CAP_FOWNER) {
		t.Errorf("Caps = %+v, want what was forced", sim.Caps)
	}
	plain, err := NewSimulation(Config{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	if plain.Caps != DetectRuntimeCaps() {
		t.Errorf("Caps = %+v, want what the host says", plain.Caps)
	}
}
