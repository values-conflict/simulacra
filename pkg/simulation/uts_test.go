package simulation

import (
	"errors"
	"strings"
	"testing"
)

// theHostIs makes the host's own name what name says, for the length of the test.
func theHostIs(t *testing.T, name string, err error) {
	t.Helper()
	was := hostHostname
	hostHostname = func() (string, error) { return name, err }
	t.Cleanup(func() { hostHostname = was })
}

// A name that is not set is the parent's, and at the root the host's as it is when it is asked, not as it was when the namespace was made; one that is set is its own, and setting the empty name gives the delegation back.
func TestUTSNamesDelegateUntilSet(t *testing.T) {
	theHostIs(t, "the-host", nil)
	root := newUTSNamespace(nil)
	child := newUTSNamespace(root)
	grandchild := newUTSNamespace(child)

	for name, ns := range map[string]*UTSNamespace{"root": root, "child": child, "grandchild": grandchild} {
		if got := ns.Hostname(); got != "the-host" {
			t.Errorf("%s host name = %q, want the host's", name, got)
		}
		if got := ns.Domainname(); got != "(none)" {
			t.Errorf("%s domain name = %q, want (none), and never the host's", name, got)
		}
	}

	theHostIs(t, "renamed-host", nil)
	if got := grandchild.Hostname(); got != "renamed-host" {
		t.Errorf("host name after the host was renamed = %q, want the new one: nothing was set", got)
	}

	child.SetHostname("kid")
	child.SetDomainname("nis")
	if got := grandchild.Hostname(); got != "kid" {
		t.Errorf("grandchild host name = %q, want the nearest that is set", got)
	}
	if got := grandchild.Domainname(); got != "nis" {
		t.Errorf("grandchild domain name = %q, want the nearest that is set", got)
	}
	if got := root.Hostname(); got != "renamed-host" {
		t.Errorf("root host name = %q, want it as it was: a child's name goes down and not up", got)
	}

	grandchild.SetHostname("own")
	child.SetHostname("changed")
	if got := grandchild.Hostname(); got != "own" {
		t.Errorf("a name that is set is its own, and a change of the parent's reached it: %q", got)
	}

	grandchild.SetHostname("")
	if got := grandchild.Hostname(); got != "changed" {
		t.Errorf("host name after setting the empty name = %q, want the parent's again", got)
	}
}

// A host that cannot say its name has none to give, which is the empty name and not a failure of the guest's call.
func TestUTSHostThatCannotSayItsName(t *testing.T) {
	theHostIs(t, "", errors.New("no name"))
	if got := newUTSNamespace(nil).Hostname(); got != "" {
		t.Errorf("host name = %q, want the empty name", got)
	}
}

// The names that the configuration gives are the root's, the domain name is "(none)" where it gives none, and a name that cannot be a host's is refused at the start.
func TestNewSimulationSeedsTheUTSNamespace(t *testing.T) {
	theHostIs(t, "the-host", nil)
	sim, err := NewSimulation(Config{ReadOnly: true, Hostname: "spoon", Domainname: "matrix", UnameMachine: "aarch64"})
	if err != nil {
		t.Fatal(err)
	}
	defer sim.Close()
	if got := sim.RootUTSNS.Hostname(); got != "spoon" {
		t.Errorf("host name = %q, want spoon", got)
	}
	if got := sim.RootUTSNS.Domainname(); got != "matrix" {
		t.Errorf("domain name = %q, want matrix", got)
	}
	if sim.UnameMachine != "aarch64" {
		t.Errorf("machine = %q, want aarch64", sim.UnameMachine)
	}

	bare, err := NewSimulation(Config{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer bare.Close()
	if got, host := bare.RootUTSNS.Hostname(), "the-host"; got != host {
		t.Errorf("host name with none given = %q, want the host's", got)
	}
	if got := bare.RootUTSNS.Domainname(); got != "(none)" {
		t.Errorf("domain name with none given = %q, want (none)", got)
	}

	long, nul := strings.Repeat("a", UTSNameMax+1), "a\x00b"
	for what, cfg := range map[string]Config{
		"a host name that is too long":   {ReadOnly: true, Hostname: long},
		"a host name with a NUL":         {ReadOnly: true, Hostname: nul},
		"a domain name that is too long": {ReadOnly: true, Domainname: long},
		"a machine that is too long":     {ReadOnly: true, UnameMachine: long},
	} {
		if s, err := NewSimulation(cfg); err == nil {
			s.Close()
			t.Errorf("%s was taken", what)
		}
	}
	if s, err := NewSimulation(Config{ReadOnly: true, Hostname: strings.Repeat("a", UTSNameMax)}); err != nil {
		t.Errorf("a host name of the longest length was refused: %v", err)
	} else {
		s.Close()
	}
}

// A task is in its parent's namespace unless CLONE_NEWUTS gave it one, a thread too, and a namespace that is made is inside the one it was made from.  The initial process is in the root.
func TestUTSNamespaceOfANewTask(t *testing.T) {
	sim, parent := newTestParent(t)
	if parent.UTS() != sim.RootUTSNS {
		t.Fatal("the initial process is not in the root namespace")
	}
	if got := childProcess(parent, 0).UTS(); got != parent.UTS() {
		t.Error("a forked child is not in its parent's namespace")
	}
	if got := childThread(parent, 0).UTS(); got != parent.UTS() {
		t.Error("a thread is not in its sibling's namespace")
	}

	sim.RootUTSNS.SetHostname("outer")
	for name, child := range map[string]*Process{
		"a child with CLONE_NEWUTS":  childProcess(parent, cloneNewUTS),
		"a thread with CLONE_NEWUTS": childThread(parent, cloneNewUTS),
	} {
		if child.UTS() == parent.UTS() {
			t.Errorf("%s shares its parent's namespace", name)
		}
		if got := child.UTS().Hostname(); got != "outer" {
			t.Errorf("%s sees %q before it sets a name, want the parent's", name, got)
		}
		child.UTS().SetHostname("inner")
		if got := parent.UTS().Hostname(); got != "outer" {
			t.Errorf("%s changed its parent's name to %q", name, got)
		}
	}
}

// Unshare moves the task that did it and no other, whichever flags it has besides, and one that asks for no namespace does not.
func TestUnshareUTSMovesOnlyTheCaller(t *testing.T) {
	sim, parent := newTestParent(t)
	sibling := childThread(parent, 0)
	before := parent.UTS()

	sim.Unshare(parent, cloneFS)
	if parent.UTS() != before {
		t.Error("an unshare of something else moved the task to a namespace of its own")
	}
	sim.Unshare(parent, cloneNewUTS|cloneFS)
	if parent.UTS() == before {
		t.Fatal("unshare(CLONE_NEWUTS) left the task in its namespace")
	}
	if sibling.UTS() != before {
		t.Error("a thread of the process was moved with the one that unshared")
	}
	parent.UTS().SetHostname("moved")
	if got := sibling.UTS().Hostname(); got == "moved" {
		t.Error("the name that the moved task set is the sibling's")
	}
}
