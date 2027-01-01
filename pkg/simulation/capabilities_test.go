package simulation

import (
	"strings"
	"syscall"
	"testing"
)

// The names are the kernel's, with or without the CAP_ it gives them, in either case, and none of them is another's number.
func TestParseCapability(t *testing.T) {
	for i, name := range capNames {
		for _, spelled := range []string{name, "CAP_" + name, strings.ToLower(name), "cap_" + strings.ToLower(name)} {
			if got, err := ParseCapability(spelled); err != nil || got != i {
				t.Errorf("ParseCapability(%q) = %d, %v, want %d", spelled, got, err, i)
			}
		}
		if CapName(i) != "CAP_"+name {
			t.Errorf("CapName(%d) = %q", i, CapName(i))
		}
	}
	if CapLast != 40 || CapName(CapLast) != "CAP_CHECKPOINT_RESTORE" || CapName(CapLast+1) != "CAP_41" || CapName(-1) != "CAP_-1" {
		t.Errorf("the last capability is %d, %q, and the next is named %q", CapLast, CapName(CapLast), CapName(CapLast+1))
	}
	for _, bad := range []string{"", "NET", "CAP_", "NET ADMIN", "CAP_CAP_NET_RAW", "ALL"} {
		if got, err := ParseCapability(bad); err == nil {
			t.Errorf("ParseCapability(%q) = %d, want an error", bad, got)
		}
	}
	if (AllCaps).Has(CapLast+1) || !(AllCaps).Has(CapLast) || CapSet(0).Has(-1) {
		t.Error("AllCaps does not end at the last capability")
	}
}

// What the flags make of the starting sets, row by row of the table in DESIGN.md: for a root and for any other user, with the ambient set never configured.
func TestCapabilitiesFor(t *testing.T) {
	const net, raw = CapSet(1 << 12), CapSet(1 << 13) // CAP_NET_ADMIN, CAP_NET_RAW
	all := func(c Capabilities) CapSet {
		if c.Effective != c.Permitted || c.Permitted != c.Inheritable || c.Inheritable != c.Bounding {
			t.Errorf("the four sets differ where they were all changed alike: %+v", c)
		}
		return c.Bounding
	}
	root, user := Capabilities{Effective: AllCaps, Permitted: AllCaps, Bounding: AllCaps}, Capabilities{Bounding: AllCaps}

	for name, tt := range map[string]struct {
		root      bool
		add, drop []string
		want      Capabilities
	}{
		"a root with no flags":            {true, nil, nil, root},
		"a user with no flags":            {false, nil, nil, user},
		"a root without a capability":     {true, nil, []string{"net_admin"}, Capabilities{Effective: AllCaps &^ net, Permitted: AllCaps &^ net, Bounding: AllCaps &^ net}},
		"a user with a capability":        {false, []string{"CAP_NET_ADMIN"}, nil, Capabilities{Effective: net, Permitted: net, Inheritable: net, Bounding: AllCaps}},
		"a root with every one dropped":   {true, nil, []string{"all"}, Capabilities{}},
		"a user with every one dropped":   {false, nil, []string{"ALL"}, Capabilities{}},
		"every one dropped and two added": {true, []string{"net_admin", "NET_RAW"}, []string{"ALL"}, Capabilities{Effective: net | raw, Permitted: net | raw, Inheritable: net | raw, Bounding: net | raw}},
		"every one added to a user":       {false, []string{"all"}, nil, Capabilities{Effective: AllCaps, Permitted: AllCaps, Inheritable: AllCaps, Bounding: AllCaps}},
		"every one added but one":         {true, []string{"ALL"}, []string{"net_raw"}, Capabilities{Effective: AllCaps &^ raw, Permitted: AllCaps &^ raw, Inheritable: AllCaps &^ raw, Bounding: AllCaps &^ raw}},
		"a name that is said twice":       {false, []string{"net_raw", "NET_RAW"}, nil, Capabilities{Effective: raw, Permitted: raw, Inheritable: raw, Bounding: AllCaps}},
	} {
		got, err := CapabilitiesFor(tt.root, tt.add, tt.drop)
		if err != nil || got != tt.want {
			t.Errorf("%s: %+v, %v, want %+v", name, got, err, tt.want)
		}
	}
	if got, _ := CapabilitiesFor(false, []string{"ALL"}, nil); all(got) != AllCaps {
		t.Errorf("every capability added is %#x", all(got))
	}

	for name, tt := range map[string]struct {
		add, drop []string
		want      string
	}{
		"an unknown name to add":       {[]string{"net_admn"}, nil, `--cap-add: unknown capability "net_admn"`},
		"an unknown name to drop":      {nil, []string{"FOO"}, `--cap-drop: unknown capability "FOO"`},
		"drop ALL and add ALL":         {[]string{"ALL"}, []string{"all"}, "conflicting capability flags: `--cap-drop ALL` and `--cap-add ALL` cannot both be set"},
		"drop ALL and one more":        {nil, []string{"ALL", "net_raw"}, "redundant capability flag: `--cap-drop net_raw` is already implied by `--cap-drop ALL`"},
		"add ALL and one more":         {[]string{"chown", "all"}, nil, "redundant capability flag: `--cap-add chown` is already implied by `--cap-add ALL`"},
		"one name to add and to drop":  {[]string{"net_raw"}, []string{"CAP_NET_RAW"}, "conflicting capability flags: `--cap-drop CAP_NET_RAW` and `--cap-add CAP_NET_RAW` cannot both be set; to drop all then restore specific ones, use `--cap-drop ALL --cap-add CAP_NET_RAW`"},
		"an unknown name after an ALL": {[]string{"ALL", "FOO"}, nil, `--cap-add: unknown capability "FOO"`},
	} {
		if _, err := CapabilitiesFor(true, tt.add, tt.drop); err == nil || !strings.HasPrefix(err.Error(), tt.want) {
			t.Errorf("%s: %v, want an error that begins %q", name, err, tt.want)
		}
	}
}

// capset follows the kernel's rules and their order: the inheritable set may be raised to what the inheritable and permitted sets have with CAP_SETPCAP and to nothing beyond the bounding set without, the permitted set may only shrink, and the effective set is part of it; what is ambient is cut to what is both permitted and inheritable.
func TestCapset(t *testing.T) {
	const a, b, c = CapSet(1 << 0), CapSet(1 << 1), CapSet(1 << 2)
	setpcap := CapSet(1) << CapSetpcap
	creds := func(caps Capabilities) *SharedCreds { return &SharedCreds{VirtualCaps: caps} }

	t.Run("the permitted set may not grow", func(t *testing.T) {
		p := creds(Capabilities{Effective: a, Permitted: a, Bounding: AllCaps})
		if got := p.Capset(a, a|b, 0); got != syscall.EPERM {
			t.Errorf("growing the permitted set = %v, want EPERM", got)
		}
	})
	t.Run("the effective set is part of the permitted set", func(t *testing.T) {
		p := creds(Capabilities{Effective: a | b, Permitted: a | b, Bounding: AllCaps})
		if got := p.Capset(c, a|b, 0); got != syscall.EPERM {
			t.Errorf("an effective capability that is not permitted = %v, want EPERM", got)
		}
	})
	t.Run("the inheritable set grows only from what is inheritable or permitted, without CAP_SETPCAP", func(t *testing.T) {
		p := creds(Capabilities{Effective: a, Permitted: a | b, Inheritable: c, Bounding: AllCaps})
		if got := p.Capset(a, a|b, c|b); got != 0 {
			t.Errorf("raising to a permitted capability = %v, want 0", got)
		}
		if got := p.Capset(a, a|b, c|b|1<<9); got != syscall.EPERM {
			t.Errorf("raising to one that is neither = %v, want EPERM", got)
		}
	})
	t.Run("with CAP_SETPCAP the inheritable set is bound by the bounding set alone", func(t *testing.T) {
		p := creds(Capabilities{Effective: setpcap, Permitted: setpcap, Bounding: setpcap | a})
		if got := p.Capset(setpcap, setpcap, a); got != 0 {
			t.Errorf("raising to a capability that is bounding = %v, want 0", got)
		}
		if got := p.Capset(setpcap, setpcap, a|b); got != syscall.EPERM {
			t.Errorf("raising to one beyond the bounding set = %v, want EPERM", got)
		}
	})
	t.Run("what is ambient is cut to what is permitted and inheritable", func(t *testing.T) {
		p := creds(Capabilities{Effective: setpcap | a | b, Permitted: setpcap | a | b, Inheritable: a | b, Ambient: a | b, Bounding: AllCaps})
		if got := p.Capset(setpcap|a, setpcap|a, a); got != 0 {
			t.Fatalf("capset = %v", got)
		}
		if got := p.Capabilities().Ambient; got != a {
			t.Errorf("ambient set = %#x, want %#x", got, a)
		}
		want := Capabilities{Effective: setpcap | a, Permitted: setpcap | a, Inheritable: a, Ambient: a, Bounding: AllCaps}
		if got := p.Capabilities(); got != want {
			t.Errorf("sets = %+v, want %+v", got, want)
		}
	})
	t.Run("a refused call changes nothing", func(t *testing.T) {
		start := Capabilities{Effective: a, Permitted: a, Bounding: AllCaps}
		p := creds(start)
		p.Capset(a, a|b, 0)
		if got := p.Capabilities(); got != start {
			t.Errorf("sets after a refusal = %+v, want %+v", got, start)
		}
	})
}

// The bounding set is read for any capability, and only a process that has CAP_SETPCAP may take one out of it, which then stays out.
func TestCapbset(t *testing.T) {
	root := &SharedCreds{VirtualCaps: Capabilities{Effective: AllCaps, Permitted: AllCaps, Bounding: AllCaps}}
	user := &SharedCreds{VirtualCaps: Capabilities{Bounding: AllCaps}}

	if in, valid := root.CapbsetRead(3); !in || !valid {
		t.Errorf("CapbsetRead(3) = %v, %v", in, valid)
	}
	for _, c := range []int{-1, CapLast + 1, 64} {
		if _, valid := root.CapbsetRead(c); valid {
			t.Errorf("CapbsetRead(%d) is valid", c)
		}
		if got := root.CapbsetDrop(c); got != syscall.EINVAL {
			t.Errorf("CapbsetDrop(%d) = %v, want EINVAL", c, got)
		}
	}
	if got := user.CapbsetDrop(3); got != syscall.EPERM {
		t.Errorf("a process without CAP_SETPCAP dropping one = %v, want EPERM", got)
	}
	if got := user.CapbsetDrop(CapLast + 1); got != syscall.EPERM {
		t.Errorf("a process without CAP_SETPCAP dropping one that is none = %v, want EPERM (the kernel asks first)", got)
	}
	if got := root.CapbsetDrop(3); got != 0 {
		t.Fatalf("CapbsetDrop(3) = %v", got)
	}
	if in, _ := root.CapbsetRead(3); in {
		t.Error("a capability that was dropped is in the bounding set")
	}
	if got := root.CapbsetDrop(3); got != 0 {
		t.Errorf("dropping one that is out already = %v, want 0", got)
	}
	if !root.Capable(CapSetpcap) || user.Capable(CapSetpcap) || user.Capable(-1) {
		t.Error("Capable disagrees with the effective set")
	}
}

// A new process has its own copy of the sets, which a change of its own does not reach back to the parent through.
func TestCapabilitiesAreCopiedToAChild(t *testing.T) {
	_, parent := newTestParent(t)
	parent.creds.VirtualCaps = Capabilities{Effective: AllCaps, Permitted: AllCaps, Bounding: AllCaps}
	child := childProcess(parent, 0)
	if got := child.Creds().Capabilities(); got != parent.Creds().Capabilities() {
		t.Fatalf("the child has %+v, want its parent's %+v", got, parent.Creds().Capabilities())
	}
	child.Creds().CapbsetDrop(5)
	if in, _ := parent.Creds().CapbsetRead(5); !in {
		t.Error("a capability dropped by the child is gone from the parent's bounding set")
	}
	thread := childThread(parent, 0)
	parent.Creds().CapbsetDrop(6)
	if in, _ := thread.Creds().CapbsetRead(6); in {
		t.Error("a thread does not share the process's capability sets")
	}
}

// A change of the user IDs changes the capability sets as the kernel's rules do: no ID left at 0 takes the permitted, effective and ambient sets away, an effective ID that leaves 0 takes the effective set away, and one that comes back to 0 takes the permitted set for it; the file-system ID carries the capabilities that concern files, and the bounding set stays as it is.
func TestCapabilitiesFollowTheUserIDs(t *testing.T) {
	const kill, chown = CapSet(1) << 5, CapSet(1) << 0 // CAP_KILL, and CAP_CHOWN which is one of the file ones
	start := func() *SharedCreds {
		c := userCreds(ids{0, 0, 0, 0})
		c.VirtualCaps.Ambient = kill
		return c
	}

	t.Run("setuid away from root", func(t *testing.T) {
		c := start()
		if errno := c.Setuid(1000); errno != 0 {
			t.Fatal(errno)
		}
		if got := c.Capabilities(); got != (Capabilities{Bounding: AllCaps}) {
			t.Errorf("sets = %+v, want none but the bounding set", got)
		}
	})
	t.Run("setreuid away from root", func(t *testing.T) {
		c := start()
		if errno := c.Setreuid(1000, 1000); errno != 0 {
			t.Fatal(errno)
		}
		if got := c.Capabilities(); got != (Capabilities{Bounding: AllCaps}) {
			t.Errorf("sets = %+v, want none but the bounding set", got)
		}
	})
	t.Run("the effective ID alone leaves and comes back", func(t *testing.T) {
		c := start()
		if errno := c.Setresuid(KeepID, 1000, KeepID); errno != 0 {
			t.Fatal(errno)
		}
		if got := c.Capabilities(); got.Effective != 0 || got.Permitted != AllCaps || got.Ambient != kill {
			t.Errorf("after setresuid(-1, 1000, -1): %+v, want the permitted set and the ambient one kept and nothing effective", got)
		}
		if errno := c.Setresuid(KeepID, 0, KeepID); errno != 0 {
			t.Fatal(errno)
		}
		if got := c.Capabilities(); got.Effective != AllCaps {
			t.Errorf("after coming back to 0: effective %#x, want the permitted set", got.Effective)
		}
	})
	t.Run("a change that is refused changes nothing", func(t *testing.T) {
		c := userCreds(ids{1000, 1000, 1000, 1000})
		c.VirtualCaps.Permitted, c.VirtualCaps.Effective = kill, kill
		if errno := c.Setuid(0); errno == 0 {
			t.Fatal("setuid(0) by an unprivileged process was taken")
		}
		if got := c.Capabilities(); got.Permitted != kill || got.Effective != kill {
			t.Errorf("sets = %+v after a refusal", got)
		}
	})
	t.Run("the file-system ID carries the capabilities of files", func(t *testing.T) {
		c := start()
		const setuid = CapSet(1) << 7 // CAP_SETUID, which the call itself takes
		c.VirtualCaps.Effective = kill | chown | setuid
		if was := c.Setfsuid(1000); was != 0 {
			t.Fatalf("the file-system ID was %d", was)
		}
		if got := c.Capabilities(); got.Effective != kill|setuid {
			t.Errorf("effective set = %#x, want only the capabilities that are not about files", got.Effective)
		}
		c.Setfsuid(0)
		if got := c.Capabilities(); got.Effective != kill|setuid|fsCaps {
			t.Errorf("effective set = %#x after the ID came back, want every one about files, from the permitted set", got.Effective)
		}
	})
}

// An exec gives a process that has its real or effective ID at 0 the bounding and inheritable sets as its permitted set, and every other none but what is ambient; one that the identity of the file changes has no ambient set either.  The first program of a simulation is not such an exec unless it changes the identity.
func TestCapabilitiesOfAnExec(t *testing.T) {
	const kill, inheritable = CapSet(1) << 5, CapSet(1) << 13

	root := func() *SharedCreds {
		c := userCreds(ids{0, 0, 0, 0})
		c.VirtualCaps.Bounding = AllCaps &^ inheritable // one that the bounding set has lost
		return c
	}
	c := root()
	c.Exec(0, 0, false, false)
	if got := c.Capabilities(); got.Permitted != AllCaps&^inheritable || got.Effective != got.Permitted {
		t.Errorf("a root's exec: %+v, want the bounding set, and all of it effective", got)
	}

	user := userCreds(ids{1000, 1000, 1000, 1000})
	user.VirtualCaps = Capabilities{Effective: kill | inheritable, Permitted: kill | inheritable, Inheritable: inheritable, Ambient: kill, Bounding: AllCaps}
	user.Exec(0, 0, false, false)
	if got := user.Capabilities(); got.Permitted != kill || got.Effective != kill || got.Ambient != kill || got.Inheritable != inheritable {
		t.Errorf("a user's exec: %+v, want the ambient capability alone", got)
	}

	setuid := userCreds(ids{1000, 1000, 1000, 1000})
	setuid.VirtualCaps = Capabilities{Ambient: kill, Bounding: AllCaps, Inheritable: inheritable}
	setuid.Exec(0, 0, true, false) // a set-user-ID file of root's
	if got := setuid.Capabilities(); got.Permitted != AllCaps || got.Effective != AllCaps || got.Ambient != 0 {
		t.Errorf("a set-user-ID root file: %+v, want every capability, and no ambient set", got)
	}

	start := userCreds(ids{1000, 1000, 1000, 1000})
	start.VirtualCaps = Capabilities{Effective: kill, Permitted: kill, Inheritable: kill, Bounding: AllCaps}
	start.ExecAtStart(1000, 1000, false, false)
	if got := start.Capabilities(); got.Effective != kill || got.Permitted != kill {
		t.Errorf("the first program of a simulation lost what the flags gave: %+v", got)
	}
	start.ExecAtStart(0, 0, true, false)
	if got := start.Capabilities(); got.Effective != AllCaps {
		t.Errorf("a first program that is set-user-ID root has %+v, want the exec's sets", got)
	}
}
