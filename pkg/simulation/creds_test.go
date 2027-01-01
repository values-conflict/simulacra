package simulation

import (
	"reflect"
	"sync"
	"syscall"
	"testing"
)

const keep = KeepID

// ids is the three IDs of a user or group, and the file-system one.
type ids struct{ real, effective, saved, fs uint32 }

// rootSet is what a root has of the capabilities: every one, effective, permitted and bounding.
var rootSet = Capabilities{Effective: AllCaps, Permitted: AllCaps, Bounding: AllCaps}

// userCreds is a process with the IDs u has, and the capabilities that the kernel gives for them: the permitted set of every one that has an ID at 0, and the effective set of one that has its effective ID there.
func userCreds(u ids) *SharedCreds {
	c := &SharedCreds{VirtualRUID: u.real, VirtualEUID: u.effective, VirtualSUID: u.saved, VirtualFsUID: u.fs, VirtualCaps: Capabilities{Bounding: AllCaps}}
	if u.real == 0 || u.effective == 0 || u.saved == 0 {
		c.VirtualCaps.Permitted = AllCaps
	}
	if u.effective == 0 {
		c.VirtualCaps.Effective = AllCaps
	}
	return c
}

func (c *SharedCreds) users() ids {
	s := c.Snapshot()
	return ids{s.RUID, s.EUID, s.SUID, s.FsUID}
}

func (c *SharedCreds) groupIDs() ids {
	s := c.Snapshot()
	return ids{s.RGID, s.EGID, s.SGID, s.FsGID}
}

// the rules of kernel/sys.c, as a table: what a process of identity from asks for, what it is told, and what it is then
func TestSetUID(t *testing.T) {
	root := ids{0, 0, 0, 0}
	user := ids{1000, 1000, 1000, 1000}
	// as left by running a set-user-ID root program as user 1000
	suid := ids{1000, 0, 0, 0}
	// as left by a program that dropped to its user and kept root to come back to
	dropped := ids{1000, 1000, 0, 1000}
	tests := []struct {
		name  string
		from  ids
		call  func(*SharedCreds) syscall.Errno
		errno syscall.Errno
		to    ids
	}{
		{"setuid by root sets all three", root, func(c *SharedCreds) syscall.Errno { return c.Setuid(1000) }, 0, user},
		{"setuid by a set-user-ID program sets all three, and cannot be undone", suid, func(c *SharedCreds) syscall.Errno { return c.Setuid(7) }, 0, ids{7, 7, 7, 7}},
		{"setuid of -1", root, func(c *SharedCreds) syscall.Errno { return c.Setuid(keep) }, syscall.EINVAL, root},
		{"setuid by a user to another", user, func(c *SharedCreds) syscall.Errno { return c.Setuid(0) }, syscall.EPERM, user},
		{"setuid by a user to its own", user, func(c *SharedCreds) syscall.Errno { return c.Setuid(1000) }, 0, user},
		{"setuid back to the saved ID sets only the effective one", dropped, func(c *SharedCreds) syscall.Errno { return c.Setuid(0) }, 0, ids{1000, 0, 0, 0}},
		{"setuid by a set-user-ID program to its real user drops the privilege for good", suid, func(c *SharedCreds) syscall.Errno { return c.Setuid(1000) }, 0, user},

		{"setreuid of nothing", suid, func(c *SharedCreds) syscall.Errno { return c.Setreuid(keep, keep) }, 0, suid},
		{"setreuid of the effective ID to the real one", suid, func(c *SharedCreds) syscall.Errno { return c.Setreuid(keep, 1000) }, 0, ids{1000, 1000, 0, 1000}},
		{"setreuid naming the real ID moves the saved one", suid, func(c *SharedCreds) syscall.Errno { return c.Setreuid(1000, keep) }, 0, ids{1000, 0, 0, 0}},
		{"setreuid swapping them", suid, func(c *SharedCreds) syscall.Errno { return c.Setreuid(0, 1000) }, 0, ids{0, 1000, 1000, 1000}},
		{"setreuid by a user to a real ID that is neither", user, func(c *SharedCreds) syscall.Errno { return c.Setreuid(5, keep) }, syscall.EPERM, user},
		{"setreuid by a user to an effective ID that is neither", user, func(c *SharedCreds) syscall.Errno { return c.Setreuid(keep, 5) }, syscall.EPERM, user},
		{"setreuid by a user to the saved ID", dropped, func(c *SharedCreds) syscall.Errno { return c.Setreuid(keep, 0) }, 0, ids{1000, 0, 0, 0}},
		{"setreuid by root to anyone", root, func(c *SharedCreds) syscall.Errno { return c.Setreuid(3, 4) }, 0, ids{3, 4, 4, 4}},
		{"setreuid of the effective ID to another moves the saved one", root, func(c *SharedCreds) syscall.Errno { return c.Setreuid(keep, 4) }, 0, ids{0, 4, 4, 4}},

		{"setresuid of all three", root, func(c *SharedCreds) syscall.Errno { return c.Setresuid(1, 2, 3) }, 0, ids{1, 2, 3, 2}},
		{"setresuid of one", user, func(c *SharedCreds) syscall.Errno { return c.Setresuid(keep, keep, keep) }, 0, user},
		{"setresuid by a user to the IDs it has", dropped, func(c *SharedCreds) syscall.Errno { return c.Setresuid(0, 1000, 1000) }, 0, ids{0, 1000, 1000, 1000}},
		{"setresuid by a user to one it has not", user, func(c *SharedCreds) syscall.Errno { return c.Setresuid(keep, 5, keep) }, syscall.EPERM, user},
		{"setresuid dropping root for good", root, func(c *SharedCreds) syscall.Errno { return c.Setresuid(1000, 1000, 1000) }, 0, user},

		{"setfsuid to an ID the process has", dropped, func(c *SharedCreds) syscall.Errno { c.Setfsuid(0); return 0 }, 0, ids{1000, 1000, 0, 0}},
		{"setfsuid to one it has not", user, func(c *SharedCreds) syscall.Errno { c.Setfsuid(5); return 0 }, 0, user},
		{"setfsuid by root to any", root, func(c *SharedCreds) syscall.Errno { c.Setfsuid(5); return 0 }, 0, ids{0, 0, 0, 5}},
		{"setfsuid of -1", root, func(c *SharedCreds) syscall.Errno { c.Setfsuid(keep); return 0 }, 0, root},
	}
	for _, tt := range tests {
		c := userCreds(tt.from)
		if errno := tt.call(c); errno != tt.errno {
			t.Errorf("%s: %v, want %v", tt.name, errno, tt.errno)
		}
		if got := c.users(); got != tt.to {
			t.Errorf("%s: IDs are %+v, want %+v", tt.name, got, tt.to)
		}
	}
	if was := userCreds(dropped).Setfsuid(0); was != 1000 {
		t.Errorf("Setfsuid says the ID was %d, want 1000", was)
	}
}

func TestSetGID(t *testing.T) {
	// the group calls are the user ones of the same rules, privileged by the effective user ID: a process that is root may set any group
	c := &SharedCreds{VirtualEUID: 0, VirtualRGID: 5, VirtualEGID: 5, VirtualSGID: 5, VirtualFsGID: 5, VirtualCaps: rootSet}
	if errno := c.Setgid(6); errno != 0 || c.groupIDs() != (ids{6, 6, 6, 6}) {
		t.Errorf("Setgid by root = %v, %+v, want all four set", errno, c.groupIDs())
	}
	if errno := c.Setgid(keep); errno != syscall.EINVAL {
		t.Errorf("Setgid(-1) = %v, want EINVAL", errno)
	}
	if errno := c.Setregid(7, 8); errno != 0 || c.groupIDs() != (ids{7, 8, 8, 8}) {
		t.Errorf("Setregid by root = %v, %+v", errno, c.groupIDs())
	}
	if errno := c.Setresgid(1, keep, 3); errno != 0 || c.groupIDs() != (ids{1, 8, 3, 8}) {
		t.Errorf("Setresgid by root = %v, %+v", errno, c.groupIDs())
	}
	if was := c.Setfsgid(9); was != 8 || c.groupIDs().fs != 9 {
		t.Errorf("Setfsgid by root = was %d, %+v", was, c.groupIDs())
	}
	if was := c.Setfsgid(keep); was != 9 {
		t.Errorf("Setfsgid(-1) = was %d", was)
	}

	// a user's own, as the kernel says
	u := &SharedCreds{VirtualEUID: 1000, VirtualRGID: 5, VirtualEGID: 6, VirtualSGID: 7, VirtualFsGID: 6}
	for name, tt := range map[string]struct {
		call  func() syscall.Errno
		errno syscall.Errno
	}{
		"setgid to a group it has not":    {func() syscall.Errno { return u.Setgid(9) }, syscall.EPERM},
		"setregid to a group it has not":  {func() syscall.Errno { return u.Setregid(9, keep) }, syscall.EPERM},
		"setresgid to a group it has not": {func() syscall.Errno { return u.Setresgid(keep, 9, keep) }, syscall.EPERM},
		"setgid to its real group":        {func() syscall.Errno { return u.Setgid(5) }, 0},
	} {
		if errno := tt.call(); errno != tt.errno {
			t.Errorf("%s = %v, want %v", name, errno, tt.errno)
		}
	}
	if u.groupIDs() != (ids{5, 5, 7, 5}) {
		t.Errorf("a user's groups after setgid to its real group = %+v, want the effective and file-system ones set and the saved one left", u.groupIDs())
	}
}

func TestSetgroups(t *testing.T) {
	c := &SharedCreds{VirtualGroups: []uint32{4, 20}, VirtualCaps: rootSet}
	if errno := c.Setgroups([]uint32{9}); errno != 0 {
		t.Errorf("Setgroups by root = %v", errno)
	}
	if errno := c.Setgroups([]uint32{30, 5, 5, 20}); errno != 0 || !reflect.DeepEqual(c.Groups(), []uint32{5, 5, 20, 30}) {
		t.Errorf("Setgroups = %v, groups %v, want them kept sorted, as the kernel lists them", errno, c.Groups())
	}
	if errno := c.Setgroups(make([]uint32, ngroupsMax+1)); errno != syscall.EINVAL {
		t.Errorf("Setgroups of too many = %v, want EINVAL", errno)
	}
	if errno := c.Setgroups(nil); errno != 0 || len(c.Groups()) != 0 {
		t.Errorf("Setgroups of none = %v, %v", errno, c.Groups())
	}
	u := &SharedCreds{VirtualEUID: 1000}
	if errno := u.Setgroups([]uint32{1}); errno != syscall.EPERM || u.MaySetGroups() {
		t.Errorf("Setgroups by a user = %v, MaySetGroups %t, want EPERM", errno, u.MaySetGroups())
	}
	// the copy a caller is given is its own
	g := c.Groups()
	g = append(g, 99)
	if len(c.Groups()) != 0 {
		t.Error("changing what Groups returned changed the groups")
	}
	_ = g
}

func TestExecTransition(t *testing.T) {
	// a program that is not set-user-ID makes the saved and file-system IDs the effective ones
	c := userCreds(ids{1000, 1000, 0, 1000})
	if changed := c.Exec(0, 0, false, false); changed || c.users() != (ids{1000, 1000, 1000, 1000}) {
		t.Errorf("Exec of an ordinary program = %v, %+v, want the saved ID gone", changed, c.users())
	}
	// a set-user-ID one sets the effective ID, and says that the identity changed
	if changed := c.Exec(0, 0, true, false); !changed || c.users() != (ids{1000, 0, 0, 0}) {
		t.Errorf("Exec of a set-user-ID program = %v, %+v", changed, c.users())
	}
	if changed := c.Exec(0, 0, true, false); changed { // what it already is
		t.Error("Exec of a set-user-ID program by its owner says the identity changed")
	}
	g := &SharedCreds{VirtualRGID: 5, VirtualEGID: 5, VirtualSGID: 5, VirtualFsGID: 5, VirtualCaps: rootSet}
	if changed := g.Exec(0, 7, false, true); !changed || g.groupIDs() != (ids{5, 7, 7, 7}) {
		t.Errorf("Exec of a set-group-ID program = %v, %+v", changed, g.groupIDs())
	}
}

func TestCredentialsAreChangedByAllThreadsAtOnce(t *testing.T) {
	c := userCreds(ids{0, 0, 0, 0})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ { // what a Go program's setuid does: every thread makes the call
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.Setuid(1000)
			c.Snapshot()
			c.Setresgid(5, 5, 5)
			c.Setfsuid(1000)
			c.Groups()
		}()
	}
	wg.Wait()
	if got := c.users(); got != (ids{1000, 1000, 1000, 1000}) {
		t.Errorf("IDs after every thread called setuid = %+v", got)
	}
	// a clone of a process's identity is its own
	d := c.clone()
	d.Setuid(7)
	if c.users() != (ids{1000, 1000, 1000, 1000}) || d.users() != (ids{1000, 1000, 1000, 1000}) {
		t.Error("an unprivileged clone changed an ID it may not")
	}
	if (*SharedCreds)(nil).clone() != nil {
		t.Error("clone of nothing is something")
	}
}
