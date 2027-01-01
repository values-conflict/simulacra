package simulation

import (
	"fmt"
	"math/bits"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// The virtual capabilities of a process: what it may do that the kernel keeps for the privileged.  They are the simulation's alone and the host's never change: the supervisor's own are what it has, and what a guest has of its own is a matter of the simulation's checks.

// CapSet is a set of capabilities, bit n for capability n, which is how the kernel's two words of a set read as one.
type CapSet uint64

// capNames are the names of the capabilities, without the CAP_ the kernel's headers give them, by number: every capability that Linux defines through 5.9, which is the highest that a guest can ask for.
var capNames = [...]string{
	"CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP", "LINUX_IMMUTABLE",
	"NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW", "IPC_LOCK", "IPC_OWNER", "SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE",
	"SYS_PACCT", "SYS_ADMIN", "SYS_BOOT", "SYS_NICE", "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD", "LEASE", "AUDIT_WRITE",
	"AUDIT_CONTROL", "SETFCAP", "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM", "BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF",
	"CHECKPOINT_RESTORE",
}

// CapLast is the number of the last capability that is defined, which a guest may name (a capability beyond it is invalid to the kernel as it is here).
const CapLast = len(capNames) - 1

// AllCaps has every defined capability.
const AllCaps = CapSet(1)<<(CapLast+1) - 1

// The capabilities that the simulation's own checks name, by their numbers in the kernel's headers.
const (
	CapSetpcap = 8
)

// Has reports whether the set has capability c.
func (s CapSet) Has(c int) bool { return c >= 0 && c <= CapLast && s&(1<<uint(c)) != 0 }

// CapName is the name of capability c as the kernel's headers give it (CAP_NET_ADMIN), or its number for one that is not defined.
func CapName(c int) string {
	if c < 0 || c > CapLast {
		return fmt.Sprintf("CAP_%d", c)
	}
	return "CAP_" + capNames[c]
}

// ParseCapability is the number of the capability that a flag names: the name without the case that the kernel's headers give it, and with or without CAP_.
func ParseCapability(name string) (int, error) {
	short := strings.TrimPrefix(strings.ToUpper(name), "CAP_")
	if i := slices.Index(capNames[:], short); i >= 0 {
		return i, nil
	}
	return 0, fmt.Errorf("unknown capability %q (the names are %s through %s, with or without CAP_, and ALL for every one)", name, CapName(0), CapName(CapLast))
}

// Capabilities are the five sets that a process has: the effective set is what its checks ask, the permitted set the most that it may make effective, the inheritable set what it may pass over an exec, the bounding set the most that an exec may give it, and the ambient set what is kept over an exec of a file that has no capabilities.
type Capabilities struct {
	Effective, Permitted, Inheritable, Bounding, Ambient CapSet
}

// CapabilitiesFor resolves the flags that change a simulation's initial capabilities: a root starts with every capability effective, permitted and bounding, and any other user with none but a full bounding set, and what is added or dropped is added to or dropped from the effective, permitted, inheritable and bounding sets (the ambient set is not configurable: it holds what a process raises there itself).  An unknown name, and flags that contradict each other or say what another has said, are errors.
func CapabilitiesFor(root bool, add, drop []string) (Capabilities, error) {
	adds, addAll, err := parseCapFlags("--cap-add", add)
	if err != nil {
		return Capabilities{}, err
	}
	drops, dropAll, err := parseCapFlags("--cap-drop", drop)
	if err != nil {
		return Capabilities{}, err
	}
	switch {
	case addAll && dropAll:
		return Capabilities{}, fmt.Errorf("conflicting capability flags: `--cap-drop ALL` and `--cap-add ALL` cannot both be set")
	case dropAll && drops != 0:
		return Capabilities{}, fmt.Errorf("redundant capability flag: `--cap-drop %s` is already implied by `--cap-drop ALL`", firstCapName(drop))
	case addAll && adds != 0:
		return Capabilities{}, fmt.Errorf("redundant capability flag: `--cap-add %s` is already implied by `--cap-add ALL`", firstCapName(add))
	case adds&drops != 0:
		name := CapName(bits.TrailingZeros64(uint64(adds & drops)))
		return Capabilities{}, fmt.Errorf("conflicting capability flags: `--cap-drop %s` and `--cap-add %s` cannot both be set; to drop all then restore specific ones, use `--cap-drop ALL --cap-add %s`", name, name, name)
	}

	// each branch is one row of the table of what the flags make of the starting sets
	start := Capabilities{Bounding: AllCaps}
	if root {
		start.Effective, start.Permitted = AllCaps, AllCaps
	}
	change := func(set CapSet) CapSet {
		switch {
		case dropAll:
			return adds
		case addAll:
			return AllCaps &^ drops
		}
		return set&^drops | adds
	}
	return Capabilities{
		Effective:   change(start.Effective),
		Permitted:   change(start.Permitted),
		Inheritable: change(start.Inheritable),
		Bounding:    change(start.Bounding),
	}, nil
}

// parseCapFlags reads the capability names that one flag was given: the set that the names make, and whether ALL was one of them.
func parseCapFlags(flag string, names []string) (set CapSet, all bool, err error) {
	for _, name := range names {
		if strings.EqualFold(name, "ALL") {
			all = true
			continue
		}
		c, err := ParseCapability(name)
		if err != nil {
			return 0, false, fmt.Errorf("%s: %w", flag, err)
		}
		set |= 1 << uint(c)
	}
	return set, all, nil
}

// firstCapName is the first of the names that is not ALL, as the flag was given.
func firstCapName(names []string) string {
	for _, n := range names {
		if !strings.EqualFold(n, "ALL") {
			return n
		}
	}
	return ""
}

// Capabilities is the process's capability sets as they are now.
func (c *SharedCreds) Capabilities() Capabilities {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.VirtualCaps
}

// Capable reports whether the process has capability cap in its effective set, which is what a check of the kernel's asks.
func (c *SharedCreds) Capable(capability int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.VirtualCaps.Effective.Has(capability)
}

// Capset is capset(2) for the process: the three sets that it names become the process's, if the kernel would allow it, in the kernel's order: raising the inheritable set beyond the inheritable and permitted sets that it has needs CAP_SETPCAP (and beyond the inheritable set and the bounding set is never allowed), the permitted set may not grow, and the effective set is part of the permitted set.  What is ambient is kept to what is both permitted and inheritable.
func (c *SharedCreds) Capset(effective, permitted, inheritable CapSet) syscall.Errno {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := &c.VirtualCaps
	switch {
	case !old.Effective.Has(CapSetpcap) && inheritable&^(old.Inheritable|old.Permitted) != 0:
		return syscall.EPERM
	case inheritable&^(old.Inheritable|old.Bounding) != 0:
		return syscall.EPERM
	case permitted&^old.Permitted != 0:
		return syscall.EPERM
	case effective&^permitted != 0:
		return syscall.EPERM
	}
	old.Effective, old.Permitted, old.Inheritable = effective, permitted, inheritable
	old.Ambient &= permitted & inheritable
	return 0
}

// CapbsetRead is prctl(PR_CAPBSET_READ): whether the capability is in the bounding set, and false if the capability is not one.
func (c *SharedCreds) CapbsetRead(capability int) (in, valid bool) {
	if capability < 0 || capability > CapLast {
		return false, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.VirtualCaps.Bounding.Has(capability), true
}

// CapbsetDrop is prctl(PR_CAPBSET_DROP): the capability leaves the bounding set, which takes CAP_SETPCAP, and is no change to a capability that has left it already.
func (c *SharedCreds) CapbsetDrop(capability int) syscall.Errno {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case !c.VirtualCaps.Effective.Has(CapSetpcap):
		return syscall.EPERM
	case capability < 0 || capability > CapLast:
		return syscall.EINVAL
	}
	c.VirtualCaps.Bounding &^= 1 << uint(capability)
	return 0
}

// fsCaps are the capabilities that follow the file-system user ID: a process that has it set to 0 has them, and one that does not have it so has them not (whatever its other IDs say), which is how a process that acts for a user to read its files gives up what root can do to files.
const fsCaps = CapSet(1)<<unix.CAP_CHOWN | 1<<unix.CAP_MKNOD | 1<<unix.CAP_DAC_OVERRIDE | 1<<unix.CAP_DAC_READ_SEARCH | 1<<unix.CAP_FOWNER | 1<<unix.CAP_FSETID | 1<<unix.CAP_MAC_OVERRIDE

// afterSetxuid is what a change of the user IDs does to the capability sets, as the kernel's rules for it do (cap_emulate_setxuid): a process that has none of the three IDs left at 0 has no permitted, effective or ambient capabilities, one whose effective ID leaves 0 has no effective ones, and one whose effective ID comes to 0 has its permitted ones effective.  oldReal, oldEffective and oldSaved are the IDs before the change.  The locks are held.  (The keep-capabilities bit and the securebits, which turn this off, are not the process's yet.)
func (c *SharedCreds) afterSetxuid(oldReal, oldEffective, oldSaved uint32) {
	caps := &c.VirtualCaps
	wasRoot := oldReal == 0 || oldEffective == 0 || oldSaved == 0
	isRoot := c.VirtualRUID == 0 || c.VirtualEUID == 0 || c.VirtualSUID == 0
	if wasRoot && !isRoot {
		caps.Permitted, caps.Effective, caps.Ambient = 0, 0, 0
	}
	if oldEffective == 0 && c.VirtualEUID != 0 {
		caps.Effective = 0
	}
	if oldEffective != 0 && c.VirtualEUID == 0 {
		caps.Effective = caps.Permitted
	}
}

// afterSetfsuid is what a change of the file-system user ID does to the effective set: the file-system capabilities leave it when the ID leaves 0, and come back from the permitted set when it returns.  was is the ID before the change.  The locks are held.
func (c *SharedCreds) afterSetfsuid(was uint32) {
	caps := &c.VirtualCaps
	if was == 0 && c.VirtualFsUID != 0 {
		caps.Effective &^= fsCaps
	}
	if was != 0 && c.VirtualFsUID == 0 {
		caps.Effective |= caps.Permitted & fsCaps
	}
}

// afterExec is what an exec does to the capability sets of a process that runs a program with no file capabilities, as the kernel's does: a process that has its real or effective user ID at 0 has as its permitted set the bounding and inheritable sets, and its effective set is that if the effective ID is 0 too; any other has none but the ambient ones, which an exec that changes the identity takes away.  The IDs are already those of the new image.  The locks are held.
func (c *SharedCreds) afterExec() {
	caps := &c.VirtualCaps
	if c.VirtualEUID != c.VirtualRUID || c.VirtualEGID != c.VirtualRGID { // the kernel's is-setid: the effective IDs are not the real ones
		caps.Ambient = 0
	}
	var permitted CapSet
	if c.VirtualEUID == 0 || c.VirtualRUID == 0 {
		permitted = caps.Bounding | caps.Inheritable
	}
	caps.Permitted = permitted | caps.Ambient
	caps.Effective = caps.Ambient
	if c.VirtualEUID == 0 {
		caps.Effective = caps.Permitted
	}
}
