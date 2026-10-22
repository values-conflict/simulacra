package simulation

import "slices"

// The setuid family's decisions.  Changing an identity arrives with phase 4; until then these say which calls ask only for what a process already has, and so can succeed.

// KeepID, as an argument to setreuid(2), setresuid(2) and their group counterparts, leaves an ID as it is.
const KeepID = ^uint32(0)

// keeps reports whether asking for want leaves an ID that is have unchanged.
func keeps(want, have uint32) bool { return want == KeepID || want == have }

// SetuidKeeps reports whether setuid(id) would change nothing.
func (c *SharedCreds) SetuidKeeps(id uint32) bool {
	return id == c.VirtualRUID && id == c.VirtualEUID && id == c.VirtualSUID
}

// SetgidKeeps reports whether setgid(id) would change nothing.
func (c *SharedCreds) SetgidKeeps(id uint32) bool {
	return id == c.VirtualRGID && id == c.VirtualEGID && id == c.VirtualSGID
}

// SetreuidKeeps reports whether setreuid(r, e) would change nothing.
func (c *SharedCreds) SetreuidKeeps(r, e uint32) bool {
	return setreKeeps(r, e, c.VirtualRUID, c.VirtualEUID, c.VirtualSUID)
}

// SetregidKeeps reports whether setregid(r, e) would change nothing.
func (c *SharedCreds) SetregidKeeps(r, e uint32) bool {
	return setreKeeps(r, e, c.VirtualRGID, c.VirtualEGID, c.VirtualSGID)
}

// setreKeeps is the shared rule, which also moves the saved ID: to the effective one, whenever the real ID is given or the effective one is set to other than the real.
func setreKeeps(r, e, real, effective, saved uint32) bool {
	savedMoves := r != KeepID || (e != KeepID && e != real)
	return keeps(r, real) && keeps(e, effective) && (!savedMoves || saved == effective)
}

// SetresuidKeeps reports whether setresuid(r, e, s) would change nothing.
func (c *SharedCreds) SetresuidKeeps(r, e, s uint32) bool {
	return keeps(r, c.VirtualRUID) && keeps(e, c.VirtualEUID) && keeps(s, c.VirtualSUID)
}

// SetresgidKeeps reports whether setresgid(r, e, s) would change nothing.
func (c *SharedCreds) SetresgidKeeps(r, e, s uint32) bool {
	return keeps(r, c.VirtualRGID) && keeps(e, c.VirtualEGID) && keeps(s, c.VirtualSGID)
}

// MaySetGroups reports whether the process may call setgroups(2) at all: virtual root alone may.
func (c *SharedCreds) MaySetGroups() bool { return c.VirtualEUID == 0 }

// SetgroupsKeeps reports whether setting the supplementary groups to list, in any order, would change nothing.
func (c *SharedCreds) SetgroupsKeeps(list []uint32) bool {
	want, have := slices.Clone(list), c.Groups()
	slices.Sort(want)
	slices.Sort(have)
	return slices.Equal(want, have)
}
