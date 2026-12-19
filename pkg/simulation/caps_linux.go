//go:build linux

package simulation

import (
	"log/slog"
	"os"

	"golang.org/x/sys/unix"
)

// RuntimeCaps is which capabilities the host gives the supervisor, which decide how much of a thing the host can be asked to do and how much is the supervisor's to record (DESIGN.md, "Native capability detection and fallback").  They are the supervisor's own, and say nothing of what a guest may do, which is the virtual identity's.
type RuntimeCaps struct {
	IsUID0         bool // the supervisor runs as root
	HasMknod       bool // CAP_MKNOD
	HasNetAdmin    bool // CAP_NET_ADMIN
	HasSysAdmin    bool // CAP_SYS_ADMIN
	FuseDevice     bool // /dev/fuse can be opened
	KVMDevice      bool // /dev/kvm can be opened
	CgroupWritable bool // /sys/fs/cgroup can be written

	// Effective is the effective capability set, bit n for capability n, which Has asks of the ones the rest do not name (CAP_CHOWN and CAP_FOWNER, which the Residual's writes try the host's file first by).
	Effective uint64
}

// Has reports whether the supervisor has the capability (CAP_CHOWN, and the like of golang.org/x/sys/unix).
func (c RuntimeCaps) Has(capability int) bool {
	return capability >= 0 && capability < 64 && c.Effective&(1<<uint(capability)) != 0
}

// DetectRuntimeCaps asks the host what the supervisor has.
func DetectRuntimeCaps() RuntimeCaps {
	c := RuntimeCaps{IsUID0: os.Geteuid() == 0}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&header, &data[0]); err == nil {
		c.Effective = uint64(data[0].Effective) | uint64(data[1].Effective)<<32
	}
	c.HasMknod, c.HasNetAdmin, c.HasSysAdmin = c.Has(unix.CAP_MKNOD), c.Has(unix.CAP_NET_ADMIN), c.Has(unix.CAP_SYS_ADMIN)
	c.FuseDevice = unix.Access("/dev/fuse", unix.R_OK|unix.W_OK) == nil
	c.KVMDevice = unix.Access("/dev/kvm", unix.R_OK|unix.W_OK) == nil
	c.CgroupWritable = unix.Access("/sys/fs/cgroup", unix.W_OK) == nil
	slog.Debug("runtime capabilities", "IsUID0", c.IsUID0, "HasMknod", c.HasMknod, "HasNetAdmin", c.HasNetAdmin, "HasSysAdmin", c.HasSysAdmin, "FuseDevice", c.FuseDevice, "KVMDevice", c.KVMDevice, "CgroupWritable", c.CgroupWritable)
	return c
}
