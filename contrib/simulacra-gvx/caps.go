package main

import (
	"fmt"
	"strings"
)

// capNames are the capabilities the spec accepts, CAP_CHOWN (0) through CAP_CHECKPOINT_RESTORE (40); unknown names are startup errors, never silent ignores.
var capNames = []string{
	"CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP", "LINUX_IMMUTABLE",
	"NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW", "IPC_LOCK", "IPC_OWNER", "SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE",
	"SYS_PACCT", "SYS_ADMIN", "SYS_BOOT", "SYS_NICE", "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD", "LEASE", "AUDIT_WRITE",
	"AUDIT_CONTROL", "SETFCAP", "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM", "BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF",
	"CHECKPOINT_RESTORE",
}

// normCap canonicalizes a user-supplied name (case-insensitive, CAP_ prefix optional) to the bare upper-case form, or "ALL".
func normCap(s string) (string, error) {
	n := strings.TrimPrefix(strings.ToUpper(s), "CAP_")
	if n == "ALL" {
		return n, nil
	}
	for _, c := range capNames {
		if c == n {
			return n, nil
		}
	}
	return "", fmt.Errorf("unknown capability %q; valid names are CAP_CHOWN through CAP_CHECKPOINT_RESTORE, or ALL", s)
}

// resolveCaps applies the spec's explicit-branch algorithm and conflict validation; start is the baseline for the user (everything for virtual root, nothing otherwise).
func resolveCaps(drops, adds []string, root bool) (map[string]bool, error) {
	norm := func(in []string) (all bool, set map[string]bool, err error) {
		set = map[string]bool{}
		for _, s := range in {
			n, err := normCap(s)
			if err != nil {
				return false, nil, err
			}
			if n == "ALL" {
				all = true
				continue
			}
			set[n] = true
		}
		return all, set, nil
	}
	dropAll, drop, err := norm(drops)
	if err != nil {
		return nil, err
	}
	addAll, add, err := norm(adds)
	if err != nil {
		return nil, err
	}

	switch {
	case dropAll && addAll:
		return nil, fmt.Errorf("conflicting capability flags: --cap-drop ALL and --cap-add ALL cannot both be set")
	case dropAll && len(drop) > 0:
		for c := range drop {
			return nil, fmt.Errorf("redundant capability flag: --cap-drop %s is already implied by --cap-drop ALL", c)
		}
	case addAll && len(add) > 0:
		for c := range add {
			return nil, fmt.Errorf("redundant capability flag: --cap-add %s is already implied by --cap-add ALL", c)
		}
	}
	for c := range drop {
		if add[c] {
			return nil, fmt.Errorf("conflicting capability flags: --cap-drop %s and --cap-add %s cannot both be set; to drop all then restore specific ones, use --cap-drop ALL --cap-add %s", c, c, c)
		}
	}

	all := func() map[string]bool {
		m := make(map[string]bool, len(capNames))
		for _, c := range capNames {
			m[c] = true
		}
		return m
	}
	start := map[string]bool{}
	if root {
		start = all()
	}
	switch {
	case dropAll:
		return add, nil
	case addAll:
		res := all()
		for c := range drop {
			delete(res, c)
		}
		return res, nil
	}
	for c := range drop {
		delete(start, c)
	}
	for c := range add {
		start[c] = true
	}
	return start, nil
}
