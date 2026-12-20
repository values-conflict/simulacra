package main

import (
	"encoding/csv"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/pflag"
	"github.com/values-conflict/simulacra/pkg/simulation"
)

// mountArg is one of the mount flags as the command line gave it, in the order it gave it, which is the order the layers of a mount are stacked in.
type mountArg struct {
	flag  string // --root, --overlay, --mount or --tmpfs
	value string
}

// mountFlag is a flag that adds a mountArg to the list of them, in command line order, whichever of the four it is.
type mountFlag struct {
	list *[]mountArg
	flag string
	kind string // what its value looks like, for the help
}

func (m mountFlag) Set(value string) error {
	*m.list = append(*m.list, mountArg{m.flag, value})
	return nil
}

func (m mountFlag) String() string { return "" }
func (m mountFlag) Type() string   { return m.kind }

var _ pflag.Value = mountFlag{}

// parseMountFlag parses the value of --mount: the comma-separated key=value micro-format of `type=bind|tmpfs,src=PATH,dst=PATH` and the options of each type, in the CSV quoting of RFC 4180.  A bind mount's dst is its src where it is not given (an absolute path, as src is made one); src is never implied, which would be the whole of the host's tree at whatever dst was left in.
func parseMountFlag(value string) (simulation.MountSpec, error) {
	r := csv.NewReader(strings.NewReader(value))
	r.FieldsPerRecord = -1
	fields, err := r.Read()
	if err != nil {
		return simulation.MountSpec{}, fmt.Errorf("--mount %q: %w", value, err)
	}
	var ms simulation.MountSpec
	seen := map[string]bool{}
	var src, dst string
	var ro, rw bool
	for _, field := range fields {
		key, val, hasValue := strings.Cut(field, "=")
		// the names that mean the same
		switch key {
		case "source":
			key = "src"
		case "destination", "target":
			key = "dst"
		}
		if seen[key] {
			return ms, fmt.Errorf("--mount %q: duplicate option '%s'; each option may appear at most once", value, key)
		}
		seen[key] = true
		switch key {
		case "type":
			ms.Type = val
		case "src":
			src = val
		case "dst":
			dst = val
		case "ro":
			ro = true
		case "rw":
			rw = true
		case "overlay":
			ms.Overlay = true
		case "nosuid":
			ms.NoSUID = true
		case "noexec":
			ms.NoExec = true
		case "nodev":
			ms.NoDev = true
		}
		if flag := map[string]bool{"ro": true, "rw": true, "overlay": true, "nosuid": true, "noexec": true, "nodev": true}[key]; flag && hasValue {
			return ms, fmt.Errorf("--mount %q: option '%s' takes no value", value, key)
		}
	}
	if ro && rw {
		return ms, fmt.Errorf("--mount %q: 'ro' and 'rw' contradict each other", value)
	}
	switch {
	case ro:
		ms = ms.RO()
	case rw:
		ms = ms.RW()
	}
	switch ms.Type {
	case "bind", "tmpfs":
	default:
		return ms, fmt.Errorf("--mount %q: unknown mount type '%s'; valid types are bind, tmpfs, and registered plugin names", value, ms.Type)
	}
	if ms.Type == "bind" {
		if src == "" {
			return ms, fmt.Errorf("--mount %q: src= is required for type=bind", value)
		}
		if err := explicitPath(src); err != nil {
			return ms, fmt.Errorf("--mount %q: src=: %w", value, err)
		}
		if ms.Source, err = filepath.Abs(src); err != nil {
			return ms, fmt.Errorf("--mount %q: src=%s: %w", value, src, err)
		}
		if fi, err := os.Stat(ms.Source); err != nil || !fi.IsDir() {
			return ms, fmt.Errorf("--mount %q: src=%s: not a directory", value, src)
		}
		if dst == "" {
			dst = ms.Source // the same path in the guest as on the host, which is what a bind mount is nearly always for
		}
	} else if src != "" {
		return ms, fmt.Errorf("--mount %q: src= is not valid for type=tmpfs; tmpfs mounts have no source path", value)
	}
	if dst == "" {
		return ms, fmt.Errorf("--mount %q: dst= is required", value)
	}
	if !strings.HasPrefix(dst, "/") {
		return ms, fmt.Errorf("--mount %q: dst=%s: a destination is an absolute path in the guest's view (a path relative to the guest's working directory is not supported yet)", value, dst)
	}
	ms.Destination = filepath.Clean(dst)
	// the options that are not flags
	for _, field := range fields {
		key, val, _ := strings.Cut(field, "=")
		switch key {
		case "type", "src", "source", "dst", "destination", "target", "ro", "rw", "overlay", "nosuid", "noexec", "nodev":
			continue
		}
		if err := applyOption(&ms, key, val, strings.Contains(field, "=")); err != nil {
			return ms, fmt.Errorf("--mount %q: %w", value, err)
		}
	}
	return ms, nil
}

// applyOption sets the option key of a mount, for the options that are particular to a type.
func applyOption(ms *simulation.MountSpec, key, val string, hasValue bool) error {
	tmpfs := ms.Type == "tmpfs"
	needValue := func() error {
		if !hasValue {
			return fmt.Errorf("option '%s' needs a value", key)
		}
		return nil
	}
	switch key {
	case "residual":
		if err := needValue(); err != nil {
			return err
		}
		switch val {
		case "on", "true":
			if tmpfs {
				return fmt.Errorf("residual=%s is not valid for type=tmpfs; only residual=off is accepted on tmpfs mounts (or omit residual= to use the default residual=off)", val)
			}
			ms.Residual = simulation.ResidualModeOn
		case "off", "false", "ignore":
			ms.Residual = simulation.ResidualModeOff
		case "ro":
			if tmpfs {
				return fmt.Errorf("residual=%s is not valid for type=tmpfs; only residual=off is accepted on tmpfs mounts (or omit residual= to use the default residual=off)", val)
			}
			ms.Residual = simulation.ResidualModeRO
		default:
			return fmt.Errorf("invalid residual= value '%s'; valid values are on, off, and ro", val)
		}
		return nil
	}
	if !tmpfs {
		return fmt.Errorf("unknown option '%s' for type=%s", key, ms.Type)
	}
	switch key {
	case "size":
		if err := needValue(); err != nil {
			return err
		}
		n, err := parseSize(val)
		if err != nil {
			return fmt.Errorf("invalid size= value '%s': %w", val, err)
		}
		ms.Size = n
	case "mode":
		if err := needValue(); err != nil {
			return err
		}
		m, err := strconv.ParseUint(val, 8, 32)
		if err != nil || m > 0o7777 {
			return fmt.Errorf("invalid mode= value '%s': want octal permissions up to 7777", val)
		}
		mode := uint32(m)
		ms.Mode = &mode
	case "uid", "gid":
		if err := needValue(); err != nil {
			return err
		}
		id, err := strconv.ParseUint(val, 10, 32)
		if err != nil {
			return fmt.Errorf("invalid %s= value '%s': want a number", key, val)
		}
		if ms.UID == nil { // the other is root's until it is given
			ms.UID, ms.GID = new(uint32), new(uint32)
		}
		if key == "uid" {
			*ms.UID = uint32(id)
		} else {
			*ms.GID = uint32(id)
		}
	case "noatime":
		ms.NoAtime = true
	case "relatime":
		ms.Relatime = true
	case "strictatime":
		// the kernel's choice of strict updates is what the guest sees when nothing is enforced
	case "nr_inodes":
		if err := needValue(); err != nil {
			return err
		}
		n, err := parseSize(val)
		if err != nil {
			return fmt.Errorf("invalid nr_inodes= value '%s': %w", val, err)
		}
		ms.Inodes = n
	case "mpol", "huge":
		// only the kernel's own tmpfs holds either, which the supervisor says where it builds the mount (a startup error where it cannot make one)
		if err := needValue(); err != nil {
			return err
		}
		if key == "huge" {
			switch val {
			case "never", "always", "within_size", "advise":
			default:
				return fmt.Errorf("invalid huge= value '%s'; valid values are never, always, within_size, and advise", val)
			}
			ms.Huge = val
		} else {
			ms.Mpol = val
		}
	default:
		return fmt.Errorf("unknown option '%s' for type=tmpfs", key)
	}
	return nil
}

// parseSize reads a byte count with the suffixes the design names: all base 2, k/K, m/M, g/G and KiB/MiB/GiB/TiB, and none for exact bytes.
func parseSize(v string) (int64, error) {
	units := []struct {
		suffix string
		mult   int64
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"TiB", 1 << 40}, {"k", 1 << 10}, {"K", 1 << 10}, {"m", 1 << 20}, {"M", 1 << 20}, {"g", 1 << 30}, {"G", 1 << 30}}
	digits, mult := v, int64(1)
	for _, u := range units {
		if rest, ok := strings.CutSuffix(v, u.suffix); ok {
			digits, mult = rest, u.mult
			break
		}
	}
	n, err := strconv.ParseUint(digits, 10, 63)
	if err != nil {
		if i := strings.IndexFunc(v, func(r rune) bool { return r < '0' || r > '9' }); i > 0 {
			return 0, fmt.Errorf("unrecognized suffix '%s'; valid suffixes are k/K/m/M/g/G or KiB/MiB/GiB/TiB", v[i:])
		}
		return 0, fmt.Errorf("want a number of bytes, with a suffix if you like")
	}
	if n > math.MaxInt64/uint64(mult) {
		return 0, fmt.Errorf("too large")
	}
	return int64(n) * mult, nil
}

// parseTmpfsFlag parses the value of --tmpfs: a path, and after a colon the options of a tmpfs, comma-separated (`/tmp:size=64MiB,mode=1777,ro`), which are the --mount options of type=tmpfs.
func parseTmpfsFlag(value string) (simulation.MountSpec, error) {
	dst, opts, _ := strings.Cut(value, ":")
	fields := []string{"type=tmpfs", "dst=" + dst}
	if opts != "" {
		fields = append(fields, strings.Split(opts, ",")...)
	}
	var b strings.Builder
	w := csv.NewWriter(&b)
	w.Write(fields) //nolint:errcheck // a string builder
	w.Flush()
	ms, err := parseMountFlag(strings.TrimSuffix(b.String(), "\n"))
	if err != nil {
		return ms, fmt.Errorf("--tmpfs %s: %s", value, strings.TrimPrefix(err.Error(), "--mount "))
	}
	return ms, nil
}
